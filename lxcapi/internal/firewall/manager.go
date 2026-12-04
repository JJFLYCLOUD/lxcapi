// Package firewall coordinates the lxcfilter ingress inspection engine,
// GeoIP CN matcher, egress TPROXY proxy, and nftables rule management.
package firewall

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"lxcapi/internal/db"
	"lxcapi/internal/firewall/egress"
	"lxcapi/internal/firewall/ingress"
	"lxcapi/models"
	"lxcapi/pkg/logger"
)

const (
	geoIPDefaultURL   = "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/cn.dat"
	geoIPCachePath    = "data/geoip_cn.dat"
	geoIPCountryCode  = "cn"
	geoIPUpdateMaxAge = 24 * time.Hour
)

// Manager is the central controller for all firewall subsystems.
type Manager struct {
	mu sync.RWMutex

	ingressEngine *ingress.Engine
	cnMatcher     *GeoIPMatcher
	egressRouter  *egress.Router
	egressProxy   *egress.Server

	bridgeIface string // LXC bridge iface for TPROXY rules
	geoIPURL    string
	enableEgress bool
}

var GlobalManager *Manager

// InitManager initialises the firewall subsystem and starts all engines.
// Call after ipv4/ipv6 managers have been initialised.
func InitManager(bridgeIface, geoIPURL string, enableEgress bool) error {
	m := &Manager{
		bridgeIface:  bridgeIface,
		geoIPURL:     geoIPURL,
		enableEgress: enableEgress,
	}

	// 1. Build nftables lxcfilter table (flush then recreate; flush is best-effort)
	FlushNftFilterTable()
	if err := InitNftFilterTable(); err != nil {
		return fmt.Errorf("防火墙 nftables 初始化失败: %w", err)
	}
	// Create blocked-CIDR sets (after table exists)
	if err := InitBlockedSets(); err != nil {
		logger.Warn("防火墙: blocked-CIDR 集合创建失败: %v", err)
	}

	// 2. Load GeoIP
	cnMatcher, err := m.loadOrFetchGeoIP()
	if err != nil {
		logger.Warn("防火墙 GeoIP 加载失败，将以无 CN 名单模式运行: %v", err)
	} else {
		m.cnMatcher = cnMatcher
	}

	// 3. Ingress engine
	engine := ingress.NewEngine()
	if m.cnMatcher != nil {
		engine.SetCNMatcher(m.cnMatcher)
	}
	m.ingressEngine = engine

	// 4. Load ingress rules from DB and push nftables rules
	if err := m.reloadIngressRules(); err != nil {
		logger.Warn("防火墙入站规则加载失败: %v", err)
	}

	// 5. Sync blocked CIDRs
	if err := m.reloadBlockedCIDRs(); err != nil {
		logger.Warn("防火墙封锁名单加载失败: %v", err)
	}

	// 6. Start ingress NFQUEUE engine
	if err := engine.Start(); err != nil {
		logger.Warn("防火墙 NFQUEUE 引擎启动失败（需 Linux + CAP_NET_ADMIN）: %v", err)
	}

	// 7. Egress proxy (optional)
	if enableEgress {
		router := egress.NewRouter()
		m.egressRouter = router
		if err := m.reloadEgressRoutes(); err != nil {
			logger.Warn("防火墙出站路由加载失败: %v", err)
		}

		if err := SetupTProxyPolicyRoute(); err != nil {
			logger.Warn("TPROXY 策略路由配置失败: %v", err)
		}
		if bridgeIface != "" {
			if err := AddTProxyEgressRule(bridgeIface); err != nil {
				logger.Warn("TPROXY nftables 规则添加失败: %v", err)
			}
		}

		proxy := egress.NewServer(router)
		if err := proxy.Start(); err != nil {
			logger.Warn("防火墙出站代理启动失败: %v", err)
		} else {
			m.egressProxy = proxy
		}
	}

	GlobalManager = m
	logger.OK("防火墙管理器初始化完成")
	return nil
}

// Stop shuts down all firewall subsystems and cleans up nftables.
func (m *Manager) Stop() {
	if m.ingressEngine != nil {
		m.ingressEngine.Stop()
	}
	if m.egressProxy != nil {
		m.egressProxy.Stop()
	}
	CleanupTProxyPolicyRoute()
	FlushNftFilterTable()
}

// ReloadAll re-reads all rules from the database and rebuilds nftables rules.
func (m *Manager) ReloadAll() {
	if err := m.reloadIngressRules(); err != nil {
		logger.Warn("防火墙入站规则重载失败: %v", err)
	}
	if err := m.reloadBlockedCIDRs(); err != nil {
		logger.Warn("防火墙封锁名单重载失败: %v", err)
	}
	if m.enableEgress {
		if err := m.reloadEgressRoutes(); err != nil {
			logger.Warn("防火墙出站路由重载失败: %v", err)
		}
	}
}

// UpdateGeoIP downloads a new GeoIP dat from url (empty = default) and reloads the CN matcher.
func (m *Manager) UpdateGeoIP(url string) error {
	if url == "" {
		url = m.geoIPURL
	}
	if url == "" {
		url = geoIPDefaultURL
	}

	logger.Info("防火墙: 正在从 %s 更新 GeoIP...", url)
	data, err := downloadFile(url)
	if err != nil {
		return fmt.Errorf("下载 GeoIP 失败: %w", err)
	}
	matcher, err := LoadGeoIPFromBytes(data, geoIPCountryCode)
	if err != nil {
		return fmt.Errorf("解析 GeoIP 失败: %w", err)
	}

	// Cache to disk
	if err := os.MkdirAll(filepath.Dir(geoIPCachePath), 0750); err == nil {
		_ = os.WriteFile(geoIPCachePath, data, 0640)
	}

	m.mu.Lock()
	m.cnMatcher = matcher
	m.mu.Unlock()

	if m.ingressEngine != nil {
		m.ingressEngine.SetCNMatcher(matcher)
	}
	logger.OK("防火墙 GeoIP 更新完成 (IPv4: %d, IPv6: %d)", len(matcher.N4), len(matcher.N6))
	return nil
}

// --- internal helpers ---

func (m *Manager) loadOrFetchGeoIP() (*GeoIPMatcher, error) {
	// Try local cache first (if fresh enough)
	if data, err := os.ReadFile(geoIPCachePath); err == nil {
		if info, err := os.Stat(geoIPCachePath); err == nil && time.Since(info.ModTime()) < geoIPUpdateMaxAge*7 {
			if matcher, err := LoadGeoIPFromBytes(data, geoIPCountryCode); err == nil {
				logger.OK("防火墙: 从缓存加载 GeoIP (IPv4: %d, IPv6: %d)", len(matcher.N4), len(matcher.N6))
				return matcher, nil
			}
		}
	}

	// Download
	url := m.geoIPURL
	if url == "" {
		url = geoIPDefaultURL
	}
	data, err := downloadFile(url)
	if err != nil {
		// Fall back to stale cache
		if cached, cerr := os.ReadFile(geoIPCachePath); cerr == nil {
			if matcher, merr := LoadGeoIPFromBytes(cached, geoIPCountryCode); merr == nil {
				logger.Warn("防火墙: 下载 GeoIP 失败，使用旧缓存: %v", err)
				return matcher, nil
			}
		}
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(geoIPCachePath), 0750); err == nil {
		_ = os.WriteFile(geoIPCachePath, data, 0640)
	}

	return LoadGeoIPFromBytes(data, geoIPCountryCode)
}

func (m *Manager) reloadIngressRules() error {
	var rules []models.FirewallPortRule
	if err := db.DB.Where("enabled = ?", true).Find(&rules).Error; err != nil {
		return err
	}

	// Rebuild nftables NFQUEUE rules
	// (flush the forward chain and re-add; blocked drop rules added after)
	flushChain(filterTable, filterChain)
	for _, r := range rules {
		if err := AddPortQueueRule(r.PublicPort, r.Protocol); err != nil {
			logger.Warn("防火墙: 添加端口 %d NFQUEUE 规则失败: %v", r.PublicPort, err)
		}
	}
	// Re-insert blocked-CIDR drop rules at top of forward chain
	AddBlockedDropRules()

	if m.ingressEngine != nil {
		engineRules := make([]*ingress.Rule, 0, len(rules))
		for _, r := range rules {
			engineRules = append(engineRules, &ingress.Rule{
				Port:     r.PublicPort,
				Protocol: r.Protocol,
				Mode:     r.Mode,
				Enabled:  r.Enabled,
			})
		}
		m.ingressEngine.SetRules(engineRules)
	}
	logger.Info("防火墙: 已加载 %d 条入站规则", len(rules))
	return nil
}

func (m *Manager) reloadEgressRoutes() error {
	var dbRoutes []models.DomainRoute
	if err := db.DB.Where("enabled = ?", true).Order("priority asc").Find(&dbRoutes).Error; err != nil {
		return err
	}

	routes := make([]*egress.Route, 0, len(dbRoutes))
	for _, dr := range dbRoutes {
		var domains []string
		if err := json.Unmarshal([]byte(dr.Domains), &domains); err != nil {
			logger.Warn("防火墙: 解析域名路由 %d 失败: %v", dr.ID, err)
			continue
		}
		routes = append(routes, &egress.Route{
			ID:        dr.ID,
			Name:      dr.Name,
			Domains:   domains,
			Action:    dr.Action,
			IPFamily:  dr.IPFamily,
			Interface: dr.Interface,
			Priority:  dr.Priority,
		})
	}

	if m.egressRouter != nil {
		m.egressRouter.SetRoutes(routes)
	}
	logger.Info("防火墙: 已加载 %d 条出站域名路由", len(routes))
	return nil
}

// flushChain 删除指定链的所有规则。
func flushChain(table, chain string) {
	_ = exec.Command("nft", "flush", "chain", "inet", table, chain).Run()
}

func downloadFile(url string) ([]byte, error) {
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

// ReloadBlockedCIDRs re-reads blocked CIDRs from the database and syncs nftables.
func (m *Manager) ReloadBlockedCIDRs() error {
	return m.reloadBlockedCIDRs()
}

func (m *Manager) reloadBlockedCIDRs() error {
	var rows []models.BlockedCIDR
	if err := db.DB.Find(&rows).Error; err != nil {
		return err
	}
	cidrs := make([]string, 0, len(rows))
	for _, r := range rows {
		cidrs = append(cidrs, r.CIDR)
	}
	return SyncBlockedCIDRs(cidrs)
}
