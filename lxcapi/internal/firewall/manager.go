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
	"strings"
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

	bridgeIface  string // LXC bridge iface for TPROXY rules
	geoIPURL     string
	chnV4URL     string
	chnV6URL     string
	blockWindow  time.Duration
	enableEgress bool

	// per-port NFQUEUE rule handles (port → nft handles, for pause/resume)
	portHandles  map[int][]string
	portProtocol map[int]string // port → "tcp"/"udp"/"both"

	// ports currently in CN-block state: port → expiry time
	pausedPorts map[int]time.Time
}

var GlobalManager *Manager

// InitManager initialises the firewall subsystem and starts all engines.
// Call after ipv4/ipv6 managers have been initialised.
func InitManager(bridgeIface, geoIPURL string, enableEgress bool) error {
	return InitManagerFull(bridgeIface, geoIPURL, "", "", 90*time.Second, enableEgress)
}

// InitManagerFull is the full constructor used when chnroutes2 URLs and block window are configured.
func InitManagerFull(bridgeIface, geoIPURL, chnV4URL, chnV6URL string, blockWindow time.Duration, enableEgress bool) error {
	if chnV4URL == "" {
		chnV4URL = DefaultChnV4URL
	}
	if chnV6URL == "" {
		chnV6URL = DefaultChnV6URL
	}
	if blockWindow <= 0 {
		blockWindow = 90 * time.Second
	}

	m := &Manager{
		bridgeIface:  bridgeIface,
		geoIPURL:     geoIPURL,
		chnV4URL:     chnV4URL,
		chnV6URL:     chnV6URL,
		blockWindow:  blockWindow,
		enableEgress: enableEgress,
		portHandles:  make(map[int][]string),
		portProtocol: make(map[int]string),
		pausedPorts:  make(map[int]time.Time),
	}

	// 1. Build nftables lxcfilter table (flush then recreate)
	FlushNftFilterTable()
	if err := InitNftFilterTable(); err != nil {
		return fmt.Errorf("防火墙 nftables 初始化失败: %w", err)
	}
	// Create blocked-CIDR sets (after table exists)
	if err := InitBlockedSets(); err != nil {
		logger.Warn("防火墙: blocked-CIDR 集合创建失败: %v", err)
	}

	// 2. Load GeoIP (cn.dat, used for FET hit srcIP check)
	cnMatcher, err := m.loadOrFetchGeoIP()
	if err != nil {
		logger.Warn("防火墙 GeoIP 加载失败，将以无 CN 名单模式运行: %v", err)
	} else {
		m.cnMatcher = cnMatcher
	}

	// 3. Load chnroutes2 CNIP set into nftables (kernel-side CN IP list)
	if err := m.syncCNIPFromCache(); err != nil {
		logger.Warn("防火墙: CNIP 集合加载失败，尝试后台下载: %v", err)
		go func() {
			if err := m.UpdateCNIPSet("", ""); err != nil {
				logger.Warn("防火墙: CNIP 集合后台下载失败: %v", err)
			}
		}()
	}

	// 4. Ingress engine
	engine := ingress.NewEngine()
	if m.cnMatcher != nil {
		engine.SetCNMatcher(m.cnMatcher)
	}
	// Wire FET-hit callback: engine calls back into Manager to pause port queue
	engine.SetFETHitCallback(func(port int) {
		m.onFETHit(port)
	})
	m.ingressEngine = engine

	// 5. Load ingress rules from DB and push nftables rules
	if err := m.reloadIngressRules(); err != nil {
		logger.Warn("防火墙入站规则加载失败: %v", err)
	}

	// 6. Sync blocked CIDRs
	if err := m.reloadBlockedCIDRs(); err != nil {
		logger.Warn("防火墙封锁名单加载失败: %v", err)
	}

	// 7. Start ingress NFQUEUE engine
	if err := engine.Start(); err != nil {
		logger.Warn("防火墙 NFQUEUE 引擎启动失败（需 Linux + CAP_NET_ADMIN）: %v", err)
	}

	// 8. Start cleanup goroutine (restores paused ports after block window expires)
	go m.pausedPortCleanup()

	// 9. Egress proxy (optional)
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

	// Re-insert priority rules at top (CN-block drop before NFQUEUE)
	AddCNBlockRules()
	AddBlockedDropRules()

	// Add NFQUEUE rules and record handles per port
	m.mu.Lock()
	m.portHandles = make(map[int][]string)
	m.portProtocol = make(map[int]string)
	m.mu.Unlock()

	for _, r := range rules {
		handles, err := AddPortQueueRule(r.PublicPort, r.Protocol)
		if err != nil {
			logger.Warn("防火墙: 添加端口 %d NFQUEUE 规则失败: %v", r.PublicPort, err)
		}
		m.mu.Lock()
		m.portHandles[r.PublicPort] = handles
		m.portProtocol[r.PublicPort] = r.Protocol
		m.mu.Unlock()
	}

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

// --- CNIP 集合（chnroutes2）+ blocked_ports（FET 临时封锁端口）---

const (
	cnipSet4         = "cnip4"
	cnipSet6         = "cnip6"
	blockedPortsSet  = "blocked_ports"
	DefaultChnV4URL  = "https://github.com/misakaio/chnroutes2/raw/master/chnroutes2/ipv4.txt"
	DefaultChnV6URL  = "https://github.com/misakaio/chnroutes2/raw/master/chnroutes2/ipv6.txt"
	chnCachePathV4   = "data/chnroutes_v4.txt"
	chnCachePathV6   = "data/chnroutes_v6.txt"
)

// InitCNIPSets 创建中国 IP 集合（cnip4/cnip6，interval 支持 CIDR）。
func InitCNIPSets() error {
	cmds := [][]string{
		{"add", "set", "inet", filterTable, cnipSet4,
			"{", "type", "ipv4_addr", ";", "flags", "interval", ";", "}"},
		{"add", "set", "inet", filterTable, cnipSet6,
			"{", "type", "ipv6_addr", ";", "flags", "interval", ";", "}"},
	}
	for _, args := range cmds {
		out, err := exec.Command("nft", args...).CombinedOutput()
		if err != nil {
			msg := strings.TrimSpace(string(out))
			if !strings.Contains(msg, "already exists") && !strings.Contains(msg, "File exists") {
				return fmt.Errorf("nft %v 失败: %v (%s)", args, err, msg)
			}
		}
	}
	return nil
}

// InitBlockedPortSet 创建 blocked_ports 集合（带 timeout，内核自动到期删除元素）。
func InitBlockedPortSet() error {
	args := []string{"add", "set", "inet", filterTable, blockedPortsSet,
		"{", "type", "inet_service", ";", "flags", "timeout", ";", "timeout", "90s", ";", "}"}
	out, err := exec.Command("nft", args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if !strings.Contains(msg, "already exists") && !strings.Contains(msg, "File exists") {
			return fmt.Errorf("nft %v 失败: %v (%s)", args, err, msg)
		}
	}
	return nil
}

// AddCNBlockRules 在 forward 链添加"CNIP 访问 blocked_ports 中端口则 drop"规则。
// reloadIngressRules flush 链后需重新调用。
func AddCNBlockRules() {
	cmds := [][]string{
		{"insert", "rule", "inet", filterTable, filterChain,
			"ip", "saddr", "@" + cnipSet4, "tcp", "dport", "@" + blockedPortsSet, "drop"},
		{"insert", "rule", "inet", filterTable, filterChain,
			"ip6", "saddr", "@" + cnipSet6, "tcp", "dport", "@" + blockedPortsSet, "drop"},
	}
	for _, args := range cmds {
		exec.Command("nft", args...).Run()
	}
}

// AddBlockedPort 把端口加入 blocked_ports 集合（内核在 timeout 后自动移除）。
// FET 命中后由 Engine 调用。端口在集合内期间，中国 IP 的 TCP 访问被内核直接 drop。
func AddBlockedPort(port int, timeout time.Duration) error {
	args := []string{"add", "element", "inet", filterTable, blockedPortsSet,
		"{", fmt.Sprintf("%d", port), "timeout", fmt.Sprintf("%.0fs", timeout.Seconds()), "}"}
	out, err := exec.Command("nft", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft 添加 blocked_ports 元素失败(port=%d): %v (%s)",
			port, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// SyncCNIPSet 用给定 CIDR 列表整体重建 cnip4/cnip6 集合。
// 数据来自 chnroutes2 (https://github.com/misakaio/chnroutes2)。
func SyncCNIPSet(cidrs []string) error {
	var v4, v6 []string
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" || strings.HasPrefix(c, "#") {
			continue
		}
		if strings.Contains(c, ":") {
			v6 = append(v6, c)
		} else {
			v4 = append(v4, c)
		}
	}

	_ = exec.Command("nft", "flush", "set", "inet", filterTable, cnipSet4).Run()
	_ = exec.Command("nft", "flush", "set", "inet", filterTable, cnipSet6).Run()

	// 分批写入（8000+ 条目，单条命令行长度受限）
	if err := addSetElements(cnipSet4, v4); err != nil {
		return err
	}
	if err := addSetElements(cnipSet6, v6); err != nil {
		return err
	}
	logger.OK("防火墙: CNIP 集合同步完成 (IPv4: %d, IPv6: %d)", len(v4), len(v6))
	return nil
}

// PausePortQueue 删除指定端口的 NFQUEUE 规则（FET 封锁期间不再送检，直接由内核 drop）。
func PausePortQueue(port int, protocol string) {
	RemovePortQueueRule(port, protocol)
}

// ResumePortQueue 恢复指定端口的 NFQUEUE 规则（FET 封锁到期后重新检测）。
func ResumePortQueue(port int, protocol string) ([]string, error) {
	return AddPortQueueRule(port, protocol)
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

// onFETHit is called by the ingress Engine when FET is detected on a port.
// It adds the port to the nftables blocked_ports set (kernel drops CN IPs automatically)
// and removes the NFQUEUE rule for that port until the block window expires.
func (m *Manager) onFETHit(port int) {
	m.mu.Lock()
	proto, ok := m.portProtocol[port]
	m.mu.Unlock()
	if !ok {
		proto = "tcp"
	}

	// Add to nftables blocked_ports (kernel drops @cnip4/@cnip6 traffic to this port)
	if err := AddBlockedPort(port, m.blockWindow); err != nil {
		logger.Warn("防火墙: blocked_ports 写入失败(port=%d): %v", port, err)
	}

	// Pause NFQUEUE rule for this port (no need to send CN traffic to userspace)
	PausePortQueue(port, proto)

	// Record expiry so cleanup goroutine can resume
	m.mu.Lock()
	m.pausedPorts[port] = time.Now().Add(m.blockWindow)
	m.mu.Unlock()

	logger.Info("防火墙: 端口 %d FET 命中，已封锁中国 IP 访问 %v", port, m.blockWindow)
}

// pausedPortCleanup watches pausedPorts and re-enables NFQUEUE rules after expiry.
func (m *Manager) pausedPortCleanup() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			now := time.Now()
			m.mu.Lock()
			expired := make([]int, 0)
			for port, exp := range m.pausedPorts {
				if now.After(exp) {
					expired = append(expired, port)
				}
			}
			for _, port := range expired {
				delete(m.pausedPorts, port)
			}
			m.mu.Unlock()

			for _, port := range expired {
				m.mu.RLock()
				proto := m.portProtocol[port]
				m.mu.RUnlock()
				if proto == "" {
					proto = "tcp"
				}
				handles, err := ResumePortQueue(port, proto)
				if err != nil {
					logger.Warn("防火墙: 端口 %d NFQUEUE 规则恢复失败: %v", port, err)
				} else {
					m.mu.Lock()
					m.portHandles[port] = handles
					m.mu.Unlock()
					logger.Info("防火墙: 端口 %d 封锁到期，已恢复 NFQUEUE 检测", port)
				}
			}
		}
	}
}

// PausedPorts returns currently blocked ports and their expiry times (for API).
func (m *Manager) PausedPorts() map[int]time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[int]time.Time, len(m.pausedPorts))
	for k, v := range m.pausedPorts {
		out[k] = v
	}
	return out
}

// UpdateCNIPSet downloads chnroutes2 and syncs the cnip4/cnip6 nftables sets.
// Pass empty strings to use configured/default URLs.
func (m *Manager) UpdateCNIPSet(v4URL, v6URL string) error {
	if v4URL == "" {
		v4URL = m.chnV4URL
	}
	if v6URL == "" {
		v6URL = m.chnV6URL
	}

	logger.Info("防火墙: 正在从 chnroutes2 更新 CNIP 集合...")
	var allCIDRs []string

	v4Data, err := downloadFile(v4URL)
	if err != nil {
		logger.Warn("防火墙: 下载 chnroutes2 IPv4 失败: %v", err)
	} else {
		_ = os.MkdirAll("data", 0750)
		_ = os.WriteFile(chnCachePathV4, v4Data, 0640)
		for _, line := range strings.Split(string(v4Data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				allCIDRs = append(allCIDRs, line)
			}
		}
	}

	v6Data, err := downloadFile(v6URL)
	if err != nil {
		logger.Warn("防火墙: 下载 chnroutes2 IPv6 失败: %v", err)
	} else {
		_ = os.WriteFile(chnCachePathV6, v6Data, 0640)
		for _, line := range strings.Split(string(v6Data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				allCIDRs = append(allCIDRs, line)
			}
		}
	}

	if len(allCIDRs) == 0 {
		return fmt.Errorf("CNIP 数据为空，跳过更新")
	}
	return SyncCNIPSet(allCIDRs)
}

// syncCNIPFromCache loads CNIP data from local cache files (no network call).
func (m *Manager) syncCNIPFromCache() error {
	var allCIDRs []string
	v4Data, err4 := os.ReadFile(chnCachePathV4)
	v6Data, err6 := os.ReadFile(chnCachePathV6)
	if err4 != nil && err6 != nil {
		return fmt.Errorf("无 chnroutes2 缓存文件")
	}
	for _, data := range [][]byte{v4Data, v6Data} {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				allCIDRs = append(allCIDRs, line)
			}
		}
	}
	if len(allCIDRs) == 0 {
		return fmt.Errorf("缓存文件内容为空")
	}
	return SyncCNIPSet(allCIDRs)
}
