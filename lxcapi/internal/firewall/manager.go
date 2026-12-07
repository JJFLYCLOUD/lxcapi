// Package firewall coordinates the lxcfilter ingress inspection engine,
// egress TPROXY proxy, and nftables rule management.
package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"lxcapi/internal/core"
	"lxcapi/internal/db"
	"lxcapi/internal/firewall/egress"
	"lxcapi/internal/firewall/ingress"
	"lxcapi/models"
	"lxcapi/pkg/logger"
)

// Manager is the central controller for all firewall subsystems.
type Manager struct {
	mu sync.RWMutex

	ingressEngine *ingress.Engine
	egressRouter  *egress.Router
	egressProxy   *egress.Server

	bridgeIface  string // LXC bridge iface for TPROXY rules
	chnV4URL     string
	chnV6URL     string
	enableEgress bool
	running      bool // 运行时是否已启动

	// 当前生效的检测设置（来自 firewall_settings 单行表）
	settings models.FirewallSettings

	// per-port NFQUEUE rule handles (port → nft handles, for pause/resume)
	portHandles  map[int][]string
	portProtocol map[int]string // port → "tcp"/"udp"/"both"

	// ports currently paused: port → 状态与到期时间
	pausedPorts map[int]PausedPort

	// 进程检测封锁：当前正在被封锁的容器 name → {v4, v6}
	processBlockMu      sync.RWMutex
	processBlockedConts map[string]processBlockEntry // 容器名 → IP 对
	processScanCancel   context.CancelFunc           // 进程检测循环取消函数

	// cnipMu 串行化 CNIP 集合更新（启动缓存加载与手动更新可能并发）。
	cnipMu sync.Mutex

	// configMu 串行化单行 JSON 配置的读取-修改-写回。
	configMu sync.Mutex

	// rulesMu 串行化所有 nftables 变更（规则重建、集合同步、FET 暂停/恢复），
	// 避免并发 flush/add 交错造成规则重复或丢失。
	rulesMu sync.Mutex

	// pausedCleanupCancel 用于停止 pausedPortCleanup 循环，避免反复启停泄漏 goroutine。
	pausedCleanupCancel context.CancelFunc
}

var GlobalManager *Manager

// PausedPort 描述一个进入 FET 冷却期的端口。
type PausedPort struct {
	ExpiresAt time.Time
	Blocked   bool // true = CN 封锁；false = 白名单
}

// InitManager initialises the firewall subsystem and starts all engines.
// Call after ipv4/ipv6 managers have been initialised.
// InitManager 初始化防火墙管理器。配置全部来自数据库 firewall_settings 表，
// 不再依赖 config.yaml。总开关（settings.Enable）决定是否启动 nftables/NFQUEUE 运行时。
// 管理器实例始终创建，以便管理面板在防火墙停用时也能读写设置。
func InitManager() error {
	// 先加载（或创建默认）设置行
	var s models.FirewallSettings
	if err := db.DB.First(&s).Error; err != nil {
		s = models.FirewallSettings{
			ID:                  1,
			FETBypassMinutes:    60,
			ProcessScanInterval: 60,
			DomainRoutesJSON:    "[]",
			BlockedCIDRsJSON:    "[]",
		}
		if err := db.DB.Create(&s).Error; err != nil {
			return fmt.Errorf("防火墙设置初始化失败: %w", err)
		}
	}

	chnV4URL := s.CNIPV4URL
	chnV6URL := s.CNIPV6URL
	if chnV4URL == "" {
		chnV4URL = DefaultChnV4URL
	}
	if chnV6URL == "" {
		chnV6URL = DefaultChnV6URL
	}

	m := &Manager{
		chnV4URL:            chnV4URL,
		chnV6URL:            chnV6URL,
		settings:            s,
		portHandles:         make(map[int][]string),
		portProtocol:        make(map[int]string),
		pausedPorts:         make(map[int]PausedPort),
		processBlockedConts: make(map[string]processBlockEntry),
	}
	GlobalManager = m

	if s.Enable {
		if err := m.startRuntime(); err != nil {
			return err
		}
	} else {
		logger.Info("防火墙未启用（可在管理面板开启）")
	}
	return nil
}

// startRuntime 启动全部防火墙子系统（nftables、NFQUEUE 引擎、出站代理）。
// 由 settings.Enable 驱动，可在运行期通过 ApplySettings 热启停。
func (m *Manager) startRuntime() error {
	m.mu.RLock()
	s := m.settings
	m.mu.RUnlock()

	m.mu.Lock()
	m.bridgeIface = core.GlobalConfig.LXC.BridgeName()
	m.enableEgress = false // startEgress 成功后再置 true
	m.mu.Unlock()

	// 1. Build nftables lxcfilter table (flush then recreate)
	m.rulesMu.Lock()
	FlushNftFilterTable()
	if err := InitNftFilterTable(); err != nil {
		m.rulesMu.Unlock()
		return fmt.Errorf("防火墙 nftables 初始化失败: %w", err)
	}
	// Create blocked-CIDR sets (after table exists)
	if err := InitBlockedSets(); err != nil {
		logger.Warn("防火墙: blocked-CIDR 集合创建失败: %v", err)
	}
	// Create process-block IP sets
	if err := InitProcessBlockSets(); err != nil {
		logger.Warn("防火墙: 进程封锁集合创建失败: %v", err)
	}
	m.rulesMu.Unlock()

	m.syncDNSHijack()

	// 2. 后台加载 CNIP 集合，避免几千条 nft 写入阻塞启动流程。
	//    两个缓存文件都存在时直接使用，不再联网；任一缺失才下载两族。
	go func() {
		v4Loaded, v6Loaded, err := m.syncCNIPFromCache()
		if err != nil {
			logger.Warn("防火墙: CNIP 缓存加载失败: %v", err)
		}
		if v4Loaded && v6Loaded {
			return
		}
		logger.Info("防火墙: CNIP 缓存不完整 (v4=%v, v6=%v)，开始下载两族数据", v4Loaded, v6Loaded)
		if err := m.UpdateCNIPSet("", ""); err != nil {
			logger.Warn("防火墙: CNIP 集合后台下载失败: %v", err)
		}
	}()

	// 3. Ingress engine
	engine := ingress.NewEngine()
	// Wire FET-hit callback: engine calls back into Manager to pause port queue
	engine.SetFETHitCallback(func(port int) {
		m.onFETHit(port)
	})
	engine.SetFETCleanCallback(func(port int) {
		m.onFETClean(port)
	})
	m.mu.Lock()
	m.ingressEngine = engine
	m.mu.Unlock()

	engine.SetFlags(s.EnableFETV4 || s.EnableFETV6, s.EnableProxyBlock)
	if err := m.SyncPortsFromMappings(); err != nil {
		logger.Warn("防火墙入站规则加载失败: %v", err)
	}

	// 4. Sync blocked CIDRs
	if err := m.reloadBlockedCIDRs(); err != nil {
		logger.Warn("防火墙封锁名单加载失败: %v", err)
	}

	// 5. Start ingress NFQUEUE engine
	if err := engine.Start(); err != nil {
		logger.Warn("防火墙 NFQUEUE 引擎启动失败（需 Linux + CAP_NET_ADMIN）: %v", err)
	}

	// 6. Start cleanup goroutine (restores paused ports after block window expires)
	m.startPausedPortCleanup()

	// 7. Egress proxy (optional)
	if s.EnableEgress {
		if err := m.startEgress(); err != nil {
			logger.Warn("防火墙出站分流启动失败: %v", err)
		}
	}

	m.mu.Lock()
	m.running = true
	m.mu.Unlock()

	// 8. 启动独立的进程检测扫描循环（频率由 process_scan_interval 控制）
	m.startProcessScanLoop()

	logger.OK("防火墙运行时已启动")
	return nil
}

// syncDNSHijack 根据当前 DNS 黑名单是否为空，启用或清除容器 DNS 劫持。
func (m *Manager) syncDNSHijack() {
	m.mu.RLock()
	text := m.settings.DNSBlacklist
	iface := m.bridgeIface
	m.mu.RUnlock()

	enabled := strings.TrimSpace(text) != ""
	m.rulesMu.Lock()
	defer m.rulesMu.Unlock()
	if err := SyncDNSHijack(iface, enabled); err != nil {
		logger.Warn("防火墙: DNS 劫持规则同步失败: %v", err)
	}
}

// startEgress 启动出站域名分流（TPROXY + 代理服务器）。
// 先成功监听代理端口，再安装 TPROXY 规则；任一步失败都会回滚，
// 避免「流量被劫持到无人监听端口」导致容器出站全部中断。
func (m *Manager) startEgress() error {
	router := egress.NewRouter()
	m.mu.Lock()
	m.egressRouter = router
	m.mu.Unlock()
	if err := m.reloadEgressRoutes(); err != nil {
		logger.Warn("防火墙出站路由加载失败: %v", err)
	}

	m.mu.RLock()
	bridgeIface := m.bridgeIface
	m.mu.RUnlock()

	proxy := egress.NewServer(router, bridgeIface)
	if err := proxy.Start(); err != nil {
		return fmt.Errorf("出站代理监听失败: %w", err)
	}

	m.rulesMu.Lock()
	err := SetupTProxyPolicyRoute()
	if err == nil && bridgeIface != "" {
		err = AddTProxyEgressRule(bridgeIface)
	}
	if err != nil {
		CleanupTProxyPolicyRoute()
		m.rulesMu.Unlock()
		proxy.Stop()
		return err
	}
	m.rulesMu.Unlock()

	m.mu.Lock()
	m.egressProxy = proxy
	m.enableEgress = true
	m.mu.Unlock()
	return nil
}

// stopEgress 停止出站代理并清理 TPROXY 规则（运行期关闭 enable_egress 时调用）。
func (m *Manager) stopEgress() {
	m.mu.Lock()
	proxy := m.egressProxy
	m.egressProxy = nil
	m.egressRouter = nil
	m.enableEgress = false
	m.mu.Unlock()

	if proxy != nil {
		proxy.Stop()
	}

	m.rulesMu.Lock()
	flushChain(filterTable, "prerouting")
	CleanupTProxyPolicyRoute()
	m.rulesMu.Unlock()
}

// stopRuntime 停止全部防火墙子系统并清理 nftables 规则。
func (m *Manager) stopRuntime() {
	// 先停止进程检测循环，避免其在清理 nftables 时继续写入
	m.stopProcessScanLoop()

	m.mu.Lock()
	engine := m.ingressEngine
	proxy := m.egressProxy
	cancelCleanup := m.pausedCleanupCancel
	m.ingressEngine = nil
	m.egressProxy = nil
	m.egressRouter = nil
	m.pausedCleanupCancel = nil
	m.enableEgress = false
	m.running = false
	// 清空运行期端口句柄与暂停记录
	m.portHandles = make(map[int][]string)
	m.portProtocol = make(map[int]string)
	m.pausedPorts = make(map[int]PausedPort)
	m.mu.Unlock()

	if cancelCleanup != nil {
		cancelCleanup()
	}

	// 清空进程封锁内存状态
	m.processBlockMu.Lock()
	m.processBlockedConts = make(map[string]processBlockEntry)
	m.processBlockMu.Unlock()

	if engine != nil {
		engine.Stop()
	}
	if proxy != nil {
		proxy.Stop()
	}

	m.rulesMu.Lock()
	CleanupTProxyPolicyRoute()
	FlushProcessBlockSets()
	FlushNftFilterTable()
	m.rulesMu.Unlock()
	logger.OK("防火墙运行时已停止")
}

// runningNow 返回防火墙运行时是否处于启动状态。
func (m *Manager) runningNow() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.running
}

// Stop 关闭防火墙所有子系统并清理 nftables。由进程退出时调用。
func (m *Manager) Stop() {
	m.stopRuntime()
}

// ReloadEgressRoutes 只重载出站域名路由（域名路由 CRUD 使用）。
// 不触碰入站 NFQUEUE 规则，避免无意义的 forward 链重建和检测空窗。
func (m *Manager) ReloadEgressRoutes() {
	if !m.runningNow() {
		return
	}
	m.mu.RLock()
	egressOn := m.enableEgress
	m.mu.RUnlock()
	if !egressOn {
		return
	}
	if err := m.reloadEgressRoutes(); err != nil {
		logger.Warn("防火墙出站路由重载失败: %v", err)
	}
}

// --- internal helpers ---

// SyncPortsFromMappings 从 port_mapping_v4/v6 读取所有公网端口，
// 根据当前 settings（enable_fet_v4/v6、enable_proxy_block）重建 NFQUEUE 规则。
// 任一开关开启时端口挂 NFQUEUE 送检；全部关闭时不挂规则。
// 端口映射增删后应调用此方法。
func (m *Manager) SyncPortsFromMappings() error {
	m.rulesMu.Lock()
	defer m.rulesMu.Unlock()

	var mappingsV4 []models.PortMappingV4
	var mappingsV6 []models.PortMappingV6
	if err := db.DB.Find(&mappingsV4).Error; err != nil {
		return err
	}
	if err := db.DB.Find(&mappingsV6).Error; err != nil {
		return err
	}

	m.mu.RLock()
	settings := m.settings
	m.mu.RUnlock()

	// FET 检测按 family 区分：v4 开关只覆盖 IPv4 映射端口，v6 同理。
	// proxy_block 覆盖全部映射端口。
	fetEnabled := settings.EnableFETV4 || settings.EnableFETV6
	anyDetection := fetEnabled || settings.EnableProxyBlock

	// 收集需要挂 NFQUEUE 的端口（去重）
	portSet := map[int]bool{}
	if anyDetection {
		if settings.EnableFETV4 || settings.EnableProxyBlock {
			for _, p := range mappingsV4 {
				portSet[p.PublicPort] = true
			}
		}
		if settings.EnableFETV6 || settings.EnableProxyBlock {
			for _, p := range mappingsV6 {
				portSet[p.PublicPort] = true
			}
		}
	}

	ports := make([]int, 0, len(portSet))
	for p := range portSet {
		ports = append(ports, p)
	}

	// Rebuild nftables NFQUEUE rules
	// (flush the forward chain and re-add; blocked drop rules added after)
	flushChain(filterTable, filterChain)

	// Re-insert priority rules at top (CN-block drop before NFQUEUE)
	AddCNBlockRules()
	AddBlockedDropRules()
	AddProcessBlockRules()

	// 生成当前处于 FET 冷却期的端口集合；冷却期内不重新挂 NFQUEUE。
	m.mu.RLock()
	paused := make(map[int]bool, len(m.pausedPorts))
	for port := range m.pausedPorts {
		paused[port] = true
	}
	m.mu.RUnlock()

	m.mu.Lock()
	m.portHandles = make(map[int][]string)
	m.portProtocol = make(map[int]string)
	for _, port := range ports {
		// v6 映射端口使用 tcp；实际同时覆盖 v4/v6 相同端口号
		if paused[port] {
			m.portHandles[port] = nil
			m.portProtocol[port] = "tcp"
			continue
		}
		handles, err := AddPortQueueRule(port, "tcp")
		if err != nil {
			logger.Warn("防火墙: 添加端口 %d NFQUEUE 规则失败: %v", port, err)
		}
		m.portHandles[port] = handles
		m.portProtocol[port] = "tcp"
	}
	// 同步端口封锁记录：已不在映射表的端口清除封锁
	for port := range m.pausedPorts {
		if !portSet[port] {
			delete(m.pausedPorts, port)
		}
	}
	m.mu.Unlock()

	if m.ingressEngine != nil {
		m.ingressEngine.SetPorts(ports)
		m.ingressEngine.SetFlags(settings.EnableFETV4 || settings.EnableFETV6, settings.EnableProxyBlock)
	}
	logger.Info("防火墙: 已同步 %d 个映射端口的检测规则 (FETv4=%v FETv6=%v proxy=%v)",
		len(ports), settings.EnableFETV4, settings.EnableFETV6, settings.EnableProxyBlock)
	return nil
}

// ApplySettings 保存新设置、热更新引擎 flag 及 NFQUEUE 规则。
// 若 Enable 状态发生变化，同步启动或停止运行时。
func (m *Manager) ApplySettings(s models.FirewallSettings) error {
	m.configMu.Lock()
	defer m.configMu.Unlock()

	// 保留由独立接口维护的 JSON/文件类配置，避免并发保存时被旧快照覆盖。
	m.mu.RLock()
	current := m.settings
	m.mu.RUnlock()
	s.DomainRoutesJSON = current.DomainRoutesJSON
	s.EgressBypass = current.EgressBypass
	s.BlockedCIDRsJSON = current.BlockedCIDRsJSON
	s.DNSBlacklist = current.DNSBlacklist
	s.CNIPV4URL = current.CNIPV4URL
	s.CNIPV6URL = current.CNIPV6URL
	s.EnableProcessBlock = false

	if s.FETBypassMinutes <= 0 {
		s.FETBypassMinutes = 60
	}
	if s.ProcessScanInterval <= 0 {
		s.ProcessScanInterval = 60
	}
	if err := saveSettingsDiff(&s, current); err != nil {
		return err
	}
	wasRunning := m.runningNow()
	m.mu.Lock()
	prevEgress := m.enableEgress
	m.settings = s
	m.mu.Unlock()

	switch {
	case s.Enable && !wasRunning:
		// 总开关从 off 切到 on：启动运行时
		return m.startRuntime()
	case !s.Enable && wasRunning:
		// 总开关从 on 切到 off：停止运行时
		m.stopRuntime()
		return nil
	case s.Enable && wasRunning:
		// 运行时已在线：热切换出站代理，并更新端口/flag
		if s.EnableEgress != prevEgress {
			if s.EnableEgress {
				if err := m.startEgress(); err != nil {
					logger.Warn("防火墙: 热启动出站分流失败: %v", err)
				}
			} else {
				m.stopEgress()
			}
		}
		return m.SyncPortsFromMappings()
	default:
		// 未启用且未运行：仅写库，不做运行时操作
		return nil
	}
}

// GetSettings 返回当前生效的检测设置。
func (m *Manager) GetSettings() models.FirewallSettings {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.settings
}

// fetBypassWindow 返回 FET 拉黑/白名单的冷却时长（由 fet_bypass_minutes 决定）。
func (m *Manager) fetBypassWindow() time.Duration {
	m.mu.RLock()
	defer m.mu.RUnlock()
	minutes := m.settings.FETBypassMinutes
	if minutes <= 0 {
		minutes = 60
	}
	return time.Duration(minutes) * time.Minute
}

func (m *Manager) reloadEgressRoutes() error {
	m.mu.RLock()
	s := m.settings
	m.mu.RUnlock()

	var dbRoutes []models.DomainRoute
	if strings.TrimSpace(s.DomainRoutesJSON) != "" {
		if err := json.Unmarshal([]byte(s.DomainRoutesJSON), &dbRoutes); err != nil {
			return fmt.Errorf("解析域名路由配置失败: %w", err)
		}
	}

	sort.SliceStable(dbRoutes, func(i, j int) bool {
		if dbRoutes[i].Priority != dbRoutes[j].Priority {
			return dbRoutes[i].Priority < dbRoutes[j].Priority
		}
		return dbRoutes[i].ID < dbRoutes[j].ID
	})

	routes := make([]*egress.Route, 0, len(dbRoutes))
	var hijackCIDRs []string
	for _, dr := range dbRoutes {
		if !dr.Enabled {
			continue
		}
		// 域名列表为空表示「默认路由」，匹配所有未被其他规则命中的流量。
		domains := models.ParseDomains(dr.Domains)
		hijackCIDRs = append(hijackCIDRs, models.ParseHijackCIDRs(dr.HijackCIDRs)...)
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

	m.mu.RLock()
	router := m.egressRouter
	m.mu.RUnlock()
	if router != nil {
		router.SetRoutes(routes)
	}
	if err := SyncEgressHijackCIDRs(hijackCIDRs); err != nil {
		return err
	}
	bypassIPs, _, err := m.resolveEgressBypassIPs(s.EgressBypass, false)
	if err != nil {
		return err
	}
	if err := SyncEgressBypassIPs(bypassIPs); err != nil {
		return err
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
	cnipSet4        = "cnip4"
	cnipSet6        = "cnip6"
	blockedPortsSet = "blocked_ports"
	DefaultChnV4URL = "https://gaoyifan.github.io/china-operator-ip/china.txt"
	DefaultChnV6URL = "https://gaoyifan.github.io/china-operator-ip/china6.txt"
	chnCachePathV4  = "data/cnip_v4.txt"
	chnCachePathV6  = "data/cnip_v6.txt"
)

// InitCNIPSets 创建中国 IP 集合（cnip4/cnip6，interval + auto-merge）。
// auto-merge 允许数据源中的相邻/重叠 CIDR 自动合并，否则 nft 会报 File exists。
func InitCNIPSets() error {
	cmds := [][]string{
		{"add", "set", "inet", filterTable, cnipSet4,
			"{", "type", "ipv4_addr", ";", "flags", "interval", ";", "auto-merge", ";", "}"},
		{"add", "set", "inet", filterTable, cnipSet6,
			"{", "type", "ipv6_addr", ";", "flags", "interval", ";", "auto-merge", ";", "}"},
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
// SyncPortsFromMappings flush 链后需重新调用。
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

// RemoveBlockedPort 从 blocked_ports 集合删除端口（白名单决策时清理残留元素）。
func RemoveBlockedPort(port int) {
	exec.Command("nft", "delete", "element", "inet", filterTable, blockedPortsSet,
		fmt.Sprintf("%d", port)).Run()
}

// SyncCNIPSet 用给定 CIDR 列表整体重建 cnip4/cnip6 集合。
// 数据来自 chnroutes2 (https://github.com/misakaio/chnroutes2)。
// 非法条目会被忽略；某一地址族没有有效数据时不会清空该族现有集合。
func SyncCNIPSet(cidrs []string) error {
	v4, v6, invalid := splitValidBlockEntries(cidrs)
	if invalid > 0 {
		logger.Warn("防火墙: 忽略 %d 条非法 CNIP 条目", invalid)
	}
	if len(v4) == 0 && len(v6) == 0 {
		return fmt.Errorf("CNIP 数据为空或全部非法，跳过更新")
	}
	if len(v4) > 0 {
		if err := syncCNIPFamily(cnipSet4, v4); err != nil {
			return err
		}
	}
	if len(v6) > 0 {
		if err := syncCNIPFamily(cnipSet6, v6); err != nil {
			return err
		}
	}
	logger.OK("防火墙: CNIP 集合同步完成 (IPv4: %d, IPv6: %d)", len(v4), len(v6))
	return nil
}

// syncCNIPFamily 替换单个地址族的 CNIP 集合。先 flush 再批量写入；
// 空列表直接返回错误，避免把已有集合清空。
func syncCNIPFamily(setName string, items []string) error {
	if len(items) == 0 {
		return fmt.Errorf("CNIP 集合 %s 无有效条目，保留原数据", setName)
	}
	m := GlobalManager
	if m != nil {
		m.rulesMu.Lock()
		defer m.rulesMu.Unlock()
	}
	if err := replaceSetElements(setName, items); err != nil {
		return err
	}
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
	m.mu.RLock()
	raw := m.settings.BlockedCIDRsJSON
	bridgeIface := m.bridgeIface
	m.mu.RUnlock()

	var rows []models.BlockedCIDR
	if strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &rows); err != nil {
			return fmt.Errorf("解析永久封锁 CIDR 配置失败: %w", err)
		}
	}
	m.rulesMu.Lock()
	defer m.rulesMu.Unlock()
	return SyncBlockedCIDRs(rows, bridgeIface)
}

// onFETHit 由 ingress Engine 在端口命中 2 条 FET 流后调用：
// 把端口加入 blocked_ports（内核丢弃 CN IP 访问），并暂停该端口的 NFQUEUE 检测。
func (m *Manager) onFETHit(port int) {
	m.pausePort(port, true)
}

// onFETClean 由 ingress Engine 在端口连续 N 条流未命中 FET 后调用：
// 只暂停该端口的 NFQUEUE 检测，加入白名单，不做 CN 封锁。
func (m *Manager) onFETClean(port int) {
	m.pausePort(port, false)
}

func (m *Manager) pausePort(port int, blocked bool) {
	m.mu.Lock()
	proto, ok := m.portProtocol[port]
	m.mu.Unlock()
	if !ok {
		proto = "tcp"
	}

	window := m.fetBypassWindow()

	m.rulesMu.Lock()
	if blocked {
		// 内核按 blocked_ports 集合元素直接丢弃 CN IP 的访问。
		// nft 元素比 UI/恢复窗口多保留 30 秒，避免清理协程 15 秒轮询期间
		// 出现“CN 封锁已过期但 NFQUEUE 尚未恢复”的空窗。
		if err := AddBlockedPort(port, window+30*time.Second); err != nil {
			m.rulesMu.Unlock()
			logger.Warn("防火墙: blocked_ports 写入失败(port=%d)，保持 NFQUEUE 检测: %v", port, err)
			return
		}
	} else {
		// 白名单优先：清除可能残留的 CN 封锁元素。
		RemoveBlockedPort(port)
	}

	// 暂停 NFQUEUE 规则，冷却期内不再送用户态检测。
	PausePortQueue(port, proto)

	m.mu.Lock()
	m.pausedPorts[port] = PausedPort{ExpiresAt: time.Now().Add(window), Blocked: blocked}
	m.mu.Unlock()
	m.rulesMu.Unlock()

	if blocked {
		logger.Info("防火墙: 端口 %d FET 命中，已封锁中国 IP 访问 %v", port, window)
	} else {
		logger.Info("防火墙: 端口 %d 连续无 FET，已加入白名单 %v", port, window)
	}
}

// startPausedPortCleanup 启动端口封锁到期恢复循环（幂等）。
func (m *Manager) startPausedPortCleanup() {
	m.mu.Lock()
	if m.pausedCleanupCancel != nil {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.pausedCleanupCancel = cancel
	m.mu.Unlock()

	go m.pausedPortCleanup(ctx)
}

// getIngressEngine 返回当前 ingress 引擎（可能为 nil）。
func (m *Manager) getIngressEngine() *ingress.Engine {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.ingressEngine
}

// pausedPortCleanup watches pausedPorts and re-enables NFQUEUE rules after expiry.
func (m *Manager) pausedPortCleanup(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			m.mu.Lock()
			expired := make([]int, 0)
			for port, info := range m.pausedPorts {
				if now.After(info.ExpiresAt) {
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
				m.rulesMu.Lock()
				handles, err := ResumePortQueue(port, proto)
				m.rulesMu.Unlock()
				if err != nil {
					logger.Warn("防火墙: 端口 %d NFQUEUE 规则恢复失败: %v", port, err)
				} else {
					m.mu.Lock()
					m.portHandles[port] = handles
					m.mu.Unlock()
					if engine := m.getIngressEngine(); engine != nil {
						engine.ResetPort(port)
					}
					logger.Info("防火墙: 端口 %d 冷却到期，已恢复 NFQUEUE 检测", port)
				}
			}
		}
	}
}

// PausedPorts returns currently paused ports (blocked or whitelist) and their expiry times (for API).
func (m *Manager) PausedPorts() map[int]PausedPort {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[int]PausedPort, len(m.pausedPorts))
	for k, v := range m.pausedPorts {
		out[k] = v
	}
	return out
}

// UpdateCNIPSet downloads chnroutes2 and syncs the cnip4/cnip6 nftables sets.
// Pass empty strings to use configured/default URLs.
// Custom URLs are persisted to data/chnroutes_urls.json so they survive restarts.
func (m *Manager) UpdateCNIPSet(v4URL, v6URL string) error {
	if v4URL == "" {
		v4URL = m.chnV4URL
	}
	if v6URL == "" {
		v6URL = m.chnV6URL
	}
	if v4URL == "" {
		v4URL = DefaultChnV4URL
	}
	if v6URL == "" {
		v6URL = DefaultChnV6URL
	}

	// Persist custom sources (only non-default explicit URLs are stored)
	if v4URL != DefaultChnV4URL || v6URL != DefaultChnV6URL {
		m.updateCNIPURLs(v4URL, v6URL)
	}

	logger.Info("防火墙: 正在从 chnroutes2 更新 CNIP 集合...")
	m.cnipMu.Lock()
	defer m.cnipMu.Unlock()

	var v4, v6 []string

	v4Data, err := downloadFile(v4URL)
	if err != nil {
		logger.Warn("防火墙: 下载 chnroutes2 IPv4 失败: %v", err)
	} else {
		_ = os.MkdirAll("data", 0750)
		_ = os.WriteFile(chnCachePathV4, v4Data, 0640)
		entries := parseCIDRLines(v4Data)
		// 允许源文件混有 IPv6 行，按地址族自动归类。
		ev4, ev6, invalid := splitValidBlockEntries(entries)
		v4 = append(v4, ev4...)
		v6 = append(v6, ev6...)
		if invalid > 0 {
			logger.Warn("防火墙: chnroutes2 IPv4 源忽略 %d 条非法条目", invalid)
		}
	}

	v6Data, err := downloadFile(v6URL)
	if err != nil {
		logger.Warn("防火墙: 下载 chnroutes2 IPv6 失败: %v", err)
	} else {
		_ = os.WriteFile(chnCachePathV6, v6Data, 0640)
		entries := parseCIDRLines(v6Data)
		ev4, ev6, invalid := splitValidBlockEntries(entries)
		v4 = append(v4, ev4...)
		v6 = append(v6, ev6...)
		if invalid > 0 {
			logger.Warn("防火墙: chnroutes2 IPv6 源忽略 %d 条非法条目", invalid)
		}
	}

	if len(v4) == 0 && len(v6) == 0 {
		return fmt.Errorf("CNIP 数据为空，跳过更新")
	}
	if len(v4) == 0 {
		logger.Warn("防火墙: 本次没有有效的 IPv4 CNIP 数据，保留原集合")
	}
	if len(v6) == 0 {
		logger.Warn("防火墙: 本次没有有效的 IPv6 CNIP 数据，保留原集合")
	}
	all := make([]string, 0, len(v4)+len(v6))
	all = append(all, v4...)
	all = append(all, v6...)
	return SyncCNIPSet(all)
}

// parseCIDRLines 按行拆分名单数据，去掉空行与注释行。
func parseCIDRLines(data []byte) []string {
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}

// syncCNIPFromCache 从 data/cnip_v4.txt 与 data/cnip_v6.txt 加载 CNIP。
// 只有两个文件都存在且各自包含有效条目时才会写入 nftables 并返回 true,true；
// 任一文件缺失或为空则返回加载状态与错误，由调用方重新下载两族数据。
func (m *Manager) syncCNIPFromCache() (v4Loaded, v6Loaded bool, err error) {
	m.cnipMu.Lock()
	defer m.cnipMu.Unlock()

	v4Data, err4 := os.ReadFile(chnCachePathV4)
	v6Data, err6 := os.ReadFile(chnCachePathV6)
	if err4 != nil || err6 != nil {
		return false, false, fmt.Errorf("缓存文件不完整 (v4: %v, v6: %v)", err4, err6)
	}

	ev4, ev6, _ := splitValidBlockEntries(parseCIDRLines(v4Data))
	fv4, fv6, _ := splitValidBlockEntries(parseCIDRLines(v6Data))
	v4 := append(ev4, fv4...)
	v6 := append(ev6, fv6...)

	if len(v4) == 0 || len(v6) == 0 {
		return len(v4) > 0, len(v6) > 0, fmt.Errorf(
			"缓存内容不完整 (IPv4: %d, IPv6: %d)", len(v4), len(v6))
	}

	all := make([]string, 0, len(v4)+len(v6))
	all = append(all, v4...)
	all = append(all, v6...)
	if err := SyncCNIPSet(all); err != nil {
		return false, false, err
	}
	logger.OK("防火墙: 已从缓存加载 CNIP 集合 (IPv4: %d, IPv6: %d)", len(v4), len(v6))
	return true, true, nil
}

// CNIPCacheInfo 描述本地 CNIP 缓存文件的状态。
type CNIPCacheInfo struct {
	V4Path      string     `json:"v4_path"`
	V6Path      string     `json:"v6_path"`
	V4Exists    bool       `json:"v4_exists"`
	V6Exists    bool       `json:"v6_exists"`
	V4UpdatedAt *time.Time `json:"v4_updated_at,omitempty"`
	V6UpdatedAt *time.Time `json:"v6_updated_at,omitempty"`
}

// GetCNIPCacheInfo 返回 CNIP 缓存文件是否存在及其修改时间。
func (m *Manager) GetCNIPCacheInfo() CNIPCacheInfo {
	info := CNIPCacheInfo{V4Path: chnCachePathV4, V6Path: chnCachePathV6}
	if st, err := os.Stat(chnCachePathV4); err == nil {
		info.V4Exists = true
		t := st.ModTime()
		info.V4UpdatedAt = &t
	}
	if st, err := os.Stat(chnCachePathV6); err == nil {
		info.V6Exists = true
		t := st.ModTime()
		info.V6UpdatedAt = &t
	}
	return info
}

// updateCNIPURLs 将自定义 CNIP 源 URL 写入单行配置并更新内存。
func (m *Manager) updateCNIPURLs(v4URL, v6URL string) {
	m.configMu.Lock()
	defer m.configMu.Unlock()

	m.mu.Lock()
	prev := m.settings
	s := prev
	s.CNIPV4URL = v4URL
	s.CNIPV6URL = v6URL
	m.chnV4URL = v4URL
	m.chnV6URL = v6URL
	m.mu.Unlock()

	if err := saveSettingsDiff(&s, prev); err != nil {
		logger.Warn("防火墙: 保存 CNIP 源 URL 失败: %v", err)
		return
	}

	m.mu.Lock()
	m.settings = s
	m.mu.Unlock()
}

// GetChnURLs returns the currently active CNIP source URLs.
func (m *Manager) GetChnURLs() (v4URL, v6URL string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v4, v6 := m.chnV4URL, m.chnV6URL
	if v4 == "" {
		v4 = DefaultChnV4URL
	}
	if v6 == "" {
		v6 = DefaultChnV6URL
	}
	return v4, v6
}

// --- 进程检测封锁 ---

// processBlockEntry 记录被进程检测封锁的容器当前 IP（包内类型）。
type processBlockEntry struct {
	V4 string
	V6 string
}

// ProcessBlockContEntry 是 monitor 传给 ApplyProcessBlock 的容器 IP 对（导出类型）。
type ProcessBlockContEntry struct {
	V4 string
	V6 string
}

// ProcessBlockEntry 是对外暴露的封锁容器信息。
type ProcessBlockEntry struct {
	ContainerName string `json:"container_name"`
	V4            string `json:"v4"`
	V6            string `json:"v6"`
}

// ApplyProcessBlock 由进程检测循环每周期调用，传入「当前应被封锁的容器→IP」映射。
// 与上次状态比对：新增的容器加入 pblock 集合，消失的容器从集合移除。
func (m *Manager) ApplyProcessBlock(active map[string]ProcessBlockContEntry) {
	if !m.runningNow() {
		return
	}

	m.processBlockMu.Lock()
	defer m.processBlockMu.Unlock()

	// 移除不再命中的容器
	for name, prev := range m.processBlockedConts {
		if _, still := active[name]; !still {
			RemoveProcessBlockedIP(prev.V4, prev.V6)
			delete(m.processBlockedConts, name)
			logger.Info("防火墙: 进程封锁解除 %s (v4=%s v6=%s)", name, prev.V4, prev.V6)
		}
	}

	// 新增或 IP 变化的容器
	for name, entry := range active {
		prev, existed := m.processBlockedConts[name]
		if existed && prev.V4 == entry.V4 && prev.V6 == entry.V6 {
			continue // 未变化
		}
		if existed {
			// IP 变了：先移除旧 IP
			RemoveProcessBlockedIP(prev.V4, prev.V6)
		}
		AddProcessBlockedIP(entry.V4, entry.V6)
		m.processBlockedConts[name] = processBlockEntry{V4: entry.V4, V6: entry.V6}
		logger.Info("防火墙: 进程封锁生效 %s (v4=%s v6=%s)", name, entry.V4, entry.V6)
	}
}

// GetProcessBlockedContainers 返回当前被进程封锁的容器列表（供 API 展示）。
func (m *Manager) GetProcessBlockedContainers() []ProcessBlockEntry {
	m.processBlockMu.RLock()
	defer m.processBlockMu.RUnlock()
	out := make([]ProcessBlockEntry, 0, len(m.processBlockedConts))
	for name, e := range m.processBlockedConts {
		out = append(out, ProcessBlockEntry{ContainerName: name, V4: e.V4, V6: e.V6})
	}
	return out
}
