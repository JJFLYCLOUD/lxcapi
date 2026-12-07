package firewall

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"

	"lxcapi/internal/db"
	"lxcapi/models"
	"lxcapi/pkg/logger"
)

// GetDomainRoutes 从单行配置中读取域名路由（包含禁用项）。
func (m *Manager) GetDomainRoutes() ([]models.DomainRoute, error) {
	m.mu.RLock()
	raw := m.settings.DomainRoutesJSON
	m.mu.RUnlock()

	var routes []models.DomainRoute
	if strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &routes); err != nil {
			return nil, fmt.Errorf("解析域名路由配置失败: %w", err)
		}
	}
	sort.SliceStable(routes, func(i, j int) bool {
		if routes[i].Priority != routes[j].Priority {
			return routes[i].Priority < routes[j].Priority
		}
		return routes[i].ID < routes[j].ID
	})
	return routes, nil
}

// SaveDomainRoutes 将域名路由写回单行配置。
func (m *Manager) SaveDomainRoutes(routes []models.DomainRoute) error {
	sort.SliceStable(routes, func(i, j int) bool {
		if routes[i].Priority != routes[j].Priority {
			return routes[i].Priority < routes[j].Priority
		}
		return routes[i].ID < routes[j].ID
	})
	data, err := json.Marshal(routes)
	if err != nil {
		return fmt.Errorf("序列化域名路由失败: %w", err)
	}
	return m.updateJSONConfig(func(s *models.FirewallSettings) {
		s.DomainRoutesJSON = string(data)
	})
}

// GetEgressBypass 返回出站域名分流的容器白名单（容器名）。
func (m *Manager) GetEgressBypass() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, len(m.settings.EgressBypass))
	copy(out, m.settings.EgressBypass)
	return out
}

// SaveEgressBypass 校验容器名、解析 containers.private_ip 并保存白名单。
// 仅在保存时解析一次 IP，运行中的防火墙会立即同步 nftables 集合。
func (m *Manager) SaveEgressBypass(names []string) (map[string]string, error) {
	names = normalizeContainerNames(names)
	ips, resolved, err := m.resolveEgressBypassIPs(names, true)
	if err != nil {
		return nil, err
	}
	if err := m.updateJSONConfig(func(s *models.FirewallSettings) {
		s.EgressBypass = names
	}); err != nil {
		return nil, err
	}
	if m.runningNow() {
		if err := SyncEgressBypassIPs(ips); err != nil {
			return resolved, err
		}
	}
	return resolved, nil
}

// resolveEgressBypassIPs 从 containers 表解析容器 private_ip。
// strict=true 时，容器不存在或 private_ip 为空会返回错误。
func (m *Manager) resolveEgressBypassIPs(names []string, strict bool) ([]string, map[string]string, error) {
	resolved := make(map[string]string, len(names))
	if len(names) == 0 {
		return nil, resolved, nil
	}

	var rows []struct {
		Name      string `gorm:"column:name"`
		PrivateIP string `gorm:"column:private_ip"`
	}
	if err := db.DB.Model(&models.Container{}).
		Select("name, private_ip").
		Where("name IN ?", names).
		Scan(&rows).Error; err != nil {
		return nil, nil, fmt.Errorf("查询容器 IP 失败: %w", err)
	}

	byName := make(map[string]string, len(rows))
	for _, row := range rows {
		byName[row.Name] = strings.TrimSpace(row.PrivateIP)
	}

	var ips []string
	var missing []string
	for _, name := range names {
		ip := byName[name]
		if ip == "" || net.ParseIP(ip).To4() == nil {
			missing = append(missing, name)
			continue
		}
		resolved[name] = ip
		ips = append(ips, ip)
	}

	if len(missing) > 0 {
		if strict {
			return nil, resolved, fmt.Errorf("容器不存在或 private_ip 为空: %s", strings.Join(missing, ", "))
		}
		logger.Warn("防火墙: 出站白名单忽略无 IP 的容器: %s", strings.Join(missing, ", "))
	}
	return ips, resolved, nil
}

// ResolveEgressBypass 返回当前白名单容器名到 private_ip 的映射（用于管理面板展示）。
func (m *Manager) ResolveEgressBypass() map[string]string {
	_, resolved, err := m.resolveEgressBypassIPs(m.GetEgressBypass(), false)
	if err != nil {
		return map[string]string{}
	}
	return resolved
}

// normalizeContainerNames 去空格、去重并保持原顺序。
func normalizeContainerNames(names []string) []string {
	out := make([]string, 0, len(names))
	seen := make(map[string]struct{}, len(names))
	for _, raw := range names {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

// GetBlockedCIDRs 从单行配置中读取永久封锁 CIDR。
func (m *Manager) GetBlockedCIDRs() ([]models.BlockedCIDR, error) {
	m.mu.RLock()
	raw := m.settings.BlockedCIDRsJSON
	m.mu.RUnlock()

	var rows []models.BlockedCIDR
	if strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &rows); err != nil {
			return nil, fmt.Errorf("解析永久封锁 CIDR 配置失败: %w", err)
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	return rows, nil
}

// SaveBlockedCIDRs 将永久封锁 CIDR 写回单行配置。
func (m *Manager) SaveBlockedCIDRs(rows []models.BlockedCIDR) error {
	data, err := json.Marshal(rows)
	if err != nil {
		return fmt.Errorf("序列化永久封锁 CIDR 失败: %w", err)
	}
	return m.updateJSONConfig(func(s *models.FirewallSettings) {
		s.BlockedCIDRsJSON = string(data)
	})
}

// GetDNSBlacklist 返回当前 DNS 黑名单文本（每行一个域名）。
func (m *Manager) GetDNSBlacklist() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.settings.DNSBlacklist
}

// SaveDNSBlacklist 校验并保存 DNS 黑名单，然后写入 Incus raw.dnsmasq。
// 数据库先落盘；Incus 写入失败时返回错误，但数据库内容保留。
func (m *Manager) SaveDNSBlacklist(raw string) ([]string, error) {
	domains, err := parseDNSDomains(raw)
	if err != nil {
		return nil, err
	}
	text := strings.Join(domains, "\n")
	if err := m.updateJSONConfig(func(s *models.FirewallSettings) {
		s.DNSBlacklist = text
	}); err != nil {
		return nil, err
	}
	applyErr := ApplyDNSBlacklist(domains)
	if m.runningNow() {
		m.syncDNSHijack()
	}
	if applyErr != nil {
		return domains, fmt.Errorf("黑名单已保存到数据库，但写入 Incus 配置失败: %w", applyErr)
	}
	return domains, nil
}

// updateJSONConfig 串行化单行配置的读取-修改-写回，只更新发生变化的 JSON 列。
func (m *Manager) updateJSONConfig(fn func(*models.FirewallSettings)) error {
	m.configMu.Lock()
	defer m.configMu.Unlock()

	m.mu.Lock()
	prev := m.settings
	s := prev
	m.mu.Unlock()

	fn(&s)
	if s.ID == 0 {
		s.ID = 1
	}
	if err := saveSettingsDiff(&s, prev); err != nil {
		return err
	}

	m.mu.Lock()
	m.settings = s
	m.mu.Unlock()
	return nil
}

// saveSettingsDiff 只把与 prev 相比发生变化的 JSON 列写回数据库。
func saveSettingsDiff(next *models.FirewallSettings, prev models.FirewallSettings) error {
	if err := next.PackJSON(); err != nil {
		return err
	}

	updates := make(map[string]interface{})
	if next.Enable != prev.Enable {
		updates["basic"] = next.Basic
	}
	if next.EnableFETV4 != prev.EnableFETV4 ||
		next.EnableFETV6 != prev.EnableFETV6 ||
		next.FETBypassMinutes != prev.FETBypassMinutes {
		updates["fet"] = next.FET
	}
	if next.EnableProxyBlock != prev.EnableProxyBlock {
		updates["proxy_block"] = next.ProxyBlock
	}
	if next.EnableProcessBlockV4 != prev.EnableProcessBlockV4 ||
		next.EnableProcessBlockV6 != prev.EnableProcessBlockV6 ||
		next.BlockProcessNames != prev.BlockProcessNames ||
		next.ProcessScanInterval != prev.ProcessScanInterval {
		updates["process_block"] = next.ProcessBlock
	}
	if next.EnableEgress != prev.EnableEgress ||
		next.DomainRoutesJSON != prev.DomainRoutesJSON ||
		!equalStringSlices(next.EgressBypass, prev.EgressBypass) {
		updates["route"] = next.Route
	}
	if next.BlockedCIDRsJSON != prev.BlockedCIDRsJSON {
		updates["manual_block"] = next.ManualBlock
	}
	if next.DNSBlacklist != prev.DNSBlacklist {
		updates["dns"] = next.DNS
	}
	if next.CNIPV4URL != prev.CNIPV4URL || next.CNIPV6URL != prev.CNIPV6URL {
		updates["cnip"] = next.CNIP
	}
	if len(updates) == 0 {
		return nil
	}
	if next.ID == 0 {
		next.ID = 1
	}
	return db.DB.Model(&models.FirewallSettings{}).Where("id = ?", next.ID).Updates(updates).Error
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
