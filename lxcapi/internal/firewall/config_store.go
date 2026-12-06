package firewall

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"lxcapi/internal/db"
	"lxcapi/models"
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

// updateJSONConfig 串行化单行配置的读取-修改-写回。
func (m *Manager) updateJSONConfig(fn func(*models.FirewallSettings)) error {
	m.configMu.Lock()
	defer m.configMu.Unlock()

	m.mu.Lock()
	s := m.settings
	m.mu.Unlock()

	fn(&s)
	if s.ID == 0 {
		s.ID = 1
	}
	if err := db.DB.Save(&s).Error; err != nil {
		return err
	}

	m.mu.Lock()
	m.settings = s
	m.mu.Unlock()
	return nil
}
