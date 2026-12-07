package models

import (
	"encoding/json"
	"fmt"
	"strings"

	"gorm.io/gorm"
)

// DefaultBlockProcessNames 进程检测的默认目标进程名。
const DefaultBlockProcessNames = "xrayr|v2bx|v2node|soga|heka|board-node|arinode|oxrift"

const (
	defaultFETBypassMinutes    = 60
	defaultProcessScanInterval = 60
)

// FirewallSettings 存储防火墙全局配置（单行，ID 恒为 1）。
//
// 数据库只保存按功能分组的 JSON 列；下方扁平字段用于运行时和 API，
// 通过 BeforeSave / AfterFind 与 JSON 列自动互转。
type FirewallSettings struct {
	ID uint `gorm:"primaryKey"`

	// ---- 运行时 / API 字段（不直接映射数据库列）----
	Enable               bool     `gorm:"-" json:"enable"`                  // 防火墙总开关
	EnableEgress         bool     `gorm:"-" json:"enable_egress"`           // 启用出站域名分流（TPROXY）
	EnableFETV4          bool     `gorm:"-" json:"enable_fet_v4"`           // IPv4 映射端口 FET 检测
	EnableFETV6          bool     `gorm:"-" json:"enable_fet_v6"`           // IPv6 映射端口 FET 检测
	FETBypassMinutes     int      `gorm:"-" json:"fet_bypass_minutes"`      // FET 拉黑/白名单冷却时长（分钟）
	EnableProxyBlock     bool     `gorm:"-" json:"enable_proxy_block"`      // 屏蔽 SOCKS/HTTP 代理
	EnableProcessBlock   bool     `gorm:"-" json:"-"`                       // 旧兼容字段，不持久化
	EnableProcessBlockV4 bool     `gorm:"-" json:"enable_process_block_v4"` // 进程检测封锁 IPv4
	EnableProcessBlockV6 bool     `gorm:"-" json:"enable_process_block_v6"` // 进程检测封锁 IPv6
	BlockProcessNames    string   `gorm:"-" json:"block_process_names"`     // 竖线分隔的进程名
	ProcessScanInterval  int      `gorm:"-" json:"process_scan_interval"`   // 扫描间隔（秒）
	DomainRoutesJSON     string   `gorm:"-" json:"-"`                       // 域名路由 JSON 数组
	EgressBypass         []string `gorm:"-" json:"-"`                       // 出站分流容器白名单（容器名）
	BlockedCIDRsJSON     string   `gorm:"-" json:"-"`                       // 手动封锁 CIDR JSON 数组
	DNSBlacklist         string   `gorm:"-" json:"-"`                       // 每行一个域名
	CNIPV4URL            string   `gorm:"-" json:"-"`                       // CNIP IPv4 源 URL
	CNIPV6URL            string   `gorm:"-" json:"-"`                       // CNIP IPv6 源 URL

	// ---- 数据库 JSON 列 ----
	Basic        string `gorm:"column:basic;type:text" json:"-"`
	FET          string `gorm:"column:fet;type:text" json:"-"`
	ProxyBlock   string `gorm:"column:proxy_block;type:text" json:"-"`
	ProcessBlock string `gorm:"column:process_block;type:text" json:"-"`
	Route        string `gorm:"column:route;type:text" json:"-"`
	ManualBlock  string `gorm:"column:manual_block;type:text" json:"-"`
	DNS          string `gorm:"column:dns;type:text" json:"-"`
	CNIP         string `gorm:"column:cnip;type:text" json:"-"`
}

type firewallBasicConfig struct {
	Enable bool `json:"enable"`
}

type firewallFETConfig struct {
	V4            bool `json:"v4"`
	V6            bool `json:"v6"`
	BypassMinutes int  `json:"bypass_minutes"`
	// BlockMinutes 兼容旧配置；读取时回退，写出时省略。
	BlockMinutes int `json:"block_minutes,omitempty"`
}

type firewallProxyBlockConfig struct {
	Block bool `json:"block"`
}

type firewallProcessBlockConfig struct {
	V4           bool   `json:"v4"`
	V6           bool   `json:"v6"`
	Names        string `json:"names"`
	ScanInterval int    `json:"scan_interval"`
}

type firewallRouteConfig struct {
	Enable bool            `json:"enable"`
	Rules  json.RawMessage `json:"rules"`
	Bypass []string        `json:"bypass"`
}

type firewallManualBlockConfig struct {
	Rules json.RawMessage `json:"rules"`
}

type firewallDNSConfig struct {
	Blacklist []string `json:"blacklist"`
}

type firewallCNIPConfig struct {
	V4URL string `json:"v4_url"`
	V6URL string `json:"v6_url"`
}

// BeforeSave 将扁平运行时字段打包到 JSON 列。
func (s *FirewallSettings) BeforeSave(tx *gorm.DB) error {
	return s.packJSON()
}

// PackJSON 将扁平字段打包到 JSON 存储字段，供只更新部分列的写入使用。
func (s *FirewallSettings) PackJSON() error {
	return s.packJSON()
}

// AfterFind 将 JSON 列解包到扁平运行时字段。
func (s *FirewallSettings) AfterFind(tx *gorm.DB) error {
	return s.unpackJSON()
}

func (s *FirewallSettings) packJSON() error {
	if s.FETBypassMinutes <= 0 {
		s.FETBypassMinutes = defaultFETBypassMinutes
	}
	if s.ProcessScanInterval <= 0 {
		s.ProcessScanInterval = defaultProcessScanInterval
	}
	if strings.TrimSpace(s.BlockProcessNames) == "" {
		s.BlockProcessNames = DefaultBlockProcessNames
	}

	routeRules := rawJSONArray(s.DomainRoutesJSON)
	blockRules := rawJSONArray(s.BlockedCIDRsJSON)
	bypass := s.EgressBypass
	if bypass == nil {
		bypass = []string{}
	}

	values := []struct {
		dst   *string
		value interface{}
	}{
		{&s.Basic, firewallBasicConfig{Enable: s.Enable}},
		{&s.FET, firewallFETConfig{V4: s.EnableFETV4, V6: s.EnableFETV6, BypassMinutes: s.FETBypassMinutes}},
		{&s.ProxyBlock, firewallProxyBlockConfig{Block: s.EnableProxyBlock}},
		{&s.ProcessBlock, firewallProcessBlockConfig{
			V4:           s.EnableProcessBlockV4,
			V6:           s.EnableProcessBlockV6,
			Names:        s.BlockProcessNames,
			ScanInterval: s.ProcessScanInterval,
		}},
		{&s.Route, firewallRouteConfig{Enable: s.EnableEgress, Rules: routeRules, Bypass: bypass}},
		{&s.ManualBlock, firewallManualBlockConfig{Rules: blockRules}},
		{&s.DNS, firewallDNSConfig{Blacklist: splitLines(s.DNSBlacklist)}},
		{&s.CNIP, firewallCNIPConfig{V4URL: s.CNIPV4URL, V6URL: s.CNIPV6URL}},
	}
	for _, item := range values {
		data, err := json.Marshal(item.value)
		if err != nil {
			return fmt.Errorf("序列化防火墙配置失败: %w", err)
		}
		*item.dst = string(data)
	}
	return nil
}

func (s *FirewallSettings) unpackJSON() error {
	// 先写入默认值，JSON 缺字段或为空时使用默认。
	s.Enable = false
	s.EnableEgress = false
	s.EnableFETV4 = false
	s.EnableFETV6 = false
	s.FETBypassMinutes = defaultFETBypassMinutes
	s.EnableProxyBlock = false
	s.EnableProcessBlock = false
	s.EnableProcessBlockV4 = false
	s.EnableProcessBlockV6 = false
	s.BlockProcessNames = DefaultBlockProcessNames
	s.ProcessScanInterval = defaultProcessScanInterval
	s.DomainRoutesJSON = "[]"
	s.EgressBypass = []string{}
	s.BlockedCIDRsJSON = "[]"
	s.DNSBlacklist = ""
	s.CNIPV4URL = ""
	s.CNIPV6URL = ""

	if raw := strings.TrimSpace(s.Basic); raw != "" {
		var c firewallBasicConfig
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return fmt.Errorf("解析防火墙 basic 配置失败: %w", err)
		}
		s.Enable = c.Enable
	}

	if raw := strings.TrimSpace(s.FET); raw != "" {
		var c firewallFETConfig
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return fmt.Errorf("解析防火墙 fet 配置失败: %w", err)
		}
		s.EnableFETV4 = c.V4
		s.EnableFETV6 = c.V6
		if c.BypassMinutes > 0 {
			s.FETBypassMinutes = c.BypassMinutes
		} else if c.BlockMinutes > 0 {
			s.FETBypassMinutes = c.BlockMinutes
		}
	}

	if raw := strings.TrimSpace(s.ProxyBlock); raw != "" {
		var c firewallProxyBlockConfig
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return fmt.Errorf("解析防火墙 proxy_block 配置失败: %w", err)
		}
		s.EnableProxyBlock = c.Block
	}

	if raw := strings.TrimSpace(s.ProcessBlock); raw != "" {
		var c firewallProcessBlockConfig
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return fmt.Errorf("解析防火墙 process_block 配置失败: %w", err)
		}
		s.EnableProcessBlockV4 = c.V4
		s.EnableProcessBlockV6 = c.V6
		if strings.TrimSpace(c.Names) != "" {
			s.BlockProcessNames = c.Names
		}
		if c.ScanInterval > 0 {
			s.ProcessScanInterval = c.ScanInterval
		}
	}

	if raw := strings.TrimSpace(s.Route); raw != "" {
		var c firewallRouteConfig
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return fmt.Errorf("解析防火墙 route 配置失败: %w", err)
		}
		s.EnableEgress = c.Enable
		s.DomainRoutesJSON = rawJSONString(c.Rules)
		if c.Bypass != nil {
			s.EgressBypass = c.Bypass
		}
	}

	if raw := strings.TrimSpace(s.ManualBlock); raw != "" {
		var c firewallManualBlockConfig
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return fmt.Errorf("解析防火墙 manual_block 配置失败: %w", err)
		}
		s.BlockedCIDRsJSON = rawJSONString(c.Rules)
	}

	if raw := strings.TrimSpace(s.DNS); raw != "" {
		var c firewallDNSConfig
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return fmt.Errorf("解析防火墙 dns 配置失败: %w", err)
		}
		s.DNSBlacklist = strings.Join(c.Blacklist, "\n")
	}

	if raw := strings.TrimSpace(s.CNIP); raw != "" {
		var c firewallCNIPConfig
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return fmt.Errorf("解析防火墙 cnip 配置失败: %w", err)
		}
		s.CNIPV4URL = c.V4URL
		s.CNIPV6URL = c.V6URL
	}
	return nil
}

// rawJSONArray 返回合法的 JSON 数组原文，空值或非法值回退为 []。
func rawJSONArray(raw string) json.RawMessage {
	raw = strings.TrimSpace(raw)
	if raw == "" || !json.Valid([]byte(raw)) {
		return json.RawMessage("[]")
	}
	return json.RawMessage(raw)
}

// rawJSONString 将 JSON 数组原文转为字符串，空值回退为 []。
func rawJSONString(raw json.RawMessage) string {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" || !json.Valid(raw) {
		return "[]"
	}
	return string(raw)
}

// splitLines 按行拆分文本，去除空行。
func splitLines(text string) []string {
	out := make([]string, 0)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}
