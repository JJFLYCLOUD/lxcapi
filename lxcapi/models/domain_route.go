package models

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// DomainRoute 配置容器出站域名分流规则。
// 匹配到规则中的域名时，按 IPFamily 重新解析 DNS 并从指定网卡出站。
type DomainRoute struct {
	ID   uint   `gorm:"primaryKey" json:"id"`
	Name string `gorm:"size:100;not null" json:"name"`
	// Domains 是 JSON 字符串数组，支持 xray 路由风格语法：
	//   "domain:example.com"  —— 匹配 example.com 及其所有子域名
	//   "full:www.example.com" —— 仅精确匹配 www.example.com
	// 裸写（无前缀）等同于 domain: 语义，旧式 *.x.com / .x.com 写法同样兼容。
	Domains string `gorm:"type:text;not null" json:"domains"`
	// HijackCIDRs 只对这些目标 IPv4 CIDR 启用 TPROXY 劫持；空表示不劫持。
	HijackCIDRs string `gorm:"type:text;not null;default:''" json:"hijack_cidrs"`
	Action      string `gorm:"size:20;not null;default:'route'" json:"action"`
	// Action 可选值：
	//   block    – 拒绝访问
	//   route    – 按 IPFamily / Interface 路由
	IPFamily string `gorm:"size:20;not null;default:'as_is'" json:"ip_family"`
	// IPFamily 可选值：
	//   as_is        – 不改变地址族（直接透传）
	//   ipv4         – 强制使用 IPv4 出站
	//   ipv6         – 强制使用 IPv6 出站
	//   prefer_ipv4  – 优先 IPv4，失败时回退 IPv6
	//   prefer_ipv6  – 优先 IPv6，失败时回退 IPv4
	Interface string    `gorm:"size:50" json:"interface"`             // 出站网卡，空=系统默认
	Priority  int       `gorm:"not null;default:100" json:"priority"` // 数值越小优先级越高（唯一，由 API 校验）
	Enabled   bool      `gorm:"not null;default:true" json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ParseDomains 将 Domains 字段解析为域名模式列表。
//
// 兼容两种历史格式：
//  1. JSON 字符串数组，如 ["domain:example.com","full:www.google.com"]
//  2. 按行或逗号分隔的纯文本，如 "domain:example.com\nfull:www.google.com"
//
// 纯文本是早期前端直接提交的格式，解析失败时按此兜底回退，避免整条路由被丢弃。
func ParseDomains(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}

	var arr []string
	if err := json.Unmarshal([]byte(raw), &arr); err == nil {
		return cleanDomains(arr)
	}

	// 回退：按换行/逗号/空白分隔
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';'
	})
	return cleanDomains(fields)
}

// NormalizeDomains 将任意输入规范化为 JSON 字符串数组，用于写入数据库。
// 空输入返回空数组 "[]"。
func NormalizeDomains(raw string) (string, error) {
	domains := ParseDomains(raw)
	if domains == nil {
		domains = []string{}
	}
	b, err := json.Marshal(domains)
	if err != nil {
		return "", fmt.Errorf("序列化域名列表失败: %w", err)
	}
	return string(b), nil
}

func cleanDomains(in []string) []string {
	out := make([]string, 0, len(in))
	for _, d := range in {
		d = strings.TrimSpace(d)
		if d != "" {
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ParseHijackCIDRs 解析劫持 CIDR 配置，兼容 JSON 数组与换行/逗号/分号分隔文本。
func ParseHijackCIDRs(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var arr []string
	if err := json.Unmarshal([]byte(raw), &arr); err == nil {
		return cleanDomains(arr)
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';'
	})
	return cleanDomains(fields)
}

// NormalizeHijackCIDRs 将任意输入规范化为 JSON 字符串数组。
func NormalizeHijackCIDRs(raw string) (string, error) {
	list := ParseHijackCIDRs(raw)
	if list == nil {
		list = []string{}
	}
	b, err := json.Marshal(list)
	if err != nil {
		return "", fmt.Errorf("序列化劫持 CIDR 失败: %w", err)
	}
	return string(b), nil
}
