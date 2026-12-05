package models

import "time"

// DomainRoute 配置容器出站域名分流规则。
// 匹配到规则中的域名时，按 IPFamily 重新解析 DNS 并从指定网卡出站。
type DomainRoute struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	Name        string    `gorm:"size:100;not null" json:"name"`
	// Domains 是 JSON 字符串数组，支持 xray 路由风格语法：
	//   "domain:example.com"  —— 匹配 example.com 及其所有子域名
	//   "full:www.example.com" —— 仅精确匹配 www.example.com
	// 裸写（无前缀）等同于 domain: 语义，旧式 *.x.com / .x.com 写法同样兼容。
	Domains     string    `gorm:"type:text;not null" json:"domains"`
	Action      string    `gorm:"size:20;not null;default:'route'" json:"action"`
	// Action 可选值：
	//   block    – 拒绝访问
	//   route    – 按 IPFamily / Interface 路由
	IPFamily    string    `gorm:"size:20;not null;default:'as_is'" json:"ip_family"`
	// IPFamily 可选值：
	//   as_is        – 不改变地址族（直接透传）
	//   ipv4         – 强制使用 IPv4 出站
	//   ipv6         – 强制使用 IPv6 出站
	//   prefer_ipv4  – 优先 IPv4，失败时回退 IPv6
	//   prefer_ipv6  – 优先 IPv6，失败时回退 IPv4
	Interface   string    `gorm:"size:50" json:"interface"` // 出站网卡，空=系统默认
	Priority    int       `gorm:"not null;default:100" json:"priority"` // 数值越小优先级越高
	Enabled     bool      `gorm:"not null;default:true" json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}
