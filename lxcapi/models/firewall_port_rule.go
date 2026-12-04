package models

import "time"

// FirewallPortRule 记录端口防火墙规则：
// 对入站端口启用 FET（全加密流量）检测，检测到时封锁中国 IP；
// 或无条件封锁 SOCKS/HTTP 代理协议。
type FirewallPortRule struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	PublicPort  int       `gorm:"index;not null" json:"public_port"`
	Protocol    string    `gorm:"size:10;not null;default:'tcp'" json:"protocol"` // tcp / udp / both
	Mode        string    `gorm:"size:20;not null;default:'fet_cn_block'" json:"mode"`
	// Mode 可选值：
	//   fet_cn_block   – 检测到 SS/VMess 等全加密流量时封锁中国 IP
	//   proxy_block    – 无条件封锁 SOCKS4/4a/5 和 HTTP CONNECT 代理协议
	Description string    `gorm:"size:255" json:"description"`
	Enabled     bool      `gorm:"not null;default:true" json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}
