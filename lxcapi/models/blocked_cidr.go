package models

import "time"

// BlockedCIDR 记录手动封锁规则。
// 规则按方向（入站/出站）、协议（tcp/udp/both）和目的端口生成 nftables 规则。
type BlockedCIDR struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	CIDR      string    `gorm:"size:50;not null" json:"cidr"`
	Direction string    `gorm:"size:20;default:'inbound'" json:"direction"` // inbound / outbound / both
	Protocol  string    `gorm:"size:10;default:'both'" json:"protocol"`     // tcp / udp / both
	Ports     string    `gorm:"size:255" json:"ports"`                      // "" 或 all = 全端口；或 "80,443,1000-2000"
	Source    string    `gorm:"size:50;not null;default:'manual'" json:"source"`
	Comment   string    `gorm:"size:255" json:"comment"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
