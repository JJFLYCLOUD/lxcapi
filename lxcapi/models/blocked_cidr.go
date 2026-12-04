package models

import "time"

// BlockedCIDR 记录被封锁的 IP 段。
// 这些 CIDR 会被写入 nftables lxcfilter 表，拒绝其访问受保护的入站端口。
type BlockedCIDR struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	CIDR      string    `gorm:"size:50;uniqueIndex;not null" json:"cidr"`
	Source    string    `gorm:"size:50;not null;default:'manual'" json:"source"`
	// Source 可选值：manual（手动添加）、geoip_cn（从 GeoIP 数据源加载）
	Comment   string    `gorm:"size:255" json:"comment"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
