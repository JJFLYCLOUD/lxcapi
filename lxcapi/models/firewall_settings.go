package models

// FirewallSettings 存储防火墙全局开关配置（单行，ID 恒为 1）。
type FirewallSettings struct {
	ID               uint `gorm:"primaryKey"`
	EnableFETV4      bool `gorm:"not null;default:false" json:"enable_fet_v4"`      // 对所有 IPv4 映射端口开启 FET 检测
	EnableFETV6      bool `gorm:"not null;default:false" json:"enable_fet_v6"`      // 对所有 IPv6 映射端口开启 FET 检测
	FETBlockMinutes  int  `gorm:"not null;default:2" json:"fet_block_minutes"`      // FET 命中封锁时长（分钟）
	EnableProxyBlock bool `gorm:"not null;default:false" json:"enable_proxy_block"` // 对所有映射端口屏蔽 SOCKS/HTTP 代理
}
