package models

// FirewallSettings 存储防火墙全局配置（单行，ID 恒为 1）。
// 取代 config.yaml 中的 firewall 节，所有字段均可通过管理面板热更新。
type FirewallSettings struct {
	ID               uint   `gorm:"primaryKey"`
	Enable           bool   `gorm:"not null;default:false" json:"enable"`              // 防火墙总开关
	BridgeIface      string `gorm:"not null;default:'incusbr0'" json:"bridge_iface"`   // LXC bridge 网卡名（TPROXY 出站规则用）
	EnableEgress     bool   `gorm:"not null;default:false" json:"enable_egress"`       // 启用出站域名分流（TPROXY）
	EnableFETV4      bool   `gorm:"not null;default:false" json:"enable_fet_v4"`       // 对所有 IPv4 映射端口开启 FET 检测
	EnableFETV6      bool   `gorm:"not null;default:false" json:"enable_fet_v6"`       // 对所有 IPv6 映射端口开启 FET 检测
	FETBlockMinutes  int    `gorm:"not null;default:2" json:"fet_block_minutes"`       // FET 命中封锁时长（分钟）
	EnableProxyBlock bool   `gorm:"not null;default:false" json:"enable_proxy_block"`  // 对所有映射端口屏蔽 SOCKS/HTTP 代理
}
