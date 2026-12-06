package models

// FirewallSettings 存储防火墙全局配置（单行，ID 恒为 1）。
// 取代 config.yaml 中的 firewall 节，所有字段均可通过管理面板热更新。
type FirewallSettings struct {
	ID               uint `gorm:"primaryKey"`
	Enable           bool `gorm:"not null;default:false" json:"enable"`             // 防火墙总开关
	EnableEgress     bool `gorm:"not null;default:false" json:"enable_egress"`      // 启用出站域名分流（TPROXY）
	EnableFETV4      bool `gorm:"not null;default:false" json:"enable_fet_v4"`      // 对所有 IPv4 映射端口开启 FET 检测
	EnableFETV6      bool `gorm:"not null;default:false" json:"enable_fet_v6"`      // 对所有 IPv6 映射端口开启 FET 检测
	FETBlockMinutes  int  `gorm:"not null;default:60" json:"fet_block_minutes"`     // FET 命中封锁时长（分钟），默认 60
	EnableProxyBlock bool `gorm:"not null;default:false" json:"enable_proxy_block"` // 对所有映射端口屏蔽 SOCKS/HTTP 代理
	// EnableProcessBlock 仅用于兼容旧版本迁移；新逻辑使用 V4/V6 两个独立开关。
	EnableProcessBlock   bool   `gorm:"not null;default:false" json:"-"`
	EnableProcessBlockV4 bool   `gorm:"not null;default:false" json:"enable_process_block_v4"`                                               // 进程检测：封锁容器的中国 IPv4 访问
	EnableProcessBlockV6 bool   `gorm:"not null;default:false" json:"enable_process_block_v6"`                                               // 进程检测：封锁容器的中国 IPv6 访问
	BlockProcessNames    string `gorm:"size:500;default:'xrayr|v2bx|v2node|soga|heka|board-node|arinode|oxrift'" json:"block_process_names"` // 竖线分隔的进程名列表（包含匹配，不区分大小写）
	ProcessScanInterval  int    `gorm:"not null;default:60" json:"process_scan_interval"`                                                    // 进程检测扫描间隔（秒），默认 60
	// 以下为单行 JSON 配置：域名路由、永久封锁 CIDR、DNS 黑名单、CNIP 源 URL。
	DomainRoutesJSON string `gorm:"type:text" json:"-"`
	BlockedCIDRsJSON string `gorm:"type:text" json:"-"`
	DNSBlacklist     string `gorm:"type:text" json:"-"`
	CNIPV4URL        string `gorm:"type:text" json:"-"`
	CNIPV6URL        string `gorm:"type:text" json:"-"`
	SettingsVersion  int    `gorm:"not null;default:0" json:"-"` // 内部迁移标记
}
