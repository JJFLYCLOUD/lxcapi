package models

// FirewallSettings 存储防火墙全局配置（单行，ID 恒为 1）。
// 取代 config.yaml 中的 firewall 节，所有字段均可通过管理面板热更新。
type FirewallSettings struct {
	ID                  uint   `gorm:"primaryKey"`
	Enable              bool   `gorm:"not null;default:false" json:"enable"`                                                                // 防火墙总开关
	EnableEgress        bool   `gorm:"not null;default:false" json:"enable_egress"`                                                         // 启用出站域名分流（TPROXY）
	EnableFETV4         bool   `gorm:"not null;default:false" json:"enable_fet_v4"`                                                         // 对所有 IPv4 映射端口开启 FET 检测
	EnableFETV6         bool   `gorm:"not null;default:false" json:"enable_fet_v6"`                                                         // 对所有 IPv6 映射端口开启 FET 检测
	FETBlockMinutes     int    `gorm:"not null;default:2" json:"fet_block_minutes"`                                                         // FET 命中封锁时长（分钟）
	EnableProxyBlock    bool   `gorm:"not null;default:false" json:"enable_proxy_block"`                                                    // 对所有映射端口屏蔽 SOCKS/HTTP 代理
	EnableProcessBlock  bool   `gorm:"not null;default:false" json:"enable_process_block"`                                                  // 进程检测：发现指定进程则封锁该容器中国 IP 访问
	BlockProcessNames   string `gorm:"size:500;default:'xrayr|v2bx|v2node|soga|heka|board-node|arinode|oxrift'" json:"block_process_names"` // 竖线分隔的进程名列表（包含匹配，不区分大小写）
	ProcessScanInterval int    `gorm:"not null;default:60" json:"process_scan_interval"`                                                    // 进程检测扫描间隔（秒），默认 60
}
