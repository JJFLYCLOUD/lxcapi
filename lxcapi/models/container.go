package models

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var containerNameRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)

// FlexInt 兼容整数和旧版布尔型 Swap 配置。
// 旧版 true 表示开启 Swap，统一按 128MB 处理；false 表示禁用（0MB）。
type FlexInt int

func (f *FlexInt) UnmarshalJSON(data []byte) error {
	raw := strings.ToLower(strings.TrimSpace(string(data)))
	switch raw {
	case "null", "":
		*f = 0
		return nil
	case "true", `"true"`:
		*f = 128
		return nil
	case "false", `"false"`:
		*f = 0
		return nil
	}

	var n int
	if err := json.Unmarshal(data, &n); err == nil {
		*f = FlexInt(n)
		return nil
	}

	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("memory_swap 必须为整数或布尔值")
	}

	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "true":
		*f = 128
		return nil
	case "false", "":
		*f = 0
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return fmt.Errorf("memory_swap 必须为整数或布尔值")
	}
	*f = FlexInt(n)
	return nil
}

func ValidateContainerName(name string) error {
	if len(name) == 0 {
		return fmt.Errorf("容器名不能为空")
	}
	if len(name) > 63 {
		return fmt.Errorf("容器名长度不能超过63个字符")
	}
	if !containerNameRegex.MatchString(name) {
		return fmt.Errorf("容器名只允许字母、数字、下划线和连字符，且必须以字母或数字开头")
	}
	return nil
}

type Container struct {
	ID           uint   `gorm:"primaryKey"`
	Name         string `gorm:"uniqueIndex;size:255"`
	Hash         string `gorm:"uniqueIndex;size:255"`
	Image        string `gorm:"size:255"`
	Password     string `gorm:"size:255"`
	Status       string `gorm:"size:50"`
	CPU          int
	Memory       int
	Disk         int
	Ingress      int
	Egress       int
	TrafficLimit int
	TrafficResetCycle string `gorm:"size:20;default:'monthly'"`
	TrafficOverAction string `gorm:"size:20;default:'frozen'"`
	TrafficOverLimitSpeed int `gorm:"column:traffic_over_limitspeed;default:0"`
	PrivateIP    string `gorm:"size:50"`
	PrivateIPv6  string `gorm:"size:100"`
	MacAddress   string `gorm:"size:50"`
	Remark       string `gorm:"size:20"`
	
	AllowNesting bool
	MemorySwap   int `gorm:"not null;default:0"` // Swap大小，单位MB
	Privileged   bool
	
	CPUAllowance    int
	IORead          int
	IOWrite         int
	ProcessesLimit  int
	
	MemoryUsageRaw uint64
	DiskUsageRaw   uint64
	TrafficUsage   float64 // 已用流量，单位GB
	RxBytes        int64   `gorm:"default:0"`
	TxBytes        int64   `gorm:"default:0"`
	TrafficOver    bool    `gorm:"column:traffic_over;default:false" json:"traffic_over"`
	LastReset      time.Time
	IPv4PoolLimit   int
	IPv4MappingLimit int
	IPv6MappingLimit int
	ReverseProxyLimit int
	ConfigJSON      string  `gorm:"type:text"`
	CreatedAtLXD    *time.Time
	LastSync        *time.Time
}

type CreateContainerRequest struct {
	Name            string `json:"name" binding:"required"`
	Password        string `json:"password"`
	Image           string `json:"image" binding:"required"`
	CPU             int    `json:"cpu"`
	Memory          int    `json:"memory"`
	Disk            int    `json:"disk"`
	Ingress         int    `json:"ingress"`
	Egress          int    `json:"egress"`
	TrafficLimit    int    `json:"traffic_limit"`
	TrafficResetCycle string `json:"traffic_reset_cycle"`
	TrafficOverAction string `json:"traffic_over_action"`
	TrafficOverLimitSpeed int `json:"traffic_over_limitspeed"`
	AllowNesting    bool   `json:"allow_nesting"`
	MemorySwap      FlexInt `json:"memory_swap"`
	Privileged      bool   `json:"privileged"`
	Remark          string `json:"remark"`
	IPv4PoolLimit    int    `json:"ipv4_pool_limit"`
	IPv4MappingLimit int    `json:"ipv4_mapping_limit"`
	IPv6MappingLimit int    `json:"ipv6_mapping_limit"`
	ReverseProxyLimit int   `json:"reverse_proxy_limit"`
	CPUAllowance     int    `json:"cpu_allowance"`
	IORead          int    `json:"io_read"`
	IOWrite         int    `json:"io_write"`
	ProcessesLimit  int    `json:"processes_limit"`
}

type UpdateContainerConfigRequest struct {
	CPU               *int    `json:"cpu"`
	Memory            *int    `json:"memory"`
	Disk              *int    `json:"disk"`
	Ingress           *int    `json:"ingress"`
	Egress            *int    `json:"egress"`
	CPUAllowance      *int    `json:"cpu_allowance"`
	IORead            *int    `json:"io_read"`
	IOWrite           *int    `json:"io_write"`
	ProcessesLimit    *int    `json:"processes_limit"`
	TrafficLimit      *int    `json:"traffic_limit"`
	TrafficResetCycle *string `json:"traffic_reset_cycle"`
	TrafficOverAction *string `json:"traffic_over_action"`
	TrafficOverLimitSpeed *int `json:"traffic_over_limitspeed"`
	IPv4PoolLimit     *int    `json:"ipv4_pool_limit"`
	IPv4MappingLimit  *int    `json:"ipv4_mapping_limit"`
	IPv6MappingLimit  *int    `json:"ipv6_mapping_limit"`
	ReverseProxyLimit *int    `json:"reverse_proxy_limit"`
	Remark            *string `json:"remark"`
	Privileged        *bool   `json:"privileged"`
	MemorySwap        *FlexInt `json:"memory_swap"`
	AllowNesting      *bool   `json:"allow_nesting"`
}

