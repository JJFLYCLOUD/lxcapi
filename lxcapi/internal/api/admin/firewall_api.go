package admin

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"lxcapi/internal/db"
	"lxcapi/internal/firewall"
	"lxcapi/models"
	"lxcapi/pkg/response"
)

// --- Firewall Detection Settings ---

// GetFirewallSettings GET /api/admin/firewall/settings
func GetFirewallSettings(c *gin.Context) {
	fw := firewall.GlobalManager
	if fw == nil {
		// manager 未初始化（极少发生），直接读库
		var s models.FirewallSettings
		if err := db.DB.First(&s).Error; err != nil {
			s = models.FirewallSettings{ID: 1, FETBlockMinutes: 60, ProcessScanInterval: 60, SettingsVersion: 1}
		}
		response.Success(c, s)
		return
	}
	response.Success(c, fw.GetSettings())
}

// PutFirewallSettings PUT /api/admin/firewall/settings
func PutFirewallSettings(c *gin.Context) {
	var req struct {
		Enable               *bool   `json:"enable"`
		EnableEgress         *bool   `json:"enable_egress"`
		EnableFETV4          *bool   `json:"enable_fet_v4"`
		EnableFETV6          *bool   `json:"enable_fet_v6"`
		FETBlockMinutes      *int    `json:"fet_block_minutes"`
		EnableProxyBlock     *bool   `json:"enable_proxy_block"`
		EnableProcessBlock   *bool   `json:"enable_process_block"` // 兼容旧客户端，等价于同时设置 V4/V6
		EnableProcessBlockV4 *bool   `json:"enable_process_block_v4"`
		EnableProcessBlockV6 *bool   `json:"enable_process_block_v6"`
		BlockProcessNames    *string `json:"block_process_names"`
		ProcessScanInterval  *int    `json:"process_scan_interval"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}

	fw := firewall.GlobalManager
	var s models.FirewallSettings
	if fw != nil {
		s = fw.GetSettings()
	} else {
		// fallback：直接读库（manager 未初始化时）
		if err := db.DB.First(&s).Error; err != nil {
			s = models.FirewallSettings{ID: 1, FETBlockMinutes: 60, ProcessScanInterval: 60, SettingsVersion: 1}
		}
	}

	s.ID = 1
	if req.Enable != nil {
		s.Enable = *req.Enable
	}
	if req.EnableEgress != nil {
		s.EnableEgress = *req.EnableEgress
	}
	if req.EnableFETV4 != nil {
		s.EnableFETV4 = *req.EnableFETV4
	}
	if req.EnableFETV6 != nil {
		s.EnableFETV6 = *req.EnableFETV6
	}
	if req.FETBlockMinutes != nil {
		s.FETBlockMinutes = *req.FETBlockMinutes
	}
	if req.EnableProxyBlock != nil {
		s.EnableProxyBlock = *req.EnableProxyBlock
	}
	if req.EnableProcessBlock != nil {
		// 旧客户端：单开关同时控制 IPv4/IPv6
		s.EnableProcessBlockV4 = *req.EnableProcessBlock
		s.EnableProcessBlockV6 = *req.EnableProcessBlock
	}
	if req.EnableProcessBlockV4 != nil {
		s.EnableProcessBlockV4 = *req.EnableProcessBlockV4
	}
	if req.EnableProcessBlockV6 != nil {
		s.EnableProcessBlockV6 = *req.EnableProcessBlockV6
	}
	// 旧字段只用于迁移，保存时始终清理
	s.EnableProcessBlock = false
	if req.BlockProcessNames != nil {
		s.BlockProcessNames = *req.BlockProcessNames
	}
	if req.ProcessScanInterval != nil {
		s.ProcessScanInterval = *req.ProcessScanInterval
	}

	if fw != nil {
		if err := fw.ApplySettings(s); err != nil {
			response.Error(c, http.StatusInternalServerError, "保存失败: "+err.Error())
			return
		}
		response.Success(c, fw.GetSettings())
	} else {
		// manager 未初始化，直接写库
		if err := db.DB.Save(&s).Error; err != nil {
			response.Error(c, http.StatusInternalServerError, "保存失败: "+err.Error())
			return
		}
		response.Success(c, s)
	}
}

// --- Domain Routes ---

// ListDomainRoutes GET /api/admin/firewall/domain-routes
func ListDomainRoutes(c *gin.Context) {
	var routes []models.DomainRoute
	if err := db.DB.Order("priority asc, id asc").Find(&routes).Error; err != nil {
		response.Error(c, http.StatusInternalServerError, "查询失败: "+err.Error())
		return
	}
	response.Success(c, routes)
}

// CreateDomainRoute POST /api/admin/firewall/domain-routes
func CreateDomainRoute(c *gin.Context) {
	var req struct {
		Name        string `json:"name" binding:"required"`
		Domains     string `json:"domains"`
		HijackCIDRs string `json:"hijack_cidrs"`
		Action      string `json:"action"`
		IPFamily    string `json:"ip_family"`
		Interface   string `json:"interface"`
		Priority    *int   `json:"priority"`
		Enabled     *bool  `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	if req.Action == "" {
		req.Action = "route"
	}
	if req.IPFamily == "" {
		req.IPFamily = "as_is"
	}
	priority := 100
	if req.Priority != nil {
		priority = *req.Priority
	}
	taken, err := domainRoutePriorityTaken(priority, 0)
	if err != nil {
		response.Error(c, http.StatusInternalServerError, "检查优先级失败: "+err.Error())
		return
	}
	if taken {
		response.Error(c, http.StatusBadRequest, fmt.Sprintf("优先级 %d 已被其他规则使用，请选择未占用的优先级", priority))
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	domainsJSON, err := models.NormalizeDomains(req.Domains)
	if err != nil {
		response.Error(c, http.StatusBadRequest, err.Error())
		return
	}
	hijackJSON, err := normalizeHijackCIDRs(req.HijackCIDRs)
	if err != nil {
		response.Error(c, http.StatusBadRequest, err.Error())
		return
	}
	dr := models.DomainRoute{
		Name:        req.Name,
		Domains:     domainsJSON,
		HijackCIDRs: hijackJSON,
		Action:      req.Action,
		IPFamily:    req.IPFamily,
		Interface:   req.Interface,
		Priority:    priority,
		Enabled:     enabled,
	}
	if err := db.DB.Create(&dr).Error; err != nil {
		response.Error(c, http.StatusInternalServerError, "创建失败: "+err.Error())
		return
	}
	if fw := firewall.GlobalManager; fw != nil {
		fw.ReloadEgressRoutes()
	}
	response.Success(c, dr)
}

// UpdateDomainRoute PUT /api/admin/firewall/domain-routes/:id
func UpdateDomainRoute(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.Error(c, http.StatusBadRequest, "无效 ID")
		return
	}
	var dr models.DomainRoute
	if err := db.DB.First(&dr, id).Error; err != nil {
		response.Error(c, http.StatusNotFound, "路由不存在")
		return
	}
	var req struct {
		Name        *string `json:"name"`
		Domains     *string `json:"domains"`
		HijackCIDRs *string `json:"hijack_cidrs"`
		Action      *string `json:"action"`
		IPFamily    *string `json:"ip_family"`
		Interface   *string `json:"interface"`
		Priority    *int    `json:"priority"`
		Enabled     *bool   `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	if req.Name != nil {
		dr.Name = *req.Name
	}
	if req.Domains != nil {
		domainsJSON, nerr := models.NormalizeDomains(*req.Domains)
		if nerr != nil {
			response.Error(c, http.StatusBadRequest, nerr.Error())
			return
		}
		dr.Domains = domainsJSON
	}
	if req.HijackCIDRs != nil {
		hijackJSON, nerr := normalizeHijackCIDRs(*req.HijackCIDRs)
		if nerr != nil {
			response.Error(c, http.StatusBadRequest, nerr.Error())
			return
		}
		dr.HijackCIDRs = hijackJSON
	}
	if req.Action != nil {
		dr.Action = *req.Action
	}
	if req.IPFamily != nil {
		dr.IPFamily = *req.IPFamily
	}
	if req.Interface != nil {
		dr.Interface = *req.Interface
	}
	if req.Priority != nil {
		taken, qerr := domainRoutePriorityTaken(*req.Priority, dr.ID)
		if qerr != nil {
			response.Error(c, http.StatusInternalServerError, "检查优先级失败: "+qerr.Error())
			return
		}
		if taken {
			response.Error(c, http.StatusBadRequest, fmt.Sprintf("优先级 %d 已被其他规则使用，请选择未占用的优先级", *req.Priority))
			return
		}
		dr.Priority = *req.Priority
	}
	if req.Enabled != nil {
		dr.Enabled = *req.Enabled
	}
	if err := db.DB.Save(&dr).Error; err != nil {
		response.Error(c, http.StatusInternalServerError, "更新失败: "+err.Error())
		return
	}
	if fw := firewall.GlobalManager; fw != nil {
		fw.ReloadEgressRoutes()
	}
	response.Success(c, dr)
}

// DeleteDomainRoute DELETE /api/admin/firewall/domain-routes/:id
func DeleteDomainRoute(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.Error(c, http.StatusBadRequest, "无效 ID")
		return
	}
	if err := db.DB.Delete(&models.DomainRoute{}, id).Error; err != nil {
		response.Error(c, http.StatusInternalServerError, "删除失败: "+err.Error())
		return
	}
	if fw := firewall.GlobalManager; fw != nil {
		fw.ReloadEgressRoutes()
	}
	response.Success(c, nil)
}

// --- Blocked CIDRs ---

// ListBlockedCIDRs GET /api/admin/firewall/blocked-cidrs
func ListBlockedCIDRs(c *gin.Context) {
	var rows []models.BlockedCIDR
	if err := db.DB.Order("id asc").Find(&rows).Error; err != nil {
		response.Error(c, http.StatusInternalServerError, "查询失败: "+err.Error())
		return
	}
	response.Success(c, rows)
}

// CreateBlockedCIDR POST /api/admin/firewall/blocked-cidrs
func CreateBlockedCIDR(c *gin.Context) {
	var req struct {
		CIDR    string `json:"cidr" binding:"required"`
		Source  string `json:"source"`
		Comment string `json:"comment"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	if req.Source == "" {
		req.Source = "manual"
	}
	cidr := strings.TrimSpace(req.CIDR)
	if _, _, err := net.ParseCIDR(cidr); err != nil {
		if ip := net.ParseIP(cidr); ip == nil {
			response.Error(c, http.StatusBadRequest, "无效的 CIDR 或 IP 地址")
			return
		}
	}
	row := models.BlockedCIDR{
		CIDR:    cidr,
		Source:  req.Source,
		Comment: req.Comment,
	}
	if err := db.DB.Create(&row).Error; err != nil {
		response.Error(c, http.StatusInternalServerError, "创建失败: "+err.Error())
		return
	}
	if fw := firewall.GlobalManager; fw != nil {
		fw.ReloadBlockedCIDRs()
	}
	response.Success(c, row)
}

// DeleteBlockedCIDR DELETE /api/admin/firewall/blocked-cidrs/:id
func DeleteBlockedCIDR(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.Error(c, http.StatusBadRequest, "无效 ID")
		return
	}
	if err := db.DB.Delete(&models.BlockedCIDR{}, id).Error; err != nil {
		response.Error(c, http.StatusInternalServerError, "删除失败: "+err.Error())
		return
	}
	if fw := firewall.GlobalManager; fw != nil {
		fw.ReloadBlockedCIDRs()
	}
	response.Success(c, nil)
}

// GetChnCurrentURLs GET /api/admin/firewall/chnroutes/current-urls
// 返回当前生效的 chnroutes2 更新源 URL。
func GetChnCurrentURLs(c *gin.Context) {
	fw := firewall.GlobalManager
	if fw == nil {
		response.Error(c, http.StatusServiceUnavailable, "防火墙未初始化")
		return
	}
	v4, v6 := fw.GetChnURLs()
	info := fw.GetCNIPCacheInfo()
	response.Success(c, gin.H{
		"v4_url":        v4,
		"v6_url":        v6,
		"v4_exists":     info.V4Exists,
		"v6_exists":     info.V6Exists,
		"v4_updated_at": info.V4UpdatedAt,
		"v6_updated_at": info.V6UpdatedAt,
	})
}

// UpdateChnRoutes POST /api/admin/firewall/chnroutes/update
// 触发从 chnroutes2 重新下载并同步 cnip4/cnip6 nftables 集合。
func UpdateChnRoutes(c *gin.Context) {
	var req struct {
		V4URL string `json:"v4_url"`
		V6URL string `json:"v6_url"`
	}
	_ = c.ShouldBindJSON(&req)
	fw := firewall.GlobalManager
	if fw == nil {
		response.Error(c, http.StatusServiceUnavailable, "防火墙未初始化")
		return
	}
	go func() {
		if err := fw.UpdateCNIPSet(req.V4URL, req.V6URL); err != nil {
			_ = err
		}
	}()
	response.Success(c, gin.H{"message": "CNIP 集合更新已在后台启动"})
}

// GetBlockedPorts GET /api/admin/firewall/blocked-ports
// 返回当前因 FET 命中而被封锁的端口、所属容器及到期时间。
// 防火墙未启用时返回空列表（不报错），前端据此判断总开关状态。
func GetBlockedPorts(c *gin.Context) {
	fw := firewall.GlobalManager
	if fw == nil {
		response.Success(c, []interface{}{})
		return
	}
	ports := fw.PausedPorts()
	containers := blockedPortContainerNames(ports)
	type portEntry struct {
		Port          int    `json:"port"`
		ContainerName string `json:"container_name"`
	}
	entries := make([]portEntry, 0, len(ports))
	for port := range ports {
		entries = append(entries, portEntry{
			Port:          port,
			ContainerName: containers[port],
		})
	}
	response.Success(c, entries)
}

// blockedPortContainerNames 根据端口映射表解析封锁端口所属容器。
// 支持 PublicPortEnd 区间；同一公网端口存在多条映射时取第一条。
func blockedPortContainerNames(ports map[int]time.Time) map[int]string {
	names := make(map[int]string, len(ports))
	if len(ports) == 0 {
		return names
	}

	var v4 []models.PortMappingV4
	var v6 []models.PortMappingV6
	db.DB.Find(&v4)
	db.DB.Find(&v6)

	assign := func(start, end int, container string) {
		if container == "" {
			return
		}
		if end < start {
			end = start
		}
		for port := range ports {
			if port < start || port > end {
				continue
			}
			if _, exists := names[port]; !exists {
				names[port] = container
			}
		}
	}
	for _, m := range v4 {
		assign(m.PublicPort, m.PublicPortEnd, m.ContainerName)
	}
	for _, m := range v6 {
		assign(m.PublicPort, m.PublicPortEnd, m.ContainerName)
	}
	return names
}

// GetDNSBlacklist GET /api/admin/firewall/dns-blacklist
// 实时读取本地 DNS 黑名单文件。
func GetDNSBlacklist(c *gin.Context) {
	domains, err := firewall.LoadDNSBlacklist()
	if err != nil {
		response.Error(c, http.StatusInternalServerError, "读取失败: "+err.Error())
		return
	}
	response.Success(c, gin.H{"domains": strings.Join(domains, "\n")})
}

// PutDNSBlacklist PUT /api/admin/firewall/dns-blacklist
// 保存到本地文件并写入 Incus raw.dnsmasq，不主动重载 dnsmasq。
func PutDNSBlacklist(c *gin.Context) {
	var req struct {
		Domains string `json:"domains"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	domains, err := firewall.SaveDNSBlacklist(req.Domains)
	if err != nil {
		response.Error(c, http.StatusInternalServerError, err.Error())
		return
	}
	response.Success(c, gin.H{
		"domains": strings.Join(domains, "\n"),
		"message": "已写入 Incus 配置，未重载 dnsmasq",
	})
}

// GetProcessBlocks GET /api/admin/firewall/process-blocks
// 返回当前被进程检测封锁的容器列表（容器名 + IPv4 + IPv6）。
func GetProcessBlocks(c *gin.Context) {
	fw := firewall.GlobalManager
	if fw == nil {
		response.Success(c, []interface{}{})
		return
	}
	response.Success(c, fw.GetProcessBlockedContainers())
}

// normalizeHijackCIDRs 校验劫持 CIDR（仅 IPv4）并规范化为 JSON 数组。
func normalizeHijackCIDRs(raw string) (string, error) {
	for _, c := range models.ParseHijackCIDRs(raw) {
		if ip, _, err := net.ParseCIDR(c); err == nil {
			if ip.To4() == nil {
				return "", fmt.Errorf("仅支持 IPv4 CIDR: %s", c)
			}
			continue
		}
		ip := net.ParseIP(c)
		if ip == nil {
			return "", fmt.Errorf("无效的 CIDR/IP: %s", c)
		}
		if ip.To4() == nil {
			return "", fmt.Errorf("仅支持 IPv4 CIDR: %s", c)
		}
	}
	return models.NormalizeHijackCIDRs(raw)
}

// domainRoutePriorityTaken 检查给定优先级是否已被其他域名路由占用。
// excludeID > 0 时排除自身（更新场景）。
func domainRoutePriorityTaken(priority int, excludeID uint) (bool, error) {
	q := db.DB.Model(&models.DomainRoute{}).Where("priority = ?", priority)
	if excludeID > 0 {
		q = q.Where("id <> ?", excludeID)
	}
	var count int64
	if err := q.Count(&count).Error; err != nil {
		return false, err
	}
	return count > 0, nil
}
