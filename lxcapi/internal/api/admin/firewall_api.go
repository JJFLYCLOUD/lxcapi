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
			s = models.FirewallSettings{ID: 1, FETBypassMinutes: 60, ProcessScanInterval: 60, BlockProcessNames: models.DefaultBlockProcessNames}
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
		FETBypassMinutes     *int    `json:"fet_bypass_minutes"`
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
			s = models.FirewallSettings{ID: 1, FETBypassMinutes: 60, ProcessScanInterval: 60, BlockProcessNames: models.DefaultBlockProcessNames}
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
	if req.FETBypassMinutes != nil {
		s.FETBypassMinutes = *req.FETBypassMinutes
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
	fw := firewall.GlobalManager
	if fw == nil {
		response.Success(c, []models.DomainRoute{})
		return
	}
	routes, err := fw.GetDomainRoutes()
	if err != nil {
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
	fw := firewall.GlobalManager
	if fw == nil {
		response.Error(c, http.StatusServiceUnavailable, "防火墙未初始化")
		return
	}
	routes, err := fw.GetDomainRoutes()
	if err != nil {
		response.Error(c, http.StatusInternalServerError, "读取路由失败: "+err.Error())
		return
	}
	if domainRoutePriorityTaken(routes, priority, 0) {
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
		ID:          nextDomainRouteID(routes),
		Name:        req.Name,
		Domains:     domainsJSON,
		HijackCIDRs: hijackJSON,
		Action:      req.Action,
		IPFamily:    req.IPFamily,
		Interface:   req.Interface,
		Priority:    priority,
		Enabled:     enabled,
	}
	routes = append(routes, dr)
	if err := fw.SaveDomainRoutes(routes); err != nil {
		response.Error(c, http.StatusInternalServerError, "创建失败: "+err.Error())
		return
	}
	fw.ReloadEgressRoutes()
	response.Success(c, dr)
}

// UpdateDomainRoute PUT /api/admin/firewall/domain-routes/:id
func UpdateDomainRoute(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.Error(c, http.StatusBadRequest, "无效 ID")
		return
	}
	fw := firewall.GlobalManager
	if fw == nil {
		response.Error(c, http.StatusServiceUnavailable, "防火墙未初始化")
		return
	}
	routes, err := fw.GetDomainRoutes()
	if err != nil {
		response.Error(c, http.StatusInternalServerError, "读取路由失败: "+err.Error())
		return
	}
	idx := -1
	for i := range routes {
		if routes[i].ID == uint(id) {
			idx = i
			break
		}
	}
	if idx < 0 {
		response.Error(c, http.StatusNotFound, "路由不存在")
		return
	}
	dr := &routes[idx]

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
		if domainRoutePriorityTaken(routes, *req.Priority, dr.ID) {
			response.Error(c, http.StatusBadRequest, fmt.Sprintf("优先级 %d 已被其他规则使用，请选择未占用的优先级", *req.Priority))
			return
		}
		dr.Priority = *req.Priority
	}
	if req.Enabled != nil {
		dr.Enabled = *req.Enabled
	}
	if err := fw.SaveDomainRoutes(routes); err != nil {
		response.Error(c, http.StatusInternalServerError, "更新失败: "+err.Error())
		return
	}
	fw.ReloadEgressRoutes()
	response.Success(c, *dr)
}

// DeleteDomainRoute DELETE /api/admin/firewall/domain-routes/:id
func DeleteDomainRoute(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.Error(c, http.StatusBadRequest, "无效 ID")
		return
	}
	fw := firewall.GlobalManager
	if fw == nil {
		response.Error(c, http.StatusServiceUnavailable, "防火墙未初始化")
		return
	}
	routes, err := fw.GetDomainRoutes()
	if err != nil {
		response.Error(c, http.StatusInternalServerError, "读取路由失败: "+err.Error())
		return
	}
	out := routes[:0]
	for _, r := range routes {
		if r.ID != uint(id) {
			out = append(out, r)
		}
	}
	if err := fw.SaveDomainRoutes(out); err != nil {
		response.Error(c, http.StatusInternalServerError, "删除失败: "+err.Error())
		return
	}
	fw.ReloadEgressRoutes()
	response.Success(c, nil)
}

// GetEgressBypass GET /api/admin/firewall/egress-bypass
// 返回出站域名分流的容器白名单（容器名）及解析到的 private_ip。
func GetEgressBypass(c *gin.Context) {
	fw := firewall.GlobalManager
	if fw == nil {
		response.Success(c, gin.H{"containers": "", "resolved": map[string]string{}})
		return
	}
	names := fw.GetEgressBypass()
	response.Success(c, gin.H{
		"containers": strings.Join(names, "\n"),
		"resolved":   fw.ResolveEgressBypass(),
	})
}

// PutEgressBypass PUT /api/admin/firewall/egress-bypass
// 保存容器名白名单，并在保存时解析一次 containers.private_ip。
func PutEgressBypass(c *gin.Context) {
	var req struct {
		Containers string `json:"containers"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	fw := firewall.GlobalManager
	if fw == nil {
		response.Error(c, http.StatusServiceUnavailable, "防火墙未初始化")
		return
	}
	names := parseContainerNames(req.Containers)
	resolved, err := fw.SaveEgressBypass(names)
	if err != nil {
		response.Error(c, http.StatusBadRequest, err.Error())
		return
	}
	response.Success(c, gin.H{
		"containers": strings.Join(names, "\n"),
		"resolved":   resolved,
		"message":    "已保存配置",
	})
}

// --- Blocked CIDRs ---

// ListBlockedCIDRs GET /api/admin/firewall/blocked-cidrs
func ListBlockedCIDRs(c *gin.Context) {
	fw := firewall.GlobalManager
	if fw == nil {
		response.Success(c, []models.BlockedCIDR{})
		return
	}
	rows, err := fw.GetBlockedCIDRs()
	if err != nil {
		response.Error(c, http.StatusInternalServerError, "查询失败: "+err.Error())
		return
	}
	response.Success(c, rows)
}

// CreateBlockedCIDR POST /api/admin/firewall/blocked-cidrs
func CreateBlockedCIDR(c *gin.Context) {
	var req struct {
		CIDR      string `json:"cidr" binding:"required"`
		Direction string `json:"direction"`
		Protocol  string `json:"protocol"`
		Ports     string `json:"ports"`
		Source    string `json:"source"`
		Comment   string `json:"comment"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	if req.Source == "" {
		req.Source = "manual"
	}
	cidrs, err := parseBlockedCIDRs(req.CIDR)
	if err != nil {
		response.Error(c, http.StatusBadRequest, err.Error())
		return
	}
	direction, protocol, ports, err := normalizeBlockedRule(req.Direction, req.Protocol, req.Ports)
	if err != nil {
		response.Error(c, http.StatusBadRequest, err.Error())
		return
	}
	fw := firewall.GlobalManager
	if fw == nil {
		response.Error(c, http.StatusServiceUnavailable, "防火墙未初始化")
		return
	}
	rows, err := fw.GetBlockedCIDRs()
	if err != nil {
		response.Error(c, http.StatusInternalServerError, "读取封锁名单失败: "+err.Error())
		return
	}
	nextID := nextBlockedCIDRID(rows)
	var added []models.BlockedCIDR
	for _, cidr := range cidrs {
		row := models.BlockedCIDR{
			ID:        nextID,
			CIDR:      cidr,
			Direction: direction,
			Protocol:  protocol,
			Ports:     ports,
			Source:    req.Source,
			Comment:   req.Comment,
		}
		nextID++
		rows = append(rows, row)
		added = append(added, row)
	}
	if err := fw.SaveBlockedCIDRs(rows); err != nil {
		response.Error(c, http.StatusInternalServerError, "创建失败: "+err.Error())
		return
	}
	fw.ReloadBlockedCIDRs()
	response.Success(c, added)
}

// UpdateBlockedCIDR PUT /api/admin/firewall/blocked-cidrs/:id
func UpdateBlockedCIDR(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.Error(c, http.StatusBadRequest, "无效 ID")
		return
	}
	var req struct {
		CIDR      *string `json:"cidr"`
		Direction *string `json:"direction"`
		Protocol  *string `json:"protocol"`
		Ports     *string `json:"ports"`
		Source    *string `json:"source"`
		Comment   *string `json:"comment"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	fw := firewall.GlobalManager
	if fw == nil {
		response.Error(c, http.StatusServiceUnavailable, "防火墙未初始化")
		return
	}
	rows, err := fw.GetBlockedCIDRs()
	if err != nil {
		response.Error(c, http.StatusInternalServerError, "读取封锁名单失败: "+err.Error())
		return
	}
	idx := -1
	for i := range rows {
		if rows[i].ID == uint(id) {
			idx = i
			break
		}
	}
	if idx < 0 {
		response.Error(c, http.StatusNotFound, "规则不存在")
		return
	}
	row := &rows[idx]

	var cidrs []string
	if req.CIDR != nil {
		parsed, perr := parseBlockedCIDRs(*req.CIDR)
		if perr != nil {
			response.Error(c, http.StatusBadRequest, perr.Error())
			return
		}
		cidrs = parsed
	} else {
		cidrs = []string{row.CIDR}
	}
	direction, protocol, ports, err := normalizeBlockedRule(
		derefString(req.Direction, row.Direction),
		derefString(req.Protocol, row.Protocol),
		derefString(req.Ports, row.Ports),
	)
	if err != nil {
		response.Error(c, http.StatusBadRequest, err.Error())
		return
	}
	source := row.Source
	if req.Source != nil {
		source = *req.Source
	}
	comment := row.Comment
	if req.Comment != nil {
		comment = *req.Comment
	}

	row.CIDR = cidrs[0]
	row.Direction = direction
	row.Protocol = protocol
	row.Ports = ports
	row.Source = source
	row.Comment = comment

	if len(cidrs) > 1 {
		nextID := nextBlockedCIDRID(rows)
		for _, cidr := range cidrs[1:] {
			rows = append(rows, models.BlockedCIDR{
				ID:        nextID,
				CIDR:      cidr,
				Direction: direction,
				Protocol:  protocol,
				Ports:     ports,
				Source:    source,
				Comment:   comment,
			})
			nextID++
		}
	}
	if err := fw.SaveBlockedCIDRs(rows); err != nil {
		response.Error(c, http.StatusInternalServerError, "更新失败: "+err.Error())
		return
	}
	fw.ReloadBlockedCIDRs()
	response.Success(c, *row)
}

func derefString(v *string, fallback string) string {
	if v != nil {
		return *v
	}
	return fallback
}

// DeleteBlockedCIDR DELETE /api/admin/firewall/blocked-cidrs/:id
func DeleteBlockedCIDR(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.Error(c, http.StatusBadRequest, "无效 ID")
		return
	}
	fw := firewall.GlobalManager
	if fw == nil {
		response.Error(c, http.StatusServiceUnavailable, "防火墙未初始化")
		return
	}
	rows, err := fw.GetBlockedCIDRs()
	if err != nil {
		response.Error(c, http.StatusInternalServerError, "读取封锁名单失败: "+err.Error())
		return
	}
	out := rows[:0]
	for _, r := range rows {
		if r.ID != uint(id) {
			out = append(out, r)
		}
	}
	if err := fw.SaveBlockedCIDRs(out); err != nil {
		response.Error(c, http.StatusInternalServerError, "删除失败: "+err.Error())
		return
	}
	fw.ReloadBlockedCIDRs()
	response.Success(c, nil)
}

// ClearBlockedCIDRs DELETE /api/admin/firewall/blocked-cidrs
// 清空全部手动封锁规则。
func ClearBlockedCIDRs(c *gin.Context) {
	fw := firewall.GlobalManager
	if fw == nil {
		response.Error(c, http.StatusServiceUnavailable, "防火墙未初始化")
		return
	}
	if err := fw.SaveBlockedCIDRs([]models.BlockedCIDR{}); err != nil {
		response.Error(c, http.StatusInternalServerError, "清空失败: "+err.Error())
		return
	}
	fw.ReloadBlockedCIDRs()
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
// 返回当前 FET 拉黑或白名单冷却中的端口、状态、所属容器及到期时间。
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
		Port          int       `json:"port"`
		ContainerName string    `json:"container_name"`
		Status        string    `json:"status"`
		ExpiresAt     time.Time `json:"expires_at"`
	}
	entries := make([]portEntry, 0, len(ports))
	for port, info := range ports {
		status := "clean"
		if info.Blocked {
			status = "blocked"
		}
		entries = append(entries, portEntry{
			Port:          port,
			ContainerName: containers[port],
			Status:        status,
			ExpiresAt:     info.ExpiresAt,
		})
	}
	response.Success(c, entries)
}

// blockedPortContainerNames 根据端口映射表解析封锁端口所属容器。
// 支持 PublicPortEnd 区间；同一公网端口存在多条映射时取第一条。
func blockedPortContainerNames(ports map[int]firewall.PausedPort) map[int]string {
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
// 从单行配置中读取 DNS 黑名单。
func GetDNSBlacklist(c *gin.Context) {
	fw := firewall.GlobalManager
	if fw == nil {
		response.Success(c, gin.H{"domains": ""})
		return
	}
	response.Success(c, gin.H{"domains": fw.GetDNSBlacklist()})
}

// PutDNSBlacklist PUT /api/admin/firewall/dns-blacklist
// 保存到数据库单行配置，并写入 Incus raw.dnsmasq；不主动重载 dnsmasq。
func PutDNSBlacklist(c *gin.Context) {
	var req struct {
		Domains string `json:"domains"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	fw := firewall.GlobalManager
	if fw == nil {
		response.Error(c, http.StatusServiceUnavailable, "防火墙未初始化")
		return
	}
	domains, err := fw.SaveDNSBlacklist(req.Domains)
	if err != nil {
		response.Error(c, http.StatusInternalServerError, err.Error())
		return
	}
	response.Success(c, gin.H{
		"domains": strings.Join(domains, "\n"),
		"message": "已保存配置",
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

// parseContainerNames 解析每行/逗号/分号分隔的容器名并去重。
func parseContainerNames(raw string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';'
	}) {
		name := strings.TrimSpace(part)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

// normalizeBlockedRule 校验方向、协议和端口，返回规范化值。
func normalizeBlockedRule(direction, protocol, ports string) (string, string, string, error) {
	direction = strings.ToLower(strings.TrimSpace(direction))
	if direction == "" {
		direction = "inbound"
	}
	switch direction {
	case "inbound", "outbound", "both":
	default:
		return "", "", "", fmt.Errorf("无效方向: %s", direction)
	}

	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if protocol == "" {
		protocol = "both"
	}
	switch protocol {
	case "tcp", "udp", "both":
	default:
		return "", "", "", fmt.Errorf("无效协议: %s", protocol)
	}

	ports = strings.ToLower(strings.TrimSpace(ports))
	if ports == "" || ports == "all" {
		return direction, protocol, "all", nil
	}

	var normalized []string
	for _, part := range strings.FieldsFunc(ports, func(r rune) bool {
		return r == ',' || r == ';' || r == ' '
	}) {
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			start, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			end, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
				return "", "", "", fmt.Errorf("无效端口范围: %s", part)
			}
			normalized = append(normalized, fmt.Sprintf("%d-%d", start, end))
			continue
		}
		port, err := strconv.Atoi(part)
		if err != nil || port < 1 || port > 65535 {
			return "", "", "", fmt.Errorf("无效端口: %s", part)
		}
		normalized = append(normalized, fmt.Sprintf("%d", port))
	}
	if len(normalized) == 0 {
		return direction, protocol, "all", nil
	}
	return direction, protocol, strings.Join(normalized, ","), nil
}

// parseBlockedCIDRs 解析多行 CIDR 输入（支持换行、逗号、分号分隔）并校验。
func parseBlockedCIDRs(raw string) ([]string, error) {
	seen := make(map[string]struct{})
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';'
	}) {
		cidr := strings.TrimSpace(part)
		if cidr == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			if ip := net.ParseIP(cidr); ip == nil {
				return nil, fmt.Errorf("无效的 CIDR 或 IP 地址: %s", cidr)
			}
		}
		if _, ok := seen[cidr]; ok {
			continue
		}
		seen[cidr] = struct{}{}
		out = append(out, cidr)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("至少填写一个 CIDR")
	}
	return out, nil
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
func domainRoutePriorityTaken(routes []models.DomainRoute, priority int, excludeID uint) bool {
	for _, r := range routes {
		if r.ID == excludeID {
			continue
		}
		if r.Priority == priority {
			return true
		}
	}
	return false
}

func nextDomainRouteID(routes []models.DomainRoute) uint {
	var maxID uint
	for _, r := range routes {
		if r.ID > maxID {
			maxID = r.ID
		}
	}
	return maxID + 1
}

func nextBlockedCIDRID(rows []models.BlockedCIDR) uint {
	var maxID uint
	for _, r := range rows {
		if r.ID > maxID {
			maxID = r.ID
		}
	}
	return maxID + 1
}
