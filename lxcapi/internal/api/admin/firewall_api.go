package admin

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"lxcapi/internal/db"
	"lxcapi/internal/firewall"
	"lxcapi/models"
	"lxcapi/pkg/response"
)

// --- Firewall Port Rules ---

// ListFirewallPortRules GET /api/admin/firewall/port-rules
func ListFirewallPortRules(c *gin.Context) {
	var rules []models.FirewallPortRule
	if err := db.DB.Order("id asc").Find(&rules).Error; err != nil {
		response.Error(c, http.StatusInternalServerError, "查询失败: "+err.Error())
		return
	}
	response.Success(c, rules)
}

// CreateFirewallPortRule POST /api/admin/firewall/port-rules
func CreateFirewallPortRule(c *gin.Context) {
	var req struct {
		PublicPort  int    `json:"public_port" binding:"required"`
		Protocol    string `json:"protocol"`
		Mode        string `json:"mode"`
		Description string `json:"description"`
		Enabled     *bool  `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	if req.Protocol == "" {
		req.Protocol = "tcp"
	}
	if req.Mode == "" {
		req.Mode = "fet_cn_block"
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	rule := models.FirewallPortRule{
		PublicPort:  req.PublicPort,
		Protocol:    req.Protocol,
		Mode:        req.Mode,
		Description: req.Description,
		Enabled:     enabled,
	}
	if err := db.DB.Create(&rule).Error; err != nil {
		response.Error(c, http.StatusInternalServerError, "创建失败: "+err.Error())
		return
	}
	if fw := firewall.GlobalManager; fw != nil {
		fw.ReloadAll()
	}
	response.Success(c, rule)
}

// UpdateFirewallPortRule PUT /api/admin/firewall/port-rules/:id
func UpdateFirewallPortRule(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.Error(c, http.StatusBadRequest, "无效 ID")
		return
	}
	var rule models.FirewallPortRule
	if err := db.DB.First(&rule, id).Error; err != nil {
		response.Error(c, http.StatusNotFound, "规则不存在")
		return
	}
	var req struct {
		PublicPort  *int    `json:"public_port"`
		Protocol    *string `json:"protocol"`
		Mode        *string `json:"mode"`
		Description *string `json:"description"`
		Enabled     *bool   `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	if req.PublicPort != nil {
		rule.PublicPort = *req.PublicPort
	}
	if req.Protocol != nil {
		rule.Protocol = *req.Protocol
	}
	if req.Mode != nil {
		rule.Mode = *req.Mode
	}
	if req.Description != nil {
		rule.Description = *req.Description
	}
	if req.Enabled != nil {
		rule.Enabled = *req.Enabled
	}
	if err := db.DB.Save(&rule).Error; err != nil {
		response.Error(c, http.StatusInternalServerError, "更新失败: "+err.Error())
		return
	}
	if fw := firewall.GlobalManager; fw != nil {
		fw.ReloadAll()
	}
	response.Success(c, rule)
}

// DeleteFirewallPortRule DELETE /api/admin/firewall/port-rules/:id
func DeleteFirewallPortRule(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		response.Error(c, http.StatusBadRequest, "无效 ID")
		return
	}
	if err := db.DB.Delete(&models.FirewallPortRule{}, id).Error; err != nil {
		response.Error(c, http.StatusInternalServerError, "删除失败: "+err.Error())
		return
	}
	if fw := firewall.GlobalManager; fw != nil {
		fw.ReloadAll()
	}
	response.Success(c, nil)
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
		Name      string  `json:"name" binding:"required"`
		Domains   string  `json:"domains" binding:"required"`
		Action    string  `json:"action"`
		IPFamily  string  `json:"ip_family"`
		Interface string  `json:"interface"`
		Priority  *int    `json:"priority"`
		Enabled   *bool   `json:"enabled"`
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
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	dr := models.DomainRoute{
		Name:      req.Name,
		Domains:   req.Domains,
		Action:    req.Action,
		IPFamily:  req.IPFamily,
		Interface: req.Interface,
		Priority:  priority,
		Enabled:   enabled,
	}
	if err := db.DB.Create(&dr).Error; err != nil {
		response.Error(c, http.StatusInternalServerError, "创建失败: "+err.Error())
		return
	}
	if fw := firewall.GlobalManager; fw != nil {
		fw.ReloadAll()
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
		Name      *string `json:"name"`
		Domains   *string `json:"domains"`
		Action    *string `json:"action"`
		IPFamily  *string `json:"ip_family"`
		Interface *string `json:"interface"`
		Priority  *int    `json:"priority"`
		Enabled   *bool   `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	if req.Name != nil {
		dr.Name = *req.Name
	}
	if req.Domains != nil {
		dr.Domains = *req.Domains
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
		fw.ReloadAll()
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
		fw.ReloadAll()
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
	row := models.BlockedCIDR{
		CIDR:    req.CIDR,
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

// UpdateGeoIP POST /api/admin/firewall/geoip/update
func UpdateGeoIP(c *gin.Context) {
	var req struct {
		URL string `json:"url"`
	}
	_ = c.ShouldBindJSON(&req)
	fw := firewall.GlobalManager
	if fw == nil {
		response.Error(c, http.StatusServiceUnavailable, "防火墙未初始化")
		return
	}
	if err := fw.UpdateGeoIP(req.URL); err != nil {
		response.Error(c, http.StatusInternalServerError, "GeoIP 更新失败: "+err.Error())
		return
	}
	response.Success(c, gin.H{"message": "GeoIP 更新成功"})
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
			// 后台任务，错误仅记录，不影响 HTTP 响应
			_ = err
		}
	}()
	response.Success(c, gin.H{"message": "CNIP 集合更新已在后台启动"})
}

// GetBlockedPorts GET /api/admin/firewall/blocked-ports
// 返回当前因 FET 命中而被封锁的端口及到期时间。
func GetBlockedPorts(c *gin.Context) {
	fw := firewall.GlobalManager
	if fw == nil {
		response.Error(c, http.StatusServiceUnavailable, "防火墙未初始化")
		return
	}
	ports := fw.PausedPorts()
	type portEntry struct {
		Port      int    `json:"port"`
		ExpiresAt string `json:"expires_at"`
	}
	entries := make([]portEntry, 0, len(ports))
	for port, exp := range ports {
		entries = append(entries, portEntry{
			Port:      port,
			ExpiresAt: exp.UTC().Format("2006-01-02T15:04:05Z"),
		})
	}
	response.Success(c, entries)
}
