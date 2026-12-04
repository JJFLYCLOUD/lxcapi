package system

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"lxcapi/internal/db"
	"lxcapi/internal/firewall"
	"lxcapi/models"
	"lxcapi/pkg/response"
)

// ListFirewallPortRules GET /api/system/firewall/port-rules
func ListFirewallPortRules(c *gin.Context) {
	var rules []models.FirewallPortRule
	if err := db.DB.Where("enabled = ?", true).Order("id asc").Find(&rules).Error; err != nil {
		response.Error(c, http.StatusInternalServerError, "查询失败: "+err.Error())
		return
	}
	response.Success(c, rules)
}

// ListDomainRoutes GET /api/system/firewall/domain-routes
func ListDomainRoutes(c *gin.Context) {
	var routes []models.DomainRoute
	if err := db.DB.Where("enabled = ?", true).Order("priority asc, id asc").Find(&routes).Error; err != nil {
		response.Error(c, http.StatusInternalServerError, "查询失败: "+err.Error())
		return
	}
	response.Success(c, routes)
}

// ListBlockedCIDRs GET /api/system/firewall/blocked-cidrs
func ListBlockedCIDRs(c *gin.Context) {
	var rows []models.BlockedCIDR
	if err := db.DB.Order("id asc").Find(&rows).Error; err != nil {
		response.Error(c, http.StatusInternalServerError, "查询失败: "+err.Error())
		return
	}
	response.Success(c, rows)
}

// UpdateGeoIP POST /api/system/firewall/geoip/update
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
