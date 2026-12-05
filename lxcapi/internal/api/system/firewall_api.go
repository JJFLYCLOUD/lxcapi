package system

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"lxcapi/internal/db"
	"lxcapi/models"
	"lxcapi/pkg/response"
)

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
