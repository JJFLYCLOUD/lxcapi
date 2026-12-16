package admin

import (
	"github.com/gin-gonic/gin"

	"lxcapi/internal/db"
	"lxcapi/internal/ipv6"
	"lxcapi/internal/monitor"
	"lxcapi/models"
	"lxcapi/pkg/response"
)

func GetIPv6NeighborConfig(c *gin.Context) {
	var config models.IPv6NeighborConfig

	if err := db.DB.First(&config).Error; err != nil {
		config = models.IPv6NeighborConfig{
			Enabled:  false,
			Iface:   "",
			Prefix:  "",
			Gateway: "",
		}
		db.DB.Create(&config)
	}

	response.Success(c, config)
}

func SaveIPv6NeighborConfig(c *gin.Context) {
	var req struct {
		Enabled  bool   `json:"enabled"`
		Iface   string `json:"iface"`
		Prefix  string `json:"prefix"`
		Gateway string `json:"gateway"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, 400, "参数错误: "+err.Error())
		return
	}

	if req.Enabled {
		if req.Iface == "" {
			response.Error(c, 400, "网卡接口不能为空")
			return
		}
		if req.Prefix == "" {
			response.Error(c, 400, "IPv6前缀不能为空")
			return
		}
		if req.Gateway == "" {
			response.Error(c, 400, "网关地址不能为空")
			return
		}
	}

	var config models.IPv6NeighborConfig
	if err := db.DB.First(&config).Error; err != nil {
		config = models.IPv6NeighborConfig{}
	}

	wasEnabled := config.Enabled
	oldIface := config.Iface
	oldPrefix := config.Prefix

	config.Enabled = req.Enabled
	config.Iface = req.Iface
	config.Prefix = req.Prefix
	config.Gateway = req.Gateway
	if !req.Enabled {
		// 主开关关闭时同时停止持续发送，避免下次启用时意外恢复。
		config.Continuous = false
	}

	if err := db.DB.Save(&config).Error; err != nil {
		response.Error(c, 500, "保存失败: "+err.Error())
		return
	}

	if req.Enabled {
		ipv6.EnsureNeighborSysctls(req.Iface)
	}

	monitor.ReloadNeighborConfig()

	if wasEnabled && (!req.Enabled || oldIface != req.Iface || oldPrefix != req.Prefix) {
		ipv6.FlushProxyNDP(oldIface, oldPrefix)
	}
	if req.Enabled {
		monitor.RefreshProxyNDP()
	}

	response.Success(c, config)
}

// SetIPv6NeighborContinuous 即时开关“持续发送”，无需重新保存整份配置。
func SetIPv6NeighborContinuous(c *gin.Context) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, 400, "参数错误: "+err.Error())
		return
	}

	var config models.IPv6NeighborConfig
	if err := db.DB.First(&config).Error; err != nil {
		response.Error(c, 404, "IPv6邻居请求配置不存在")
		return
	}

	if req.Enabled && !config.Enabled {
		response.Error(c, 400, "请先启用IPv6邻居请求")
		return
	}

	config.Continuous = req.Enabled
	if err := db.DB.Save(&config).Error; err != nil {
		response.Error(c, 500, "保存失败: "+err.Error())
		return
	}

	monitor.ReloadNeighborConfig()
	if req.Enabled {
		// 立即采集一次容器地址，避免等到下一个监控周期才开始发送。
		monitor.RefreshProxyNDP()
	}

	response.Success(c, config)
}
