package admin

import (
	"context"
	"github.com/gin-gonic/gin"
	"lxcapi/internal/db"
	"lxcapi/internal/executor"
	"lxcapi/internal/service"
	"lxcapi/internal/monitor"
	"lxcapi/models"
	"lxcapi/pkg/logger"
	"lxcapi/pkg/response"
	"strings"
)

// ListContainers 获取容器列表
func ListContainers(c *gin.Context) {
	containers, err := service.NewContainerService().List()
	if err != nil {
		logger.Error("获取容器列表失败: %v", err)
		response.Error(c, 500, err.Error())
		return
	}

	response.Success(c, gin.H{
		"containers": containers,
		"total":      len(containers),
	})
}

// GetContainer 获取容器详情
func GetContainer(c *gin.Context) {
	name := c.Param("name")
	if name == "" {
		response.Error(c, 400, "缺少容器名称")
		return
	}

	svc := service.NewContainerService()
	_, err := svc.Get(name)
	if err != nil {
		response.Error(c, 404, "容器不存在")
		return
	}

	ctx := c.Request.Context()
	info, err := svc.GetInfo(ctx, name)
	if err != nil {
		response.Error(c, 500, "获取容器信息失败: "+err.Error())
		return
	}

	response.Success(c, info)
}

// DeleteContainer 删除容器
func DeleteContainer(c *gin.Context) {
	name := c.Param("name")
	if name == "" {
		response.Error(c, 400, "缺少容器名称")
		return
	}

	svc := service.NewContainerService()
	if _, err := svc.Get(name); err != nil {
		response.Error(c, 404, "容器不存在")
		return
	}

	params := map[string]interface{}{
		"container_name": name,
	}

	task, err := executor.CreateTask(name, "delete", params, func(ctx context.Context) error {
		return svc.Delete(ctx, name)
	})
	if err != nil {
		response.Error(c, 500, "创建任务失败: "+err.Error())
		return
	}

	logger.OK("容器删除任务已创建: %s, 任务ID: %d", name, task.ID)
	response.Success(c, gin.H{
		"task_id": task.ID,
		"message": "删除任务已创建，正在后台执行",
	})
}

// ContainerAction 容器操作统一接口
func ContainerAction(c *gin.Context) {
	name := c.Param("name")
	if name == "" {
		response.Error(c, 400, "缺少容器名称")
		return
	}

	action := c.Query("action")
	if action == "" {
		response.Error(c, 400, "缺少操作类型")
		return
	}

	svc := service.NewContainerService()
	container, err := svc.Get(name)
	if err != nil {
		response.Error(c, 404, "容器不存在")
		return
	}

	switch action {
	case "start":
		if err := executor.CreateSyncTask(name, "start", func(ctx context.Context) error {
			return svc.Start(ctx, name)
		}); err != nil {
			response.Error(c, 500, err.Error())
			return
		}
		logger.OK("容器启动成功: %s", name)
		response.Success(c, "容器启动成功")

	case "stop":
		if err := executor.CreateSyncTask(name, "stop", func(ctx context.Context) error {
			return svc.Stop(ctx, name)
		}); err != nil {
			response.Error(c, 500, err.Error())
			return
		}
		logger.OK("容器停止成功: %s", name)
		response.Success(c, "容器停止成功")

	case "restart":
		if err := executor.CreateSyncTask(name, "restart", func(ctx context.Context) error {
			return svc.Restart(ctx, name)
		}); err != nil {
			response.Error(c, 500, err.Error())
			return
		}
		logger.OK("容器重启成功: %s", name)
		response.Success(c, "容器重启成功")

	case "pause":
		if err := executor.CreateSyncTask(name, "pause", func(ctx context.Context) error {
			return svc.Pause(ctx, name)
		}); err != nil {
			response.Error(c, 500, err.Error())
			return
		}
		logger.OK("容器暂停成功: %s", name)
		response.Success(c, "容器暂停成功")

	case "resume":
		if err := executor.CreateSyncTask(name, "resume", func(ctx context.Context) error {
			return svc.Resume(ctx, name)
		}); err != nil {
			response.Error(c, 500, err.Error())
			return
		}
		logger.OK("容器恢复成功: %s", name)
		response.Success(c, "容器恢复成功")

	case "reinstall":
		var req struct {
			Image    string `json:"image"`
			Password string `json:"password"`
		}
		c.ShouldBindJSON(&req)

		finalImage := req.Image
		if finalImage == "" {
			finalImage = container.Image
		}

		params := map[string]interface{}{
			"container_name": name,
			"original_image": container.Image,
			"new_image":      finalImage,
			"password_set":   req.Password != "",
			"image":          finalImage,
			"password":       req.Password,
		}

		task, err := executor.CreateTask(name, "reinstall", params, func(ctx context.Context) error {
			return svc.Reinstall(ctx, name, req.Image, req.Password)
		})
		if err != nil {
			response.Error(c, 500, "创建任务失败: "+err.Error())
			return
		}
		logger.OK("容器重装任务已创建: %s, 任务ID: %d", name, task.ID)
		response.Success(c, gin.H{
			"task_id": task.ID,
			"message": "重装任务已创建，正在后台执行",
		})

	case "reset-password":
		var req struct {
			Password string `json:"password" binding:"required"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			response.Error(c, 400, "参数错误: 缺少password")
			return
		}

		if err := executor.CreateSyncTask(name, "reset_password", func(ctx context.Context) error {
			return svc.ResetPassword(ctx, name, req.Password)
		}); err != nil {
			response.Error(c, 500, err.Error())
			return
		}
		logger.OK("容器密码重置成功: %s", name)
		response.Success(c, "密码重置成功")

	case "reset-traffic":
		if monitor.GlobalMonitor == nil {
			response.Error(c, 500, "流量监控未启用")
			return
		}
		if err := monitor.GlobalMonitor.ResetTraffic(name); err != nil {
			response.Error(c, 500, err.Error())
			return
		}
		logger.OK("容器流量已重置: %s", name)
		response.Success(c, "流量已重置")

	case "refresh-ip":
		var ips map[string]string
		if err := executor.CreateSyncTask(name, "refresh_ip", func(ctx context.Context) error {
			var refreshErr error
			ips, refreshErr = svc.RefreshIP(ctx, name)
			return refreshErr
		}); err != nil {
			response.Error(c, 500, err.Error())
			return
		}
		logger.OK("容器IP已刷新: %s", name)
		response.Success(c, gin.H{
			"container": name,
			"ipv4":      ips["ipv4"],
			"ipv6":      ips["ipv6"],
		})

	default:
		response.Error(c, 400, "不支持的操作类型: "+action)
	}
}

// GetContainerCredential 获取容器凭证
func GetContainerCredential(c *gin.Context) {
	name := c.Param("name")
	if name == "" {
		response.Error(c, 400, "缺少容器名称")
		return
	}

	cred, err := service.GetContainerCredential(name)
	if err != nil {
		cred, err = service.CreateContainerCredential(name)
		if err != nil {
			logger.Error("创建容器凭证失败: %v", err)
			response.Error(c, 500, err.Error())
			return
		}
	}

	response.Success(c, gin.H{
		"container_name": cred.ContainerName,
		"hash":           cred.Hash,
	})
}

// RegenerateContainerCredential 重新生成容器凭证
func RegenerateContainerCredential(c *gin.Context) {
	name := c.Param("name")
	if name == "" {
		response.Error(c, 400, "缺少容器名称")
		return
	}

	cred, err := service.RegenerateContainerHash(name)
	if err != nil {
		logger.Error("重新生成容器Hash失败: %v", err)
		response.Error(c, 500, err.Error())
		return
	}

	logger.OK("重新生成容器Hash成功: %s", name)
	response.Success(c, gin.H{
		"container_name": cred.ContainerName,
		"hash":           cred.Hash,
	})
}

// GetContainerConfig 获取容器配置
func GetContainerConfig(c *gin.Context) {
	name := c.Param("name")
	if name == "" {
		response.Error(c, 400, "缺少容器名称")
		return
	}

	svc := service.NewContainerService()
	config, err := svc.GetConfig(name)
	if err != nil {
		response.Error(c, 404, err.Error())
		return
	}

	response.Success(c, config)
}

// UpdateContainerConfig 更新容器配置
func UpdateContainerConfig(c *gin.Context) {
	name := c.Param("name")
	if name == "" {
		response.Error(c, 400, "缺少容器名称")
		return
	}

	svc := service.NewContainerService()
	if _, err := svc.Get(name); err != nil {
		response.Error(c, 404, "容器不存在")
		return
	}

	var req models.UpdateContainerConfigRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, 400, "参数错误: "+err.Error())
		return
	}

	params := map[string]interface{}{
		"container_name": name,
		"config":         req,
	}

	task, err := executor.CreateTask(name, "update_config", params, func(ctx context.Context) error {
		_, err := svc.UpdateConfig(ctx, name, &req)
		return err
	})
	if err != nil {
		response.Error(c, 500, "创建任务失败: "+err.Error())
		return
	}

	logger.OK("容器 %s 配置更新任务已创建, 任务ID: %d", name, task.ID)
	response.Success(c, gin.H{
		"name":    name,
		"task_id": task.ID,
		"message": "配置更新任务已提交",
	})
}

// BatchUpdateContainerConfig 批量更新多个容器的配置
// 只更新请求中出现的字段，未出现的字段保持原样。
func BatchUpdateContainerConfig(c *gin.Context) {
	var req struct {
		Names  []string                            `json:"names"`
		Config models.UpdateContainerConfigRequest `json:"config"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, 400, "参数错误: "+err.Error())
		return
	}

	names := make([]string, 0, len(req.Names))
	seen := make(map[string]struct{}, len(req.Names))
	for _, name := range req.Names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	if len(names) == 0 {
		response.Error(c, 400, "请先选择要修改的容器")
		return
	}
	if len(names) > 1000 {
		response.Error(c, 400, "一次最多批量修改 1000 个容器")
		return
	}
	if isEmptyUpdateConfig(&req.Config) {
		response.Error(c, 400, "请至少选择一项要修改的配置")
		return
	}

	svc := service.NewContainerService()
	type batchResult struct {
		Name    string `json:"name"`
		Success bool   `json:"success"`
		TaskID  uint   `json:"task_id,omitempty"`
		Message string `json:"message,omitempty"`
	}

	results := make([]batchResult, 0, len(names))
	submitted := 0
	for _, rawName := range names {
		containerName := rawName
		if _, err := svc.Get(containerName); err != nil {
			results = append(results, batchResult{Name: containerName, Message: "容器不存在"})
			continue
		}

		// 每个任务使用独立的配置副本，避免闭包共享同一份请求数据。
		config := req.Config
		params := map[string]interface{}{
			"container_name": containerName,
			"config":         config,
		}
		task, err := executor.CreateTask(containerName, "update_config", params, func(ctx context.Context) error {
			_, err := svc.UpdateConfig(ctx, containerName, &config)
			return err
		})
		if err != nil {
			results = append(results, batchResult{Name: containerName, Message: err.Error()})
			continue
		}

		submitted++
		results = append(results, batchResult{Name: containerName, Success: true, TaskID: task.ID})
	}

	logger.OK("批量配置更新: 共 %d 个容器, 已提交 %d 个", len(names), submitted)
	response.Success(c, gin.H{
		"total":     len(names),
		"submitted": submitted,
		"failed":    len(names) - submitted,
		"results":   results,
	})
}

// isEmptyUpdateConfig 判断批量更新请求中是否没有任何配置项。
func isEmptyUpdateConfig(req *models.UpdateContainerConfigRequest) bool {
	return req.CPU == nil &&
		req.Memory == nil &&
		req.Disk == nil &&
		req.Ingress == nil &&
		req.Egress == nil &&
		req.CPUAllowance == nil &&
		req.IORead == nil &&
		req.IOWrite == nil &&
		req.ProcessesLimit == nil &&
		req.TrafficLimit == nil &&
		req.TrafficResetCycle == nil &&
		req.TrafficOverAction == nil &&
		req.TrafficOverLimitSpeed == nil &&
		req.IPv4PoolLimit == nil &&
		req.IPv4MappingLimit == nil &&
		req.IPv6MappingLimit == nil &&
		req.ReverseProxyLimit == nil &&
		req.Remark == nil &&
		req.Privileged == nil &&
		req.MemorySwap == nil &&
		req.AllowNesting == nil
}

// GetContainerIP 获取容器IP
func GetContainerIP(c *gin.Context) {
	name := c.Param("name")
	if name == "" {
		response.Error(c, 400, "缺少容器名称")
		return
	}

	version := c.DefaultQuery("version", "all")
	result := gin.H{"container": name}

	if version == "v4" || version == "all" {
		var bindings []models.IPv4Binding
		db.DB.Where("container_name = ?", name).Find(&bindings)
		result["ipv4"] = bindings
		result["ipv4_count"] = len(bindings)
	}

	response.Success(c, result)
}

// AllocateContainerIP 分配容器IP
func AllocateContainerIP(c *gin.Context) {
	name := c.Param("name")
	if name == "" {
		response.Error(c, 400, "缺少容器名称")
		return
	}

	version := c.Query("version")
	if version != "v4" {
		response.Error(c, 400, "version参数必须是v4")
		return
	}

	var req struct {
		Count int `json:"count"`
	}
	c.ShouldBindJSON(&req)
	if req.Count <= 0 {
		req.Count = 1
	}

	var container models.Container
	if err := db.DB.Where("name = ?", name).First(&container).Error; err != nil {
		response.Error(c, 404, "容器不存在")
		return
	}

	ctx := context.Background()

	ipv4Svc := service.NewIPv4Service()
	ips, err := ipv4Svc.AllocateIPv4(ctx, name, req.Count)
	if err != nil {
		logger.Error("分配IPv4失败: %v", err)
		response.Error(c, 500, err.Error())
		return
	}
	logger.OK("容器 %s 分配IPv4成功: %v", name, ips)
	response.Success(c, gin.H{
		"container": name,
		"ipv4":      ips,
		"count":     len(ips),
	})
}

func UpdateContainerRemark(c *gin.Context) {
	name := c.Param("name")
	if name == "" {
		response.Error(c, 400, "缺少容器名称")
		return
	}

	var req struct {
		Remark string `json:"remark"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, 400, "参数错误")
		return
	}

	if len(req.Remark) > 20 {
		response.Error(c, 400, "备注长度不能超过20个字符")
		return
	}

	var container models.Container
	if err := db.DB.Where("name = ?", name).First(&container).Error; err != nil {
		response.Error(c, 404, "容器不存在")
		return
	}

	if err := db.DB.Model(&container).Update("remark", req.Remark).Error; err != nil {
		response.Error(c, 500, "更新备注失败")
		return
	}

	logger.OK("容器 %s 备注已更新: %s", name, req.Remark)
	response.Success(c, gin.H{
		"container": name,
		"remark":    req.Remark,
		"message":   "备注更新成功",
	})
}
