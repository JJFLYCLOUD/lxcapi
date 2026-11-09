package lxc

import (
	"context"
	"encoding/base64"
	"fmt"
	"lxcapi/internal/core"
	"lxcapi/internal/ipv6"
	"lxcapi/pkg/logger"
	"strings"
)

// MACFromState 从运行状态中读取 eth0 的 MAC 地址。
func MACFromState(state *ContainerState) string {
	if state == nil || state.Network == nil {
		return ""
	}

	eth0Data, exists := state.Network["eth0"]
	if !exists {
		return ""
	}

	if iface, ok := eth0Data.(map[string]interface{}); ok {
		if hwaddr, ok := iface["hwaddr"].(string); ok {
			return hwaddr
		}
	}

	return ""
}

func (c *Client) CreateContainerWithConfig(ctx context.Context, name, image, storagePool string, cpu int, memory, disk, ingress, egress string, allowNesting, memorySwap, privileged bool, macAddress, cpuAllowance, ioRead, ioWrite string, processesLimit int) error {
	logger.Info("创建容器: %s, 镜像: %s, 存储池: %s", name, image, storagePool)

	config := map[string]interface{}{}
	if cpu > 0 {
		config["limits.cpu"] = fmt.Sprintf("%d", cpu)
	}
	if memory != "" {
		config["limits.memory"] = memory
	}
	config["security.nesting"] = fmt.Sprintf("%t", allowNesting)
	config["limits.memory.swap"] = fmt.Sprintf("%t", memorySwap)
	config["security.privileged"] = fmt.Sprintf("%t", privileged)
	if cpuAllowance != "" {
		config["limits.cpu.allowance"] = cpuAllowance
	}
	if processesLimit > 0 {
		config["limits.processes"] = fmt.Sprintf("%d", processesLimit)
	}

	devices := map[string]interface{}{
		"root": map[string]interface{}{
			"type": "disk",
			"path": "/",
			"pool": storagePool,
		},
	}
	if disk != "" {
		devices["root"].(map[string]interface{})["size"] = disk
	}
	if ioRead != "" {
		devices["root"].(map[string]interface{})["limits.read"] = ioRead
	}
	if ioWrite != "" {
		devices["root"].(map[string]interface{})["limits.write"] = ioWrite
	}
	if macAddress != "" || ingress != "" || egress != "" {
		nic := map[string]interface{}{
			"type":    "nic",
			"nictype": "bridged",
			"parent":  core.GlobalConfig.LXC.BridgeName(),
		}
		if macAddress != "" {
			nic["hwaddr"] = macAddress
		}
		if ingress != "" {
			nic["limits.ingress"] = ingress
		}
		if egress != "" {
			nic["limits.egress"] = egress
		}
		devices["eth0"] = nic
	}

	body := map[string]interface{}{
		"name":   name,
		"source": map[string]interface{}{"type": "image", "alias": image},
		"config": config,
		"devices": devices,
	}

	data, err := c.post(ctx, "/1.0/instances", body)
	if err != nil {
		return fmt.Errorf("创建容器失败: %v", err)
	}
	opPath, err := parseOperationID(data)
	if err != nil {
		return fmt.Errorf("解析创建操作失败: %v", err)
	}
	if err := c.waitForOperation(ctx, opPath, 180); err != nil {
		return fmt.Errorf("等待创建完成失败: %v", err)
	}
	logger.OK("容器创建成功: %s", name)

	return nil
}

func (c *Client) StartContainer(ctx context.Context, name string) error {
	logger.Info("启动容器: %s", name)
	data, err := c.put(ctx, fmt.Sprintf("/1.0/instances/%s/state", name), map[string]interface{}{"action": "start"})
	if err != nil {
		if isAlreadyRunningError(err) {
			logger.Info("容器已在运行，跳过启动: %s", name)
			return nil
		}
		return fmt.Errorf("启动容器失败: %v", err)
	}
	opPath, err := parseOperationID(data)
	if err != nil {
		if isAlreadyRunningError(err) {
			logger.Info("容器已在运行，跳过启动: %s", name)
			return nil
		}
		return fmt.Errorf("解析启动操作失败: %v", err)
	}
	if err := c.waitForOperation(ctx, opPath, 60); err != nil {
		if isAlreadyRunningError(err) {
			logger.Info("容器已在运行，跳过启动: %s", name)
			return nil
		}
		return fmt.Errorf("等待容器启动失败: %v", err)
	}

	state, err := c.GetContainerState(ctx, name)
	if err != nil {
		return fmt.Errorf("获取容器状态失败: %v", err)
	}
	if state.Status != "Running" {
		return fmt.Errorf("容器 %s 启动后未达到 Running 状态", name)
	}

	logger.OK("容器启动成功: %s", name)
	return nil
}

// isAlreadyRunningError 判断 Incus 是否因为容器已经在运行而拒绝启动。
func isAlreadyRunningError(err error) bool {
	if err == nil {
		return false
	}

	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already running") ||
		strings.Contains(msg, "already started") ||
		strings.Contains(msg, "已在运行") ||
		strings.Contains(msg, "已运行")
}

func (c *Client) StopContainer(ctx context.Context, name string) error {
	logger.Info("停止容器: %s", name)
	data, err := c.put(ctx, fmt.Sprintf("/1.0/instances/%s/state", name), map[string]interface{}{"action": "stop", "force": true})
	if err != nil {
		return fmt.Errorf("停止容器失败: %v", err)
	}
	opPath, err := parseOperationID(data)
	if err != nil {
		return fmt.Errorf("解析停止操作失败: %v", err)
	}
	if err := c.waitForOperation(ctx, opPath, 60); err != nil {
		return fmt.Errorf("等待容器停止失败: %v", err)
	}
	logger.OK("容器停止成功: %s", name)
	return nil
}

func (c *Client) RestartContainer(ctx context.Context, name string) error {
	logger.Info("重启容器: %s", name)
	data, err := c.put(ctx, fmt.Sprintf("/1.0/instances/%s/state", name), map[string]interface{}{"action": "restart", "force": true})
	if err != nil {
		return fmt.Errorf("重启容器失败: %v", err)
	}
	opPath, err := parseOperationID(data)
	if err != nil {
		return fmt.Errorf("解析重启操作失败: %v", err)
	}
	if err := c.waitForOperation(ctx, opPath, 60); err != nil {
		return fmt.Errorf("等待容器重启失败: %v", err)
	}

	state, err := c.GetContainerState(ctx, name)
	if err != nil {
		return fmt.Errorf("获取容器状态失败: %v", err)
	}
	if state.Status != "Running" {
		return fmt.Errorf("容器 %s 重启后未达到 Running 状态", name)
	}

	logger.OK("容器重启成功: %s", name)
	return nil
}

func (c *Client) DeleteContainer(ctx context.Context, name string) error {
	logger.Info("删除容器: %s", name)
	if status, err := c.GetContainerStatus(ctx, name); err == nil && status == "Running" {
		if err := c.StopContainer(ctx, name); err != nil {
			return fmt.Errorf("停止容器失败: %v", err)
		}
	}
	data, err := c.deleteReq(ctx, fmt.Sprintf("/1.0/instances/%s", name))
	if err != nil {
		return fmt.Errorf("删除容器失败: %v", err)
	}
	opPath, err := parseOperationID(data)
	if err != nil {
		return fmt.Errorf("解析删除操作失败: %v", err)
	}
	if err := c.waitForOperation(ctx, opPath, 60); err != nil {
		return fmt.Errorf("等待容器删除失败: %v", err)
	}
	logger.OK("容器删除成功: %s", name)
	return nil
}

func (c *Client) RebuildContainer(ctx context.Context, name, image string) error {
	logger.Info("重装容器: %s, 新镜像: %s", name, image)
	data, err := c.post(ctx, fmt.Sprintf("/1.0/instances/%s/rebuild", name), map[string]interface{}{
		"source": map[string]interface{}{
			"type":  "image",
			"alias": image,
		},
	})
	if err != nil {
		return fmt.Errorf("重装容器失败: %v", err)
	}
	opPath, err := parseOperationID(data)
	if err != nil {
		return fmt.Errorf("解析重装操作失败: %v", err)
	}
	if err := c.waitForOperation(ctx, opPath, 180); err != nil {
		return fmt.Errorf("等待重装完成失败: %v", err)
	}
	logger.OK("容器重装成功: %s", name)
	return nil
}

func (c *Client) GetContainerStatus(ctx context.Context, name string) (string, error) {
	var info struct {
		Status string `json:"status"`
	}
	err := c.get(ctx, fmt.Sprintf("/1.0/instances/%s", name), &info)
	if err != nil {
		return "", fmt.Errorf("获取容器状态失败: %v", err)
	}
	return info.Status, nil
}

func (c *Client) ContainerExists(ctx context.Context, name string) bool {
	var info map[string]interface{}
	err := c.get(ctx, fmt.Sprintf("/1.0/instances/%s", name), &info)
	return err == nil
}

func (c *Client) SetRootPassword(ctx context.Context, name, password string) error {
	logger.Info("设置容器 %s 的root密码", name)

	encoded := base64.StdEncoding.EncodeToString([]byte("root:" + password))
	cmd := []string{"exec", name, "--", "sh", "-c", fmt.Sprintf("echo %s | base64 -d | chpasswd", encoded)}
	_, err := c.execIncus(ctx, cmd...)
	if err != nil {
		return fmt.Errorf("设置root密码失败: %v", err)
	}

	logger.OK("容器 %s 的root密码设置成功", name)
	return nil
}

// GetContainerAddresses 只请求一次容器 state：
// IPv4 只从 eth0 获取；IPv6 优先 eth0，没有再从 eth1 获取。
func (c *Client) GetContainerAddresses(ctx context.Context, name string) (string, string, error) {
	state, err := c.GetContainerState(ctx, name)
	if err != nil {
		return "", "", err
	}

	ipv4, ipv6 := AddressesFromState(state)
	if ipv4 == "" && ipv6 == "" {
		return "", "", fmt.Errorf("eth0/eth1 未找到有效的IP地址")
	}

	if ipv4 != "" {
		logger.Info("从容器 %s eth0 网卡获取到IPv4: %s", name, ipv4)
	}
	if ipv6 != "" {
		logger.Info("从容器 %s 获取到IPv6: %s", name, ipv6)
		c.sendIPv6NeighborRequest(name, ipv6)
	}

	return ipv4, ipv6, nil
}

// AddressesFromState 从运行状态解析 IPv4 / IPv6。
// IPv4 只取 eth0；IPv6 优先 eth0，没有再从 eth1 取。
func AddressesFromState(state *ContainerState) (string, string) {
	if state == nil || state.Network == nil {
		return "", ""
	}

	ipv4, ipv6 := parseInterfaceAddresses(state.Network["eth0"])
	if ipv6 == "" {
		_, eth1IPv6 := parseInterfaceAddresses(state.Network["eth1"])
		ipv6 = eth1IPv6
	}

	return ipv4, ipv6
}

// parseInterfaceAddresses 解析单个网卡的 addresses，返回该网卡的 IPv4 / IPv6。
func parseInterfaceAddresses(data interface{}) (string, string) {
	iface, ok := data.(map[string]interface{})
	if !ok {
		return "", ""
	}

	addresses, ok := iface["addresses"].([]interface{})
	if !ok {
		return "", ""
	}

	var ipv4, ipv6 string
	for _, addr := range addresses {
		addrMap, ok := addr.(map[string]interface{})
		if !ok {
			continue
		}

		family, _ := addrMap["family"].(string)
		address, _ := addrMap["address"].(string)
		if address == "" {
			continue
		}

		switch family {
		case "inet":
			if ipv4 == "" && !isInvalidIPv4(address) {
				ipv4 = address
			}
		case "inet6":
			if ipv6 == "" && !strings.HasPrefix(address, "fe80:") {
				ipv6 = address
			}
		}
	}

	return ipv4, ipv6
}

func isInvalidIPv4(ip string) bool {
	if ip == "127.0.0.1" {
		return true
	}
	if strings.HasPrefix(ip, "169.254.") {
		return true
	}
	return false
}

type ContainerResources struct {
	CPU            int
	Memory         string
	Disk           string
	CPUAllowance   string
	IORead         string
	IOWrite        string
	ProcessesLimit int
	Privileged     *bool
	MemorySwap     *bool
	AllowNesting   *bool
	Ingress        *int
	Egress         *int
}

// UpdateContainerResources 将配置、磁盘/IO、带宽合并为一次 PATCH。
func (c *Client) UpdateContainerResources(ctx context.Context, name string, r ContainerResources, info *ContainerInfo) error {
	patch := map[string]interface{}{}

	config := map[string]interface{}{}
	if r.CPU > 0 {
		config["limits.cpu"] = fmt.Sprintf("%d", r.CPU)
	}
	if r.Memory != "" {
		config["limits.memory"] = r.Memory
	}
	if r.CPUAllowance != "" {
		config["limits.cpu.allowance"] = r.CPUAllowance
	}
	if r.ProcessesLimit > 0 {
		config["limits.processes"] = fmt.Sprintf("%d", r.ProcessesLimit)
	}
	if r.Privileged != nil {
		config["security.privileged"] = fmt.Sprintf("%t", *r.Privileged)
	}
	if r.MemorySwap != nil {
		config["limits.memory.swap"] = fmt.Sprintf("%t", *r.MemorySwap)
	}
	if r.AllowNesting != nil {
		config["security.nesting"] = fmt.Sprintf("%t", *r.AllowNesting)
	}
	if len(config) > 0 {
		patch["config"] = config
	}

	needDevices := r.Disk != "" || r.IORead != "" || r.IOWrite != "" || r.Ingress != nil || r.Egress != nil
	if needDevices && info == nil {
		var err error
		info, err = c.GetContainerConfig(ctx, name)
		if err != nil {
			return fmt.Errorf("获取容器配置失败: %v", err)
		}
	}

	devices := map[string]interface{}{}
	if r.Disk != "" || r.IORead != "" || r.IOWrite != "" {
		root := map[string]interface{}{}
		if devConfig, ok := info.Devices["root"].(map[string]interface{}); ok {
			for k, v := range devConfig {
				root[k] = v
			}
		}
		if r.Disk != "" {
			root["size"] = r.Disk
		}
		if r.IORead != "" {
			root["limits.read"] = r.IORead
		}
		if r.IOWrite != "" {
			root["limits.write"] = r.IOWrite
		}
		devices["root"] = root
	}

	if r.Ingress != nil || r.Egress != nil {
		devConfig, ok := info.Devices["eth0"].(map[string]interface{})
		if !ok {
			return fmt.Errorf("容器 %s 没有 eth0 设备", name)
		}
		eth0 := make(map[string]interface{}, len(devConfig)+2)
		for k, v := range devConfig {
			eth0[k] = v
		}
		if r.Ingress != nil {
			if *r.Ingress > 0 {
				eth0["limits.ingress"] = fmt.Sprintf("%dMbit", *r.Ingress)
			} else {
				delete(eth0, "limits.ingress")
			}
		}
		if r.Egress != nil {
			if *r.Egress > 0 {
				eth0["limits.egress"] = fmt.Sprintf("%dMbit", *r.Egress)
			} else {
				delete(eth0, "limits.egress")
			}
		}
		devices["eth0"] = eth0
	}

	if len(devices) > 0 {
		patch["devices"] = devices
	}

	if len(patch) == 0 {
		return nil
	}

	if err := c.patch(ctx, fmt.Sprintf("/1.0/instances/%s", name), patch); err != nil {
		return fmt.Errorf("更新容器配置失败: %v", err)
	}

	logger.OK("容器配置更新成功: %s", name)
	return nil
}

// SetContainerBandwidth 设置容器 eth0 带宽；值为 0 时删除该方向的限速键。
func (c *Client) SetContainerBandwidth(ctx context.Context, name string, ingressMbit, egressMbit int) error {
	info, err := c.GetContainerConfig(ctx, name)
	if err != nil {
		return fmt.Errorf("获取容器配置失败: %v", err)
	}

	return c.SetContainerBandwidthFromInfo(ctx, name, ingressMbit, egressMbit, info)
}

// SetContainerBandwidthFromInfo 复用已获取的实例配置，避免重复读配置。
func (c *Client) SetContainerBandwidthFromInfo(ctx context.Context, name string, ingressMbit, egressMbit int, info *ContainerInfo) error {
	logger.Info("更新容器带宽: %s (ingress=%dMbit, egress=%dMbit)", name, ingressMbit, egressMbit)

	if info == nil {
		return fmt.Errorf("容器配置为空")
	}

	devConfig, ok := info.Devices["eth0"].(map[string]interface{})
	if !ok {
		return fmt.Errorf("容器 %s 没有 eth0 设备", name)
	}

	eth0 := make(map[string]interface{}, len(devConfig)+2)
	for k, v := range devConfig {
		eth0[k] = v
	}

	if ingressMbit > 0 {
		eth0["limits.ingress"] = fmt.Sprintf("%dMbit", ingressMbit)
	} else {
		delete(eth0, "limits.ingress")
	}

	if egressMbit > 0 {
		eth0["limits.egress"] = fmt.Sprintf("%dMbit", egressMbit)
	} else {
		delete(eth0, "limits.egress")
	}

	if err := c.patch(ctx, fmt.Sprintf("/1.0/instances/%s", name), map[string]interface{}{
		"devices": map[string]interface{}{"eth0": eth0},
	}); err != nil {
		return fmt.Errorf("更新容器带宽失败: %v", err)
	}

	logger.OK("容器带宽更新成功: %s", name)
	return nil
}

func (c *Client) sendIPv6NeighborRequest(containerName, address string) {
	cfg, err := ipv6.GetNeighborConfig()
	if err != nil {
		return
	}
	if !cfg.Enabled || cfg.Iface == "" || cfg.Gateway == "" || cfg.Prefix == "" {
		return
	}
	if !ipv6.InPrefix(address, cfg.Prefix) {
		return
	}
	if err := ipv6.AnnounceNeighbor(cfg.Iface, address, cfg.Gateway); err != nil {
		logger.Warn("容器 %s IPv6邻居请求发送失败 %s -> %s: %v", containerName, address, cfg.Gateway, err)
		return
	}
}

func (c *Client) SetContainerIPv4Address(ctx context.Context, name, ip string) error {
	info, err := c.GetContainerConfig(ctx, name)
	if err != nil {
		return fmt.Errorf("获取容器配置失败: %v", err)
	}

	return c.SetContainerIPv4AddressFromInfo(ctx, name, ip, info)
}

// SetContainerIPv4AddressFromInfo 复用已获取的实例配置，避免重复读配置。
func (c *Client) SetContainerIPv4AddressFromInfo(ctx context.Context, name, ip string, info *ContainerInfo) error {
	if info == nil {
		return fmt.Errorf("容器配置为空")
	}

	eth0 := map[string]interface{}{}
	if devConfig, ok := info.Devices["eth0"].(map[string]interface{}); ok {
		for k, v := range devConfig {
			eth0[k] = v
		}
	}
	eth0["ipv4.address"] = ip

	if err := c.patch(ctx, fmt.Sprintf("/1.0/instances/%s", name), map[string]interface{}{
		"devices": map[string]interface{}{"eth0": eth0},
	}); err != nil {
		return fmt.Errorf("固定容器IPv4地址失败: %v", err)
	}
	logger.OK("容器 %s 的IPv4地址已固定: %s", name, ip)
	return nil
}
