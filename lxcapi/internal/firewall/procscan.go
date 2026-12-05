package firewall

import (
	"context"
	"os"
	"strings"
	"time"

	"lxcapi/internal/lxc"
	"lxcapi/pkg/logger"

	"github.com/tidwall/gjson"
)

// processScanDefaultInterval 未配置时的进程检测默认扫描间隔。
const processScanDefaultInterval = 60 * time.Second

// processScanInterval 返回当前配置的扫描间隔（秒，<=0 时用默认 60s）。
func (m *Manager) processScanInterval() time.Duration {
	m.mu.RLock()
	sec := m.settings.ProcessScanInterval
	m.mu.RUnlock()
	if sec <= 0 {
		return processScanDefaultInterval
	}
	return time.Duration(sec) * time.Second
}

// startProcessScanLoop 启动独立于 monitor 的进程检测扫描循环。
// 每个周期读取最新设置，因此开关、进程名、间隔均可热更新。
func (m *Manager) startProcessScanLoop() {
	m.mu.Lock()
	if m.processScanCancel != nil {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.processScanCancel = cancel
	m.mu.Unlock()

	go func() {
		m.scanProcessesOnce()
		for {
			timer := time.NewTimer(m.processScanInterval())
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				m.scanProcessesOnce()
			}
		}
	}()
}

// stopProcessScanLoop 停止进程检测扫描循环。
func (m *Manager) stopProcessScanLoop() {
	m.mu.Lock()
	cancel := m.processScanCancel
	m.processScanCancel = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// scanProcessesOnce 执行一次全量扫描：
//  1. 遍历 /proc 汇总「容器 → 进程名列表」
//  2. 命中目标进程名的容器，通过 Incus API 查询其当前 IP
//  3. 交给 ApplyProcessBlock 更新 nftables pblock 集合
func (m *Manager) scanProcessesOnce() {
	m.mu.RLock()
	enabled := m.settings.EnableProcessBlock
	names := m.settings.BlockProcessNames
	running := m.running
	m.mu.RUnlock()

	if !running {
		return
	}

	patterns := splitProcessNames(names)
	if !enabled || len(patterns) == 0 {
		// 关闭时清空封锁状态，让容器恢复访问
		m.ApplyProcessBlock(map[string]ProcessBlockContEntry{})
		return
	}

	containerProcs := scanContainerProcesses()
	active := make(map[string]ProcessBlockContEntry)
	for name, procs := range containerProcs {
		if !matchProcess(procs, patterns) {
			continue
		}
		v4, v6 := fetchInstanceIPs(name)
		if v4 == "" && v6 == "" {
			continue
		}
		active[name] = ProcessBlockContEntry{V4: v4, V6: v6}
	}
	m.ApplyProcessBlock(active)
}

// scanContainerProcesses 扫描 /proc 一次，返回「容器名 → 进程名列表」。
// 读取失败或无容器归属的 PID 会被跳过。
func scanContainerProcesses() map[string][]string {
	result := make(map[string][]string)

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return result
	}

	for _, e := range entries {
		if !e.IsDir() || !isNumericDir(e.Name()) {
			continue
		}
		pid := e.Name()

		commRaw, err := os.ReadFile("/proc/" + pid + "/comm")
		if err != nil {
			continue
		}
		comm := strings.ToLower(strings.TrimSpace(string(commRaw)))

		cgroupData, err := os.ReadFile("/proc/" + pid + "/cgroup")
		if err != nil {
			continue
		}
		containerName := parseIncusContainer(string(cgroupData))
		if containerName == "" {
			continue
		}
		result[containerName] = append(result[containerName], comm)
	}
	return result
}

// parseIncusContainer 从 /proc/<pid>/cgroup 内容提取 Incus 容器名。
//
// 支持以下格式：
//
//	cgroup v2 + Incus 6.x (Alpine 等):
//	    0::/lxc.payload.<name>/system.slice/xxx.service
//	cgroup v2 (Incus 默认):
//	    0::/incus/<name>
//	cgroup v1:
//	    <n>:<ctrl>:<path>:/lxc/<name>
//
// 格式无法识别时返回空字符串。
func parseIncusContainer(cgroupData string) string {
	for _, line := range strings.Split(cgroupData, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// 去掉 "N:ctrl:path" 前缀，取第 3 段路径
		rest := line
		if parts := strings.SplitN(line, ":", 3); len(parts) == 3 {
			rest = parts[2]
		}

		// lxc.payload.<name>/... （优先级最高，Incus 6.x 常见格式）
		if i := strings.Index(rest, "lxc.payload."); i >= 0 {
			name := rest[i+len("lxc.payload."):]
			if j := strings.Index(name, "/"); j >= 0 {
				name = name[:j]
			}
			if name = strings.TrimSpace(name); name != "" {
				return name
			}
		}

		// /incus/<name> 或 /lxc/<name>
		for _, marker := range []string{"/incus/", "/lxc/"} {
			if i := strings.Index(rest, marker); i >= 0 {
				name := rest[i+len(marker):]
				if j := strings.Index(name, "/"); j >= 0 {
					name = name[:j]
				}
				name = strings.TrimSpace(name)
				if name != "" && name != "mount-point" && name != "test-override" {
					return name
				}
			}
		}
	}
	return ""
}

// splitProcessNames 把 "a|b|c" 拆成小写列表。
func splitProcessNames(s string) []string {
	var out []string
	for _, p := range strings.Split(s, "|") {
		p = strings.ToLower(strings.TrimSpace(p))
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// matchProcess 判断容器进程列表是否包含任一目标进程名（子串匹配，不区分大小写）。
func matchProcess(processes, patterns []string) bool {
	for _, p := range processes {
		for _, pat := range patterns {
			if strings.Contains(p, pat) {
				return true
			}
		}
	}
	return false
}

// fetchInstanceIPs 通过 Incus API 查询容器 state，仅取 eth0 网卡的首个
// 非本地 IPv4/IPv6 地址（忽略 lo、eth1 等其他接口）。
func fetchInstanceIPs(name string) (v4, v6 string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	data, err := lxc.DefaultClient().GetRaw(ctx, "/1.0/instances/"+name+"/state")
	if err != nil {
		logger.Warn("防火墙: 查询容器 %s 状态失败: %v", name, err)
		return "", ""
	}

	gjson.GetBytes(data, "metadata.network.eth0.addresses").ForEach(func(_, a gjson.Result) bool {
		addr := a.Get("address").String()
		switch a.Get("family").String() {
		case "inet":
			if v4 == "" && addr != "" && addr != "127.0.0.1" {
				v4 = addr
			}
		case "inet6":
			if v6 == "" && addr != "" && !strings.HasPrefix(addr, "fe80:") {
				v6 = addr
			}
		}
		return true
	})
	return v4, v6
}

// isNumericDir 判断目录名是否全为数字（PID）。
func isNumericDir(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
