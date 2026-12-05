package monitor

import (
	"os"
	"strings"
	"sync"

	"lxcapi/internal/firewall"
)

// procScanner 保存目标进程名匹配 pattern（由防火墙设置驱动）。
type procScanner struct {
	mu      sync.Mutex
	pattern []string // 目标进程名（小写）
}

var globalProcScanner = &procScanner{}

// refreshProcessPatterns 读取防火墙设置里的进程名列表，重新编译匹配 pattern。
// 进程名为空时关闭扫描。
func (m *Monitor) refreshProcessPatterns(enabled bool, names string) {
	globalProcScanner.mu.Lock()
	defer globalProcScanner.mu.Unlock()

	if !enabled {
		globalProcScanner.pattern = nil
		return
	}
	globalProcScanner.pattern = splitProcessNames(names)
}

// currentPatterns 返回当前生效的进程名 pattern（加锁读取）。
func currentPatterns() []string {
	globalProcScanner.mu.Lock()
	defer globalProcScanner.mu.Unlock()
	return globalProcScanner.pattern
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

// scanContainerProcesses 扫描 /proc 一次，返回容器名→进程名列表。
// cgroup 匹配失败时返回空 map（该周期跳过封锁变更）。
func scanContainerProcesses() map[string][]string {
	result := make(map[string][]string)

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return result
	}

	for _, e := range entries {
		if !e.IsDir() || !isNumeric(e.Name()) {
			continue
		}
		pid := e.Name()

		// 读 comm（进程名，小写比较）
		commRaw, err := os.ReadFile("/proc/" + pid + "/comm")
		if err != nil {
			continue
		}
		comm := strings.ToLower(strings.TrimSpace(string(commRaw)))

		// 读 cgroup 找容器归属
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

// parseIncusContainer 从 cgroup 内容提取 Incus 容器名。
// cgroup v2: 0::/incus/<name>  或 0::/lxc/<name>
// cgroup v1: <n>:<...>:/lxc/<name>
func parseIncusContainer(cgroupData string) string {
	for _, line := range strings.Split(cgroupData, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// 去掉 hierarchy 前缀 "N::" 或 "N:ctrl:"
		rest := line
		if idx := strings.Index(line, ":"); idx >= 0 {
			// 跳过第一个冒号对（controller 段）
			// 格式 "N::path" (v2) 或 "N:ctrl:path" (v1)
			parts := strings.SplitN(line, ":", 3)
			if len(parts) == 3 {
				rest = parts[2]
			}
		}
		for _, marker := range []string{"/incus/", "/lxc/"} {
			if i := strings.Index(rest, marker); i >= 0 {
				name := rest[i+len(marker):]
				// 截断到下一个 /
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

// beginIPCycle 每轮采集开始时重置本周期 IP 缓存。
func (m *Monitor) beginIPCycle() {
	m.ipMu.Lock()
	m.cycleIPs = make(map[string]ipPair)
	m.ipMu.Unlock()
}

// recordContainerIP 记录本周期 Running 容器当前 IP。
func (m *Monitor) recordContainerIP(name string, snap *containerUsageSnapshot) {
	v6 := ""
	if len(snap.IPv6s) > 0 {
		v6 = snap.IPv6s[0]
	}
	m.ipMu.Lock()
	m.cycleIPs[name] = ipPair{V4: snap.IPv4, V6: v6}
	m.ipMu.Unlock()
}

// scanAndApplyProcessBlock 每周期末尾执行：
//  1. 从防火墙设置刷新进程名 pattern（设置可能热更新）
//  2. 扫描 /proc 获取容器→进程列表
//  3. 命中的容器交给 firewall.Manager 加入/移出封锁集合
func (m *Monitor) scanAndApplyProcessBlock() {
	fw := firewall.GlobalManager
	if fw == nil {
		return
	}
	enabled, names := fw.ProcessBlockEnabled()
	m.refreshProcessPatterns(enabled, names)
	patterns := currentPatterns()
	if !enabled || len(patterns) == 0 {
		// 开关关闭时也要清空封锁状态（容器从封锁中恢复）
		fw.ApplyProcessBlock(map[string]firewall.ProcessBlockContEntry{})
		return
	}

	containerProcs := scanContainerProcesses()

	m.ipMu.Lock()
	ips := make(map[string]ipPair, len(m.cycleIPs))
	for k, v := range m.cycleIPs {
		ips[k] = v
	}
	m.ipMu.Unlock()

	active := make(map[string]firewall.ProcessBlockContEntry)
	for name, procs := range containerProcs {
		if !matchProcess(procs, patterns) {
			continue
		}
		ip, ok := ips[name]
		if !ok {
			// 本周期没采到该容器 IP（可能是非 Running），跳过封锁
			continue
		}
		if ip.V4 == "" && ip.V6 == "" {
			continue
		}
		active[name] = firewall.ProcessBlockContEntry{V4: ip.V4, V6: ip.V6}
	}
	fw.ApplyProcessBlock(active)
}

// isNumeric 判断字符串是否全为数字（PID 目录名）。
func isNumeric(s string) bool {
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
