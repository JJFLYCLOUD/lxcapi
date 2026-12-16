package ipv6

import (
	"net"
	"os"
	"path/filepath"
	"strings"

	"lxcapi/pkg/logger"
)

const sysctlIPv6Base = "/proc/sys/net/ipv6"

type sysctlParam struct {
	path  string
	label string
}

// EnsureNeighborSysctls 直接写 /proc，不依赖外部 sysctl 命令。
// 同时设置 all/default 和指定网卡，保证接口重建后仍能继承 proxy_ndp。
func EnsureNeighborSysctls(iface string) {
	iface = strings.TrimSpace(iface)

	if iface != "" {
		if strings.ContainsAny(iface, `/\`) || strings.Contains(iface, "..") {
			logger.Warn("IPv6邻居请求：网卡名非法 %q，已跳过接口级参数", iface)
			iface = ""
		} else if _, err := net.InterfaceByName(iface); err != nil {
			logger.Warn("IPv6邻居请求：网卡 %s 不存在，已跳过接口级参数: %v", iface, err)
			iface = ""
		}
	}

	params := []sysctlParam{
		{filepath.Join(sysctlIPv6Base, "ip_nonlocal_bind"), "net.ipv6.ip_nonlocal_bind"},
		{filepath.Join(sysctlIPv6Base, "conf/all/proxy_ndp"), "net.ipv6.conf.all.proxy_ndp"},
		{filepath.Join(sysctlIPv6Base, "conf/default/proxy_ndp"), "net.ipv6.conf.default.proxy_ndp"},
	}
	if iface != "" {
		params = append(params, sysctlParam{
			path:  filepath.Join(sysctlIPv6Base, "conf", iface, "proxy_ndp"),
			label: "net.ipv6.conf." + iface + ".proxy_ndp",
		})
	}

	for _, p := range params {
		if err := os.WriteFile(p.path, []byte("1\n"), 0644); err != nil {
			logger.Warn("设置内核参数失败 %s: %v", p.label, err)
			continue
		}
		logger.OK("内核参数已设置: %s", p.label)
	}
}
