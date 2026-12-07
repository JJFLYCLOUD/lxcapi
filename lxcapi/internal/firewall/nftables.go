package firewall

import (
	"fmt"
	"net"
	"os/exec"
	"strings"

	"lxcapi/models"
	"lxcapi/pkg/logger"
)

const (
	filterTable = "lxcfilter"
	filterChain = "forward"

	// nfqueueNum 与 ingress 包的 queueNum 常量保持一致
	nfqueueNum = 4032

	// TPROXY 相关常量
	tproxyMark  = 0x1
	tproxyTable = 100 // ip rule 策略路由表号
	TproxyPort  = 7892
)

// InitNftFilterTable 创建 inet lxcfilter 表及所需 chain。
// priority -150 确保在 lxcnat (-100 nat) 之前检查。
func InitNftFilterTable() error {
	cmds := [][]string{
		{"add", "table", "inet", filterTable},
		// forward chain: 拦截经宿主机转发的容器入站流量
		{"add", "chain", "inet", filterTable, filterChain,
			"{", "type", "filter", "hook", "forward", "priority", "-150", ";", "}"},
		// prerouting chain: TPROXY 出站流量须在 prerouting 拦截
		{"add", "chain", "inet", filterTable, "prerouting",
			"{", "type", "filter", "hook", "prerouting", "priority", "-150", ";", "}"},
		// DNS 劫持 nat 链：优先级早于 filter/TProxy，确保 DNS 不被代理
		{"add", "chain", "inet", filterTable, dnsHijackChain,
			"{", "type", "nat", "hook", "prerouting", "priority", "-160", ";", "}"},
		// 手动封锁规则链（regular chain，由 forward 链 jump）
		{"add", "chain", "inet", filterTable, blockedChain},
	}
	for _, args := range cmds {
		out, err := exec.Command("nft", args...).CombinedOutput()
		if err != nil {
			msg := strings.TrimSpace(string(out))
			// 表/链已存在不算错误
			if !strings.Contains(msg, "already exists") {
				return fmt.Errorf("nft %v 失败: %v (%s)", args, err, msg)
			}
		}
	}
	if err := InitCNIPSets(); err != nil {
		logger.Warn("防火墙: CNIP 集合创建失败: %v", err)
	}
	if err := InitBlockedPortSet(); err != nil {
		logger.Warn("防火墙: blocked_ports 集合创建失败: %v", err)
	}
	if err := InitEgressHijackSet(); err != nil {
		logger.Warn("防火墙: 出站劫持集合创建失败: %v", err)
	}
	if err := InitEgressBypassSet(); err != nil {
		logger.Warn("防火墙: 出站白名单集合创建失败: %v", err)
	}
	logger.OK("nftables 防火墙表 %s 初始化完成", filterTable)
	return nil
}

// FlushNftFilterTable 删除整个 lxcfilter 表（启动时与 lxcnat/lxcip 同步清理）。
func FlushNftFilterTable() {
	out, err := exec.Command("nft", "delete", "table", "inet", filterTable).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if !strings.Contains(msg, "No such file") &&
			!strings.Contains(msg, "Could not process") &&
			!strings.Contains(msg, "table not found") &&
			!strings.Contains(msg, "No such") {
			logger.Warn("nft 删除防火墙表失败: %v (%s)", err, msg)
		}
	}
}

// AddPortQueueRule 在 lxcfilter forward chain 添加将指定端口发往 NFQUEUE 的规则（bypass=fail-open）。
// 返回每个协议对应的 nftables rule handle（用于后续 PausePortQueue 删除）。
func AddPortQueueRule(port int, protocol string) ([]string, error) {
	var handles []string
	for _, proto := range expandProtocol(protocol) {
		args := []string{"add", "rule", "inet", filterTable, filterChain,
			proto, "dport", fmt.Sprintf("%d", port),
			"queue", "num", fmt.Sprintf("%d", nfqueueNum), "bypass"}
		out, err := exec.Command("nft", args...).CombinedOutput()
		if err != nil {
			return handles, fmt.Errorf("nft 添加 NFQUEUE 规则失败(port=%d %s): %v (%s)",
				port, proto, err, strings.TrimSpace(string(out)))
		}
		// 查找刚添加规则的 handle。dport 需要带尾随空格精确匹配，
		// 否则移除 80 端口时会误匹配 8080。
		hs := findHandles(filterTable, filterChain,
			[]string{proto, fmt.Sprintf("dport %d ", port), "queue"})
		handles = append(handles, hs...)
		logger.Info("nft 添加 NFQUEUE 规则: %s dport %d → queue %d", proto, port, nfqueueNum)
	}
	return handles, nil
}

// RemovePortQueueRule 删除 lxcfilter forward chain 中指定端口的 NFQUEUE 规则。
func RemovePortQueueRule(port int, protocol string) {
	for _, proto := range expandProtocol(protocol) {
		// 限制轮次，避免 nft 删除持续失败时死循环。
		for attempt := 0; attempt < 100; attempt++ {
			handles := findHandles(filterTable, filterChain,
				[]string{proto, fmt.Sprintf("dport %d ", port)})
			if len(handles) == 0 {
				break
			}
			for _, h := range handles {
				exec.Command("nft", "delete", "rule", "inet", filterTable, filterChain, "handle", h).Run()
			}
		}
	}
}

// SyncDNSHijack 配置/清除容器 DNS 劫持规则。
// 将 bridge 上所有 UDP/TCP 53 查询重定向到 bridge 本机 dnsmasq（redirect 到 :53）。
func SyncDNSHijack(bridgeIface string, enabled bool) error {
	flushChain(filterTable, dnsHijackChain)
	if !enabled || bridgeIface == "" {
		return nil
	}
	for _, proto := range []string{"udp", "tcp"} {
		args := []string{"add", "rule", "inet", filterTable, dnsHijackChain,
			"iifname", bridgeIface, proto, "dport", "53", "redirect", "to", ":53"}
		out, err := exec.Command("nft", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("nft 添加 DNS 劫持规则失败(%s): %v (%s)", proto, err, strings.TrimSpace(string(out)))
		}
	}
	logger.OK("防火墙: DNS 劫持已启用 (iif=%s → :53)", bridgeIface)
	return nil
}

// InitEgressHijackSet 创建出站 TPROXY 劫持范围集合（IPv4）。
func InitEgressHijackSet() error {
	args := []string{"add", "set", "inet", filterTable, egressHijackSet4,
		"{", "type", "ipv4_addr", ";", "flags", "interval", ";", "auto-merge", ";", "}"}
	out, err := exec.Command("nft", args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if !strings.Contains(msg, "already exists") && !strings.Contains(msg, "File exists") {
			return fmt.Errorf("nft %v 失败: %v (%s)", args, err, msg)
		}
	}
	return nil
}

// SyncEgressHijackCIDRs 用给定 CIDR 列表重建出站劫持集合。
// 只接受 IPv4；空列表表示不劫持任何流量。
func SyncEgressHijackCIDRs(cidrs []string) error {
	var v4 []string
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		ip, _, err := net.ParseCIDR(raw)
		if err != nil {
			if ip = net.ParseIP(raw); ip == nil {
				logger.Warn("防火墙: 忽略无效的劫持 CIDR: %s", raw)
				continue
			}
		}
		if ip.To4() == nil {
			logger.Warn("防火墙: 忽略非 IPv4 劫持 CIDR: %s", raw)
			continue
		}
		v4 = append(v4, raw)
	}

	m := GlobalManager
	if m != nil {
		m.rulesMu.Lock()
		defer m.rulesMu.Unlock()
	}
	if err := replaceSetElements(egressHijackSet4, v4); err != nil {
		return err
	}
	logger.Info("防火墙: 出站劫持 CIDR 已同步 (%d 条)", len(v4))
	return nil
}

// InitEgressBypassSet 创建出站白名单集合（源容器 IP，IPv4）。
func InitEgressBypassSet() error {
	args := []string{"add", "set", "inet", filterTable, egressBypassSet4,
		"{", "type", "ipv4_addr", ";", "flags", "interval", ";", "auto-merge", ";", "}"}
	out, err := exec.Command("nft", args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if !strings.Contains(msg, "already exists") && !strings.Contains(msg, "File exists") {
			return fmt.Errorf("nft %v 失败: %v (%s)", args, err, msg)
		}
	}
	return nil
}

// SyncEgressBypassIPs 用给定容器 IPv4 列表重建出站白名单集合。
func SyncEgressBypassIPs(ips []string) error {
	var v4 []string
	seen := make(map[string]struct{}, len(ips))
	for _, raw := range ips {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		ip := net.ParseIP(raw)
		if ip == nil || ip.To4() == nil {
			logger.Warn("防火墙: 忽略无效的出站白名单容器 IP: %s", raw)
			continue
		}
		ipStr := ip.To4().String()
		if _, ok := seen[ipStr]; ok {
			continue
		}
		seen[ipStr] = struct{}{}
		v4 = append(v4, ipStr)
	}

	m := GlobalManager
	if m != nil {
		m.rulesMu.Lock()
		defer m.rulesMu.Unlock()
	}
	if err := replaceSetElements(egressBypassSet4, v4); err != nil {
		return err
	}
	logger.Info("防火墙: 出站白名单容器 IP 已同步 (%d 条)", len(v4))
	return nil
}

// AddTProxyEgressRule 在 lxcfilter prerouting 添加 TPROXY 规则，
// 将容器出站 TCP 流量重定向到本机 TproxyPort，并打上 tproxyMark。
// bridgeIface 是 LXC bridge 网卡名称（如 incusbr0）。
//
// 规则顺序：
//  1. 丢弃容器直连代理端口的流量（防止自递归/绕过分流）
//  2. 目标为本机地址放行（容器访问宿主机服务不走 TPROXY）
//  3. 已由代理透明 socket 接管的连接：仅打 mark 后放行，避免重复走 TPROXY
//  4. 其余出站 TCP：TPROXY 重定向到代理端口
func AddTProxyEgressRule(bridgeIface string) error {
	port := fmt.Sprintf("%d", TproxyPort)
	mark := fmt.Sprintf("0x%x", tproxyMark)

	// 先清空 prerouting 链，保证重复调用（服务重载/重启）不会叠加规则。
	flushChain(filterTable, "prerouting")

	// 任一步失败都清空半成品规则，避免留下「只 TPROXY 部分流量」的中间状态。
	success := false
	defer func() {
		if !success {
			flushChain(filterTable, "prerouting")
		}
	}()

	// 容器直接访问宿主机代理端口（bridge IP:7892）会在用户态形成自递归，
	// 在 prerouting 直接丢弃。远端目的 7892 的流量不受影响（daddr 非本机）。
	guardArgs := []string{
		"add", "rule", "inet", filterTable, "prerouting",
		"iifname", bridgeIface, "fib", "daddr", "type", "local",
		"tcp", "dport", port, "drop",
	}
	out, err := exec.Command("nft", guardArgs...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft 添加代理端口防护规则失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	// 先放行目标为本机地址的流量（容器访问宿主机服务不走 TPROXY）
	fibArgs := []string{
		"add", "rule", "inet", filterTable, "prerouting",
		"iifname", bridgeIface, "fib", "daddr", "type", "local", "accept",
	}
	out, err = exec.Command("nft", fibArgs...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft 添加 TPROXY 放行规则失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	// 容器白名单：源 IP（容器 private_ip）命中则直接放行，
	// 不进入 QUIC 阻断和 TPROXY。
	bypassArgs := []string{
		"add", "rule", "inet", filterTable, "prerouting",
		"iifname", bridgeIface,
		"ip", "saddr", "@" + egressBypassSet4, "accept",
	}
	out, err = exec.Command("nft", bypassArgs...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft 添加出站白名单放行规则失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	// QUIC/HTTP3 走 UDP 443，无法被 TPROXY 分流；对劫持范围内的目标
	// 直接丢弃 UDP 443，迫使客户端回退到 TCP/TLS。
	quicArgs := []string{
		"add", "rule", "inet", filterTable, "prerouting",
		"iifname", bridgeIface,
		"ip", "daddr", "@" + egressHijackSet4,
		"udp", "dport", "443", "drop",
	}
	out, err = exec.Command("nft", quicArgs...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft 添加 QUIC 阻断规则失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	// 已建立连接的快速路径：代理 accept() 出来的 socket 带 IP_TRANSPARENT，
	// 属于该 socket 的后续报文只需打 mark（策略路由仍把包送回本机代理 socket），
	// 不必再次执行 TPROXY 查找。
	// 注意不能用 "ct state established accept"：那样不会打 mark，包会被正常
	// 转发到远端而不是交给本机代理，已建立的连接会直接中断。
	sockArgs := []string{
		"add", "rule", "inet", filterTable, "prerouting",
		"iifname", bridgeIface,
		"meta", "l4proto", "tcp",
		"socket", "transparent", "1",
		"meta", "mark", "set", mark, "accept",
	}
	out, err = exec.Command("nft", sockArgs...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft 添加 TPROXY 已连接快速路径失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	// 仅 TCP 且仅新建连接走 TPROXY（UDP 未实现中继，拦截会破坏 DNS）。
	// ct state new 非常关键：容器回给外部客户的端口映射回包属于 ESTABLISHED，
	// 若不限状态会被 TPROXY 劫持到代理端口，导致所有 TCP 端口映射不通。
	// 排除 RFC1918 私有段（容器内通信不需要 TPROXY）。
	tcpArgs := []string{
		"add", "rule", "inet", filterTable, "prerouting",
		"iifname", bridgeIface,
		"ct", "state", "new",
		"ip", "daddr", "@" + egressHijackSet4,
		"ip", "daddr", "!=", "10.0.0.0/8",
		"ip", "daddr", "!=", "172.16.0.0/12",
		"ip", "daddr", "!=", "192.168.0.0/16",
		"meta", "l4proto", "tcp",
		"tproxy", "ip", "to", ":" + port,
		"meta", "mark", "set", mark,
	}
	out, err = exec.Command("nft", tcpArgs...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft 添加 TPROXY TCP 规则失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	success = true
	logger.OK("nft TPROXY 出站规则已添加 (iif=%s → :%d, TCP)", bridgeIface, TproxyPort)
	return nil
}

// SetupTProxyPolicyRoute 配置 TPROXY 所需的 ip rule + ip route 策略路由。
// 有 tproxyMark 的包通过表 tproxyTable 路由到 lo。
func SetupTProxyPolicyRoute() error {
	mark := fmt.Sprintf("0x%x", tproxyMark)
	table := fmt.Sprintf("%d", tproxyTable)

	// ip rule add fwmark <mark> lookup <table>
	out, err := exec.Command("ip", "rule", "add", "fwmark", mark, "lookup", table).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if !strings.Contains(msg, "already exists") && !strings.Contains(msg, "File exists") {
			return fmt.Errorf("ip rule 添加失败: %v (%s)", err, msg)
		}
	}

	// ip route add local 0.0.0.0/0 dev lo table <table>
	out, err = exec.Command("ip", "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", table).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if !strings.Contains(msg, "already exists") && !strings.Contains(msg, "File exists") {
			return fmt.Errorf("ip route 添加失败: %v (%s)", err, msg)
		}
	}
	logger.OK("TPROXY 策略路由配置完成 (mark=%s table=%s)", mark, table)
	return nil
}

// CleanupTProxyPolicyRoute 删除 TPROXY 策略路由（服务停止时调用）。
func CleanupTProxyPolicyRoute() {
	mark := fmt.Sprintf("0x%x", tproxyMark)
	table := fmt.Sprintf("%d", tproxyTable)
	exec.Command("ip", "rule", "del", "fwmark", mark, "lookup", table).Run()
	exec.Command("ip", "route", "del", "local", "0.0.0.0/0", "dev", "lo", "table", table).Run()
}

// findHandles 在指定表/链中查找含有 groups 中所有词组的规则 handle。
func findHandles(table, chain string, groups []string) []string {
	out, err := exec.Command("nft", "-a", "list", "chain", "inet", table, chain).CombinedOutput()
	if err != nil {
		return nil
	}
	var handles []string
	for _, line := range strings.Split(string(out), "\n") {
		match := true
		for _, g := range groups {
			if !strings.Contains(line, g) {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		if idx := strings.Index(line, "# handle "); idx >= 0 {
			h := strings.TrimSpace(line[idx+len("# handle "):])
			if h != "" {
				handles = append(handles, h)
			}
		}
	}
	return handles
}

// expandProtocol ...
// --- BlockedCIDR 名单（nftables named set）---

const (
	// 手动封锁规则链（由 forward 链跳转）
	blockedChain = "blocked"

	// 进程检测封锁集合：命中进程的容器 IP（daddr 匹配，CNIP 源 drop）
	pblockSet4 = "pblock4"
	pblockSet6 = "pblock6"

	// 出站 TPROXY 劫持范围：只有目标 IPv4 在此集合内才进入代理
	egressHijackSet4 = "egress_hijack4"

	// 出站白名单：源 IP（容器 private_ip）在此集合内直接放行，不进入 TPROXY
	egressBypassSet4 = "egress_bypass4"

	// DNS 劫持链：把容器 DNS 查询重定向到 bridge 上的 Incus dnsmasq
	dnsHijackChain = "dnshijack"
)

// AddBlockedDropRules 在 forward 链插入跳转到手动封锁链的规则。
// SyncPortsFromMappings flush 链后需重新调用。
func AddBlockedDropRules() {
	exec.Command("nft", "insert", "rule", "inet", filterTable, filterChain,
		"jump", blockedChain).Run()
}

// AddProcessBlockRules 在 forward 链添加"命中进程容器 IP 收到 CNIP 流量则 drop"规则。
// SyncPortsFromMappings flush 链后需重新调用。
func AddProcessBlockRules() {
	cmds := [][]string{
		{"insert", "rule", "inet", filterTable, filterChain,
			"ip", "daddr", "@" + pblockSet4, "ip", "saddr", "@" + cnipSet4, "drop"},
		{"insert", "rule", "inet", filterTable, filterChain,
			"ip6", "daddr", "@" + pblockSet6, "ip6", "saddr", "@" + cnipSet6, "drop"},
	}
	for _, args := range cmds {
		exec.Command("nft", args...).Run()
	}
}

// InitProcessBlockSets 创建 pblock4/pblock6 地址集合。
func InitProcessBlockSets() error {
	cmds := [][]string{
		{"add", "set", "inet", filterTable, pblockSet4,
			"{", "type", "ipv4_addr", ";", "}"},
		{"add", "set", "inet", filterTable, pblockSet6,
			"{", "type", "ipv6_addr", ";", "}"},
	}
	for _, args := range cmds {
		out, err := exec.Command("nft", args...).CombinedOutput()
		if err != nil {
			msg := strings.TrimSpace(string(out))
			if !strings.Contains(msg, "already exists") && !strings.Contains(msg, "File exists") {
				return fmt.Errorf("nft %v 失败: %v (%s)", args, err, msg)
			}
		}
	}
	return nil
}

// AddProcessBlockedIP 把容器 IPv4/IPv6 加入进程封锁集合。空字符串跳过。
func AddProcessBlockedIP(v4, v6 string) {
	if v4 != "" {
		exec.Command("nft", "add", "element", "inet", filterTable, pblockSet4, "{", v4, "}").Run()
	}
	if v6 != "" {
		exec.Command("nft", "add", "element", "inet", filterTable, pblockSet6, "{", v6, "}").Run()
	}
}

// RemoveProcessBlockedIP 把容器 IPv4/IPv6 从进程封锁集合移除。空字符串跳过。
func RemoveProcessBlockedIP(v4, v6 string) {
	if v4 != "" {
		exec.Command("nft", "delete", "element", "inet", filterTable, pblockSet4, "{", v4, "}").Run()
	}
	if v6 != "" {
		exec.Command("nft", "delete", "element", "inet", filterTable, pblockSet6, "{", v6, "}").Run()
	}
}

// FlushProcessBlockSets 清空进程封锁集合（防火墙关闭时调用）。
func FlushProcessBlockSets() {
	exec.Command("nft", "flush", "set", "inet", filterTable, pblockSet4).Run()
	exec.Command("nft", "flush", "set", "inet", filterTable, pblockSet6).Run()
}

func InitBlockedSets() error {
	AddBlockedDropRules()
	return nil
}

// normalizeBlockEntry 校验并规范化封锁名单条目（CIDR 或单个 IP）。
// 返回 nft 可接受的原始写法、地址族（"v4"/"v6"）以及是否有效。
func normalizeBlockEntry(raw string) (entry, family string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "#") {
		return "", "", false
	}
	ipStr := raw
	if ip, _, err := net.ParseCIDR(raw); err == nil {
		ipStr = ip.String()
	} else if ip := net.ParseIP(raw); ip != nil {
		ipStr = ip.String()
	} else {
		return "", "", false
	}
	if strings.Contains(ipStr, ":") {
		return raw, "v6", true
	}
	return raw, "v4", true
}

// splitValidBlockEntries 过滤非法条目并按地址族拆分。
func splitValidBlockEntries(items []string) (v4, v6 []string, invalid int) {
	for _, raw := range items {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		entry, family, ok := normalizeBlockEntry(trimmed)
		if !ok {
			invalid++
			continue
		}
		if family == "v6" {
			v6 = append(v6, entry)
		} else {
			v4 = append(v4, entry)
		}
	}
	return v4, v6, invalid
}

// SyncBlockedCIDRs 根据手动封锁规则重建 blocked 链。
// 规则只作用于容器网络：入站匹配 oifname，出站匹配 iifname。
func SyncBlockedCIDRs(rows []models.BlockedCIDR, bridgeIface string) error {
	if bridgeIface == "" {
		return fmt.Errorf("LXC bridge 名称为空，无法生成手动封锁规则")
	}

	var rules strings.Builder
	valid := 0
	for _, row := range rows {
		cidr := strings.TrimSpace(row.CIDR)
		ip, _, err := net.ParseCIDR(cidr)
		if err != nil {
			ip = net.ParseIP(cidr)
		}
		if ip == nil {
			logger.Warn("防火墙: 忽略无效的手动封锁 CIDR: %s", cidr)
			continue
		}
		valid++

		family := "ip"
		if ip.To4() == nil {
			family = "ip6"
		}

		direction := strings.ToLower(strings.TrimSpace(row.Direction))
		if direction == "" {
			direction = "inbound"
		}
		protocol := strings.ToLower(strings.TrimSpace(row.Protocol))
		if protocol == "" {
			protocol = "both"
		}
		portsAll := row.Ports == "" || strings.EqualFold(strings.TrimSpace(row.Ports), "all")
		portExpr := strings.ReplaceAll(row.Ports, ",", ", ")

		var dirs []string
		switch direction {
		case "inbound", "outbound":
			dirs = []string{direction}
		case "both":
			dirs = []string{"inbound", "outbound"}
		default:
			dirs = []string{"inbound"}
		}

		for _, dir := range dirs {
			ifaceMatch := "oifname"
			addrMatch := "saddr"
			if dir == "outbound" {
				ifaceMatch = "iifname"
				addrMatch = "daddr"
			}

			var protos []string
			if protocol == "tcp" || protocol == "udp" {
				protos = []string{protocol}
			} else if portsAll {
				protos = []string{""}
			} else {
				// 指定端口且协议为 both：分别生成 tcp/udp
				protos = []string{"tcp", "udp"}
			}

			for _, proto := range protos {
				rules.WriteString("add rule inet ")
				rules.WriteString(filterTable)
				rules.WriteString(" ")
				rules.WriteString(blockedChain)
				rules.WriteString(" ")
				rules.WriteString(ifaceMatch)
				rules.WriteString(" ")
				rules.WriteString(bridgeIface)
				rules.WriteString(" ")
				rules.WriteString(family)
				rules.WriteString(" ")
				rules.WriteString(addrMatch)
				rules.WriteString(" ")
				rules.WriteString(cidr)
				rules.WriteString(" ")
				if proto != "" {
					rules.WriteString(proto)
					rules.WriteString(" ")
				}
				if !portsAll {
					rules.WriteString("dport { ")
					rules.WriteString(portExpr)
					rules.WriteString(" } ")
				}
				rules.WriteString("drop\n")
			}
		}
	}

	if len(rows) > 0 && valid == 0 {
		return fmt.Errorf("手动封锁名单无有效 CIDR，已保留原规则")
	}

	var script strings.Builder
	script.WriteString("flush chain inet ")
	script.WriteString(filterTable)
	script.WriteString(" ")
	script.WriteString(blockedChain)
	script.WriteString("\n")
	script.WriteString(rules.String())

	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft 同步手动封锁规则失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	logger.Info("防火墙: 已同步手动封锁规则 (%d 条 CIDR)", valid)
	return nil
}

// replaceSetElements 先清空集合，再按每批 100 条写入。
// 某一批失败时只对该批回退逐条写入，下一批仍使用批量模式。
func replaceSetElements(setName string, items []string) error {
	const batchSize = 100

	uniq := dedupeSetItems(items)
	if err := flushSet(setName); err != nil {
		return err
	}

	var failures []string
	for i := 0; i < len(uniq); i += batchSize {
		end := i + batchSize
		if end > len(uniq) {
			end = len(uniq)
		}
		batch := uniq[i:end]
		if err := addSetBatch(setName, batch); err != nil {
			logger.Warn("防火墙: 集合 %s 批量写入失败(%d 条)，回退逐条: %v",
				setName, len(batch), err)
			if ferr := addSetBatchOneByOne(setName, batch); ferr != nil {
				failures = append(failures, ferr.Error())
			}
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("集合 %s 部分元素写入失败: %s", setName, strings.Join(failures, "; "))
	}
	return nil
}

// addSetBatch 通过一次 nft -f 写入一批元素。
func addSetBatch(setName string, items []string) error {
	var script strings.Builder
	script.WriteString("add element inet ")
	script.WriteString(filterTable)
	script.WriteString(" ")
	script.WriteString(setName)
	script.WriteString(" { ")
	script.WriteString(strings.Join(items, ", "))
	script.WriteString(" }\n")

	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// addSetBatchOneByOne 逐条写入一批元素；已存在的元素跳过。
// 不执行 flush，避免清掉前面批次已经写入的数据。
func addSetBatchOneByOne(setName string, items []string) error {
	conflicts := 0
	var failed []string
	for _, el := range items {
		out, err := exec.Command("nft", "add", "element", "inet", filterTable, setName, "{", el, "}").CombinedOutput()
		if err == nil {
			continue
		}
		msg := strings.TrimSpace(string(out))
		if strings.Contains(msg, "File exists") {
			conflicts++
			continue
		}
		failed = append(failed, fmt.Sprintf("%s: %v (%s)", el, err, msg))
	}
	if conflicts > 0 {
		logger.Warn("防火墙: 集合 %s 逐条写入忽略 %d 个已存在元素", setName, conflicts)
	}
	if len(failed) == 0 {
		return nil
	}
	// 只保留前几条错误，避免日志过长
	if len(failed) > 3 {
		failed = failed[:3]
	}
	return fmt.Errorf("%s", strings.Join(failed, "; "))
}

func dedupeSetItems(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	uniq := make([]string, 0, len(items))
	for _, it := range items {
		if _, ok := seen[it]; ok {
			continue
		}
		seen[it] = struct{}{}
		uniq = append(uniq, it)
	}
	return uniq
}

func flushSet(setName string) error {
	out, err := exec.Command("nft", "flush", "set", "inet", filterTable, setName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("清空集合 %s 失败: %v (%s)", setName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func expandProtocol(protocol string) []string {
	if protocol == "both" {
		return []string{"tcp", "udp"}
	}
	return []string{protocol}
}
