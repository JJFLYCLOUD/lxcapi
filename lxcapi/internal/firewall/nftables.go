package firewall

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os/exec"
	"sort"
	"strings"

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
	blockedSet4 = "blocked4"
	blockedSet6 = "blocked6"

	// 进程检测封锁集合：命中进程的容器 IP（daddr 匹配，CNIP 源 drop）
	pblockSet4 = "pblock4"
	pblockSet6 = "pblock6"
)

// AddBlockedDropRules 添加"拒绝名单来源访问容器端口"规则（forward 链最前）。
// reloadIngressRules flush 链后需重新调用。
func AddBlockedDropRules() {
	cmds := [][]string{
		{"insert", "rule", "inet", filterTable, filterChain, "ip", "saddr", "@" + blockedSet4, "drop"},
		{"insert", "rule", "inet", filterTable, filterChain, "ip6", "saddr", "@" + blockedSet6, "drop"},
	}
	for _, args := range cmds {
		exec.Command("nft", args...).Run()
	}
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
	cmds := [][]string{
		{"add", "set", "inet", filterTable, blockedSet4,
			"{", "type", "ipv4_addr", ";", "flags", "interval", ";", "auto-merge", ";", "}"},
		{"add", "set", "inet", filterTable, blockedSet6,
			"{", "type", "ipv6_addr", ";", "flags", "interval", ";", "auto-merge", ";", "}"},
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

// ipRange 表示一个地址区间（闭区间）。
type ipRange struct {
	start *big.Int
	end   *big.Int
	v6    bool
}

// compactToRanges 将 CIDR/IP 列表合并为互不重叠、互不相邻的地址区间。
// nft interval 集合在没有 auto-merge 时会拒绝相邻/重叠元素并报 File exists，
// 因此在写入前统一做区间合并，输出 "a-b" 或单个地址。
func compactToRanges(items []string) []string {
	ranges := make([]ipRange, 0, len(items))
	for _, raw := range items {
		var p netip.Prefix
		if parsed, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
			p = parsed.Masked()
		} else if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
			p = netip.PrefixFrom(addr, addr.BitLen())
		} else {
			continue
		}

		v6 := p.Addr().Is6()
		bits := 32
		if v6 {
			bits = 128
		}
		start := addrToInt(p.Addr(), v6)
		hostBits := bits - p.Bits()
		size := new(big.Int).Lsh(big.NewInt(1), uint(hostBits))
		end := new(big.Int).Sub(new(big.Int).Add(start, size), big.NewInt(1))
		ranges = append(ranges, ipRange{start: start, end: end, v6: v6})
	}

	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].v6 != ranges[j].v6 {
			return !ranges[i].v6 // IPv4 在前
		}
		return ranges[i].start.Cmp(ranges[j].start) < 0
	})

	merged := make([]ipRange, 0, len(ranges))
	one := big.NewInt(1)
	for _, r := range ranges {
		if len(merged) > 0 {
			last := &merged[len(merged)-1]
			if last.v6 == r.v6 {
				limit := new(big.Int).Add(last.end, one)
				if r.start.Cmp(limit) <= 0 { // 重叠或相邻
					if r.end.Cmp(last.end) > 0 {
						last.end = r.end
					}
					continue
				}
			}
		}
		merged = append(merged, r)
	}

	out := make([]string, 0, len(merged))
	for _, r := range merged {
		start := intToAddr(r.start, r.v6).String()
		end := intToAddr(r.end, r.v6).String()
		if start == end {
			out = append(out, start)
		} else {
			out = append(out, start+"-"+end)
		}
	}
	return out
}

func addrToInt(a netip.Addr, v6 bool) *big.Int {
	if v6 {
		b := a.As16()
		return new(big.Int).SetBytes(b[:])
	}
	b := a.As4()
	return new(big.Int).SetUint64(uint64(binary.BigEndian.Uint32(b[:])))
}

func intToAddr(x *big.Int, v6 bool) netip.Addr {
	if v6 {
		var b [16]byte
		x.FillBytes(b[:])
		return netip.AddrFrom16(b)
	}
	var b [4]byte
	x.FillBytes(b[:])
	return netip.AddrFrom4(b)
}

// SyncBlockedCIDRs 用给定 CIDR 列表整体重建 blocked4/blocked6 集合内容。
// 会先过滤非法条目；若名单非空但没有任何有效条目，则保留现有规则不动。
func SyncBlockedCIDRs(cidrs []string) error {
	v4, v6, invalid := splitValidBlockEntries(cidrs)
	if len(cidrs) > 0 && len(v4)+len(v6) == 0 {
		return fmt.Errorf("封锁名单无有效 IP/CIDR（非法 %d 条），已保留原规则", invalid)
	}
	if invalid > 0 {
		logger.Warn("防火墙: 忽略 %d 条非法封锁名单条目", invalid)
	}
	// 合并相邻/重叠区间，避免 interval 集合报 File exists。
	v4 = compactToRanges(v4)
	v6 = compactToRanges(v6)

	if err := replaceSetElements(blockedSet4, v4); err != nil {
		return err
	}
	if err := replaceSetElements(blockedSet6, v6); err != nil {
		return err
	}
	logger.Info("防火墙: 已同步封锁名单 (IPv4: %d, IPv6: %d)", len(v4), len(v6))
	return nil
}

// replaceSetElements 在同一个 nft 事务中先清空集合再批量写入元素。
// 这样 flush 与 add 之间不会留出空窗，也不会被其它写入插入。
// 使用单次 `nft -f -`（stdin 脚本）代替逐条 exec。
// 每 chunkSize 条合并为一行，避免单行过长触发 nft 解析限制。
func replaceSetElements(setName string, items []string) error {
	const chunkSize = 500

	uniq := dedupeSetItems(items)

	var script strings.Builder
	script.WriteString("flush set inet ")
	script.WriteString(filterTable)
	script.WriteString(" ")
	script.WriteString(setName)
	script.WriteString("\n")
	for i := 0; i < len(uniq); i += chunkSize {
		end := i + chunkSize
		if end > len(uniq) {
			end = len(uniq)
		}
		script.WriteString("add element inet ")
		script.WriteString(filterTable)
		script.WriteString(" ")
		script.WriteString(setName)
		script.WriteString(" { ")
		script.WriteString(strings.Join(uniq[i:end], ", "))
		script.WriteString(" }\n")
	}

	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script.String())
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	msg := strings.TrimSpace(string(out))
	// 数据已经合并为互不重叠区间，正常不应再出现 File exists。
	// 如果仍出现，回退到逐条写入并忽略已存在元素，保证其余条目能落盘。
	if strings.Contains(msg, "File exists") {
		logger.Warn("防火墙: 集合 %s 批量写入出现 File exists，回退逐条写入", setName)
		return replaceSetElementsOneByOne(setName, uniq)
	}
	return fmt.Errorf("nft 批量写入集合失败(%s, %d 条): %v (%s)",
		setName, len(uniq), err, msg)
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

func replaceSetElementsOneByOne(setName string, items []string) error {
	if err := flushSet(setName); err != nil {
		return err
	}
	conflicts := 0
	for _, el := range items {
		out, err := exec.Command("nft", "add", "element", "inet", filterTable, setName, "{", el, "}").CombinedOutput()
		if err != nil {
			msg := strings.TrimSpace(string(out))
			if strings.Contains(msg, "File exists") {
				conflicts++
				continue
			}
			return fmt.Errorf("nft 逐条写入集合失败(%s, 元素 %s): %v (%s)",
				setName, el, err, msg)
		}
	}
	if conflicts > 0 {
		logger.Warn("防火墙: 集合 %s 逐条写入忽略 %d 个已存在元素", setName, conflicts)
	}
	return nil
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
