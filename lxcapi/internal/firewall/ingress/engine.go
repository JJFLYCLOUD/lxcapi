// Package ingress 实现 lxcfilter 入站防火墙检测引擎。
// 通过 NFQUEUE 拦截进入容器端口的 TCP 流量，检测全加密代理协议
// （FET 分析，参考 OpenGFW fet.go）和明文代理协议（SOCKS/HTTP CONNECT），
// 并根据规则决定 accept 或 drop。
package ingress

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/florianl/go-nfqueue/v2"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"lxcapi/pkg/logger"
)

const (
	queueNum  = 4032 // 防火墙专用 NFQUEUE 编号，避开常见服务
	queueSize = 4096

	// fetAnalyzeFlows 是端口 FET 判定的分析窗口：收集该数量的可分析流后决定。
	fetAnalyzeFlows = 5
	// fetMinPayload 是 FET 分析的最小首包长度；更短的首包不计数也不判定。
	fetMinPayload = 16
	// fetDecisionCooldown 防止决策回调执行期间同一端口被重复触发。
	fetDecisionCooldown = 2 * time.Second

	// maxFlowEntries 限制流状态表容量，超过时整体清空（新连接会重新建立状态，
	// 清空只会让正在进行的连接跳过检测，不会造成误封）。
	maxFlowEntries = 65536
	// flowIdleTimeout 是流状态的空闲回收时间。
	flowIdleTimeout = 5 * time.Minute
	// flowCleanupInterval 是流状态扫描周期。
	flowCleanupInterval = 30 * time.Second
)

// Engine 在 NFQUEUE 上对入站 TCP 流量进行协议检测和访问控制。
// 检测行为由两个全局 flag 控制：
//   - enableFET: 对所有已注册端口执行 FET 检测，命中则触发 onBlockPort 回调（端口级 CN 封锁）
//   - enableProxyBlock: 对所有已注册端口屏蔽 SOCKS/HTTP 代理协议（直接 drop）
//
// 两个 flag 独立，同时开启则每包做两种检测。
//
// 为避免把 TLS 等正常流量的中段数据误判为 FET，检测按 TCP 流进行：
// 只有观察到 SYN、且首个 payload 的序列号等于 ISN+1 时才执行一次检测，
// 之后该流直接放行（与 OpenGFW 的「流首包」语义一致）。
type Engine struct {
	mu sync.RWMutex

	ports            map[int]bool // 已注册端口集合
	enableFET        bool         // 开启 FET 检测
	enableProxyBlock bool         // 开启代理协议屏蔽

	onBlockPort func(port int) // FET 命中达到阈值时回调 Manager（端口级 CN 封锁）
	onAllowPort func(port int) // 连续 N 条流无 FET 时回调 Manager（端口白名单）

	// portDeciding 防止同一端口在冷却规则生效前被大量并发包重复触发回调。
	portDeciding map[int]bool
	// portStats 记录每个端口的 FET 分析窗口统计。
	portStats map[int]*fetPortStats

	// 流状态表：只有表内 waiting 状态的首个 payload 包会进入检测。
	flowMu sync.Mutex
	flows  map[flowKey]*flowState

	nf     *nfqueue.Nfqueue
	ctx    context.Context
	cancel context.CancelFunc
}

// flowKey 标识一条 TCP 流（仅入方向：客户端 → 映射端口）。
type flowKey struct {
	srcIP   [16]byte
	dstIP   [16]byte
	srcPort uint16
	dstPort uint16
}

// flowState 记录该流是否还在等待首个 payload 包，或已被判定为代理。
type flowState struct {
	expectSeq uint32    // 首个 payload 的期望序列号（SYN 的 seq+1）
	waiting   bool      // 尚未完成首包检测
	blocked   bool      // 已判定为代理，后续包一律丢弃
	lastSeen  time.Time // 最近一次看到该流的时间
}

// fetPortStats 记录单个端口的 FET 分析窗口。
type fetPortStats struct {
	analyzed int // 已分析流数（首包长度 >= fetMinPayload）
	fetHits  int // 其中判定为 FET 的流数
}

// NewEngine 创建入站检测引擎，不立即启动 NFQUEUE 监听。
func NewEngine() *Engine {
	return &Engine{
		ports:        make(map[int]bool),
		portDeciding: make(map[int]bool),
		portStats:    make(map[int]*fetPortStats),
		flows:        make(map[flowKey]*flowState),
	}
}

// SetFETHitCallback 注入 FET 命中回调（由 Manager 在初始化时注入）。
// Engine 检测到 FET 命中达到阈值时调用 cb(dstPort)，由 Manager 触发 nftables 封锁。
func (e *Engine) SetFETHitCallback(cb func(port int)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onBlockPort = cb
}

// SetFETCleanCallback 注入端口白名单回调（由 Manager 在初始化时注入）。
// Engine 连续分析 N 条流未命中 FET 时调用 cb(dstPort)，由 Manager 暂停该端口检测。
func (e *Engine) SetFETCleanCallback(cb func(port int)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onAllowPort = cb
}

// SetFlags 设置全局检测 flag。enableFET 开启 FET 检测，enableProxyBlock 开启代理屏蔽。
func (e *Engine) SetFlags(enableFET, enableProxyBlock bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.enableFET != enableFET {
		// FET 开关变化时重置端口窗口，避免沿用旧统计。
		e.portStats = make(map[int]*fetPortStats)
		e.portDeciding = make(map[int]bool)
	}
	e.enableFET = enableFET
	e.enableProxyBlock = enableProxyBlock
}

// SetPorts 替换已注册端口集合（从映射表重建时使用）。
func (e *Engine) SetPorts(ports []int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ports = make(map[int]bool, len(ports))
	for _, p := range ports {
		e.ports[p] = true
	}
	// 端口集合变化时重置统计，避免已移除端口的旧窗口影响后续判定。
	e.portStats = make(map[int]*fetPortStats)
	e.portDeciding = make(map[int]bool)
}

// ResetPort 清除指定端口的 FET 窗口与决策锁（冷却结束恢复检测时调用）。
func (e *Engine) ResetPort(port int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.portStats, port)
	delete(e.portDeciding, port)
}

// Start 启动 NFQUEUE 监听；已在运行时幂等返回 nil。
func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.nf != nil {
		return nil
	}
	cfg := nfqueue.Config{
		NfQueue:      uint16(queueNum),
		MaxPacketLen: 0xFFFF,
		MaxQueueLen:  uint32(queueSize),
		Copymode:     nfqueue.NfQnlCopyPacket,
		AfFamily:     0, // AF_UNSPEC
	}
	nf, err := nfqueue.Open(&cfg)
	if err != nil {
		return fmt.Errorf("打开 NFQUEUE %d 失败: %w", queueNum, err)
	}
	e.nf = nf
	ctx, cancel := context.WithCancel(context.Background())
	e.ctx = ctx
	e.cancel = cancel

	if err := nf.RegisterWithErrorFunc(ctx, e.processPacket, func(err error) int {
		if ctx.Err() != nil {
			return 1
		}
		logger.Warn("防火墙 NFQUEUE 错误: %v", err)
		return 0
	}); err != nil {
		cancel()
		e.nf = nil
		return fmt.Errorf("注册 NFQUEUE 回调失败: %w", err)
	}
	go e.flowCleanup(ctx)
	logger.OK("防火墙入站检测引擎已启动 (NFQUEUE %d)", queueNum)
	return nil
}

// Stop 停止 NFQUEUE 监听并释放资源。
func (e *Engine) Stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cancel != nil {
		e.cancel()
		e.cancel = nil
	}
	if e.nf != nil {
		e.nf.Close()
		e.nf = nil
	}
	e.flowMu.Lock()
	e.flows = make(map[flowKey]*flowState)
	e.flowMu.Unlock()
	e.portStats = make(map[int]*fetPortStats)
	e.portDeciding = make(map[int]bool)
}

// flowCleanup 定期回收空闲的流状态。
func (e *Engine) flowCleanup(ctx context.Context) {
	ticker := time.NewTicker(flowCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			e.flowMu.Lock()
			for k, st := range e.flows {
				if now.Sub(st.lastSeen) >= flowIdleTimeout {
					delete(e.flows, k)
				}
			}
			e.flowMu.Unlock()
		}
	}
}

// processPacket 由 NFQUEUE 回调；检测协议并返回 accept(1) 或 drop(0)。
// 返回值遵循 go-nfqueue 约定：0=继续处理，1=停止监听。
func (e *Engine) processPacket(a nfqueue.Attribute) int {
	if a.PacketID == nil || a.Payload == nil || len(*a.Payload) < 20 {
		if a.PacketID != nil {
			_ = e.nf.SetVerdict(*a.PacketID, nfqueue.NfAccept)
		}
		return 0
	}
	verdict := e.classify(*a.Payload)
	_ = e.nf.SetVerdict(*a.PacketID, verdict)
	return 0
}

// classify 对原始 IP 包字节做协议分析，返回 NfAccept 或 NfDrop。
func (e *Engine) classify(raw []byte) int {
	var dstPort uint16
	var payload []byte
	var tcp *layers.TCP
	var srcIP, dstIP net.IP

	layerType := layers.LayerTypeIPv4
	if raw[0]>>4 == 6 {
		layerType = layers.LayerTypeIPv6
	}
	packet := gopacket.NewPacket(raw, layerType, gopacket.DecodeOptions{Lazy: false, NoCopy: true})
	switch ip := packet.NetworkLayer().(type) {
	case *layers.IPv4:
		srcIP, dstIP = ip.SrcIP, ip.DstIP
	case *layers.IPv6:
		srcIP, dstIP = ip.SrcIP, ip.DstIP
	}
	if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
		tcp = tcpLayer.(*layers.TCP)
		dstPort = uint16(tcp.DstPort)
		payload = tcp.Payload
	} else if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
		dstPort = uint16(udpLayer.(*layers.UDP).DstPort)
		payload = udpLayer.(*layers.UDP).Payload
	} else {
		return nfqueue.NfAccept
	}

	e.mu.RLock()
	registered := e.ports[int(dstPort)]
	enableFET := e.enableFET
	enableProxy := e.enableProxyBlock
	e.mu.RUnlock()

	if !registered {
		return nfqueue.NfAccept
	}
	if !enableFET && !enableProxy {
		return nfqueue.NfAccept
	}

	// 按 TCP 流只检测首个 payload 包；TLS 等正常流量的中段数据不再参与 FET。
	var flowKeyVal flowKey
	hasFlowKey := false
	if tcp != nil {
		if srcIP == nil || dstIP == nil {
			return nfqueue.NfAccept
		}
		flowKeyVal = makeFlowKey(srcIP, uint16(tcp.SrcPort), dstIP, dstPort)
		hasFlowKey = true
		analyze, blocked := e.tcpFlowDecision(flowKeyVal, tcp.Seq, tcp.SYN && !tcp.ACK, len(payload))
		if blocked {
			return nfqueue.NfDrop
		}
		if !analyze {
			return nfqueue.NfAccept
		}
	}
	if len(payload) == 0 {
		return nfqueue.NfAccept
	}

	// proxy_block 优先检测（明文协议，直接 drop 并封锁整条流）
	if enableProxy && (IsSOCKSProxy(payload) || IsHTTPProxy(payload)) {
		if hasFlowKey {
			e.markFlowBlocked(flowKeyVal)
		}
		logger.Info("防火墙: 封锁代理协议 dport=%d", dstPort)
		return nfqueue.NfDrop
	}

	// FET 检测：按端口收集可分析流，命中 2 条则拉黑，连续 5 条干净则白名单。
	if enableFET && len(payload) >= fetMinPayload {
		isFET := IsFET(payload)
		e.mu.RLock()
		onBlockPort := e.onBlockPort
		onAllowPort := e.onAllowPort
		e.mu.RUnlock()

		block, allow := e.recordFETFlow(int(dstPort), isFET)
		if block && onBlockPort != nil {
			port := int(dstPort)
			go func() {
				onBlockPort(port)
				time.AfterFunc(fetDecisionCooldown, func() { e.clearPortDeciding(port) })
			}()
		} else if allow && onAllowPort != nil {
			port := int(dstPort)
			go func() {
				onAllowPort(port)
				time.AfterFunc(fetDecisionCooldown, func() { e.clearPortDeciding(port) })
			}()
		}

		if isFET {
			logger.Warn("防火墙: FET 命中 dport=%d", dstPort)
			return nfqueue.NfDrop
		}
	}

	return nfqueue.NfAccept
}

// recordFETFlow 记录一条可分析流的 FET 结果，并返回是否应拉黑/白名单。
// 规则：
//   - 命中 >=2 条 → 拉黑
//   - 窗口内命中 0 条 → 白名单
//   - 命中 1 条 → 重置窗口，继续观察
func (e *Engine) recordFETFlow(port int, isFET bool) (block, allow bool) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.portDeciding[port] {
		return false, false
	}
	st := e.portStats[port]
	if st == nil {
		st = &fetPortStats{}
		e.portStats[port] = st
	}
	st.analyzed++
	if isFET {
		st.fetHits++
	}

	switch {
	case st.fetHits >= 2:
		delete(e.portStats, port)
		e.portDeciding[port] = true
		return true, false
	case st.analyzed >= fetAnalyzeFlows:
		if st.fetHits == 0 {
			delete(e.portStats, port)
			e.portDeciding[port] = true
			return false, true
		}
		// 恰好 1 次命中：重置统计，继续观察。
		st.analyzed = 0
		st.fetHits = 0
	}
	return false, false
}

// clearPortDeciding 清除端口的决策锁，允许下一轮窗口重新判定。
func (e *Engine) clearPortDeciding(port int) {
	e.mu.Lock()
	delete(e.portDeciding, port)
	e.mu.Unlock()
}

// makeFlowKey 构造规范化流 key（IPv4 以 IPv4-mapped IPv6 形式存储）。
func makeFlowKey(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16) flowKey {
	var k flowKey
	if v := srcIP.To16(); v != nil {
		copy(k.srcIP[:], v)
	}
	if v := dstIP.To16(); v != nil {
		copy(k.dstIP[:], v)
	}
	k.srcPort = srcPort
	k.dstPort = dstPort
	return k
}

// tcpFlowDecision 判断该 TCP 包是否需要执行检测，以及该流是否已被判定为代理。
//   - analyze=true：当前包是该流的首个 payload，应执行一次检测
//   - blocked=true：该流已被判定为代理，当前包（含首包重传）必须丢弃
//
// 只有满足「观察到客户端 SYN」且「序列号等于 ISN+1」时才返回 analyze=true；
// 未观察到 SYN 的连接（规则中途启用/连接已建立）直接跳过检测。
func (e *Engine) tcpFlowDecision(key flowKey, seq uint32, syn bool, payloadLen int) (analyze, blocked bool) {
	e.flowMu.Lock()
	defer e.flowMu.Unlock()

	now := time.Now()
	st, ok := e.flows[key]

	if syn {
		// 每个 SYN 都视为（重新）建立连接：端口复用后同一 4 元组会再次收到 SYN。
		// 新连接不受上一条连接代理判定影响。
		if !ok && !e.ensureFlowCapacityLocked() {
			return false, false
		}
		st = &flowState{expectSeq: seq + 1, waiting: true, lastSeen: now}
		e.flows[key] = st
		// TCP Fast Open：SYN 携带数据时，payload 从 seq+1 开始
		if payloadLen > 0 {
			st.waiting = false
			return true, false
		}
		return false, false
	}

	if !ok {
		// 没有见过 SYN：可能是规则启用前已建立的连接，或乱序到达的后续包。
		// 标记为不检测，避免把 TLS record 中段误判为 FET。
		if !e.ensureFlowCapacityLocked() {
			return false, false
		}
		e.flows[key] = &flowState{waiting: false, lastSeen: now}
		return false, false
	}

	st.lastSeen = now
	if st.blocked {
		return false, true
	}
	if !st.waiting || payloadLen == 0 {
		return false, false
	}
	if seq != st.expectSeq {
		// 乱序/重传：等待真正的首包，不分析当前段。
		return false, false
	}
	st.waiting = false
	return true, false
}

// markFlowBlocked 将整条流标记为已封锁，后续包全部丢弃，
// 避免代理客户端通过 TCP 重传首包绕过检测。
func (e *Engine) markFlowBlocked(key flowKey) {
	e.flowMu.Lock()
	defer e.flowMu.Unlock()
	if st, ok := e.flows[key]; ok {
		st.blocked = true
		st.waiting = false
		st.lastSeen = time.Now()
	}
}

// ensureFlowCapacityLocked 判断流表是否还能容纳新条目（调用方需持有 flowMu）。
// 达到上限后不再记录新流：这些连接跳过检测，由 TTL 回收后再逐步恢复。
func (e *Engine) ensureFlowCapacityLocked() bool {
	return len(e.flows) < maxFlowEntries
}
