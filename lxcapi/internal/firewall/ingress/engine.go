// Package ingress 实现 lxcfilter 入站防火墙检测引擎。
// 通过 NFQUEUE 拦截进入容器端口的 TCP 流量，检测全加密代理协议
// （FET 分析，参考 OpenGFW fet.go）和明文代理协议（SOCKS/HTTP CONNECT），
// 并根据规则决定 accept 或 drop。
package ingress

import (
	"context"
	"fmt"
	"sync"

	"github.com/florianl/go-nfqueue/v2"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"lxcapi/pkg/logger"
)

const (
	queueNum  = 4032 // 防火墙专用 NFQUEUE 编号，避开常见服务
	queueSize = 4096
)

// Engine 在 NFQUEUE 上对入站 TCP 流量进行协议检测和访问控制。
// 检测行为由两个全局 flag 控制：
//   - enableFET: 对所有已注册端口执行 FET 检测，命中则触发 onBlockPort 回调（端口级 CN 封锁）
//   - enableProxyBlock: 对所有已注册端口屏蔽 SOCKS/HTTP 代理协议（直接 drop）
//
// 两个 flag 独立，同时开启则每包做两种检测。
type Engine struct {
	mu sync.RWMutex

	ports            map[int]bool // 已注册端口集合
	enableFET        bool         // 开启 FET 检测
	enableProxyBlock bool         // 开启代理协议屏蔽

	onBlockPort func(port int) // FET 命中时回调 Manager（端口级封锁）

	// fetBlocking 防止同一端口在规则移除前被大量并发包重复触发回调。
	fetBlocking map[int]bool

	nf     *nfqueue.Nfqueue
	ctx    context.Context
	cancel context.CancelFunc
}

// NewEngine 创建入站检测引擎，不立即启动 NFQUEUE 监听。
func NewEngine() *Engine {
	return &Engine{
		ports:       make(map[int]bool),
		fetBlocking: make(map[int]bool),
	}
}

// SetFETHitCallback 注入 FET 命中回调（由 Manager 在初始化时注入）。
// Engine 检测到 FET 流量时调用 cb(dstPort)，由 Manager 触发 nftables 封锁。
func (e *Engine) SetFETHitCallback(cb func(port int)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onBlockPort = cb
}

// SetFlags 设置全局检测 flag。enableFET 开启 FET 检测，enableProxyBlock 开启代理屏蔽。
func (e *Engine) SetFlags(enableFET, enableProxyBlock bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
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

	layerType := layers.LayerTypeIPv4
	if raw[0]>>4 == 6 {
		layerType = layers.LayerTypeIPv6
	}
	packet := gopacket.NewPacket(raw, layerType, gopacket.DecodeOptions{Lazy: false, NoCopy: true})
	if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
		dstPort = uint16(tcpLayer.(*layers.TCP).DstPort)
		payload = tcpLayer.(*layers.TCP).Payload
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
	onBlockPort := e.onBlockPort
	e.mu.RUnlock()

	if !registered {
		return nfqueue.NfAccept
	}
	if len(payload) == 0 {
		return nfqueue.NfAccept
	}

	// proxy_block 优先检测（明文协议，直接 drop）
	if enableProxy && (IsSOCKSProxy(payload) || IsHTTPProxy(payload)) {
		logger.Info("防火墙: 封锁代理协议 dport=%d", dstPort)
		return nfqueue.NfDrop
	}

	// FET 检测（全加密流量，命中后端口级封锁中国 IP）
	if enableFET && IsFET(payload) {
		if onBlockPort != nil {
			e.mu.Lock()
			already := e.fetBlocking[int(dstPort)]
			if !already {
				e.fetBlocking[int(dstPort)] = true
			}
			e.mu.Unlock()
			if !already {
				port := int(dstPort)
				go func() {
					defer func() {
						e.mu.Lock()
						delete(e.fetBlocking, port)
						e.mu.Unlock()
					}()
					onBlockPort(port)
				}()
			}
		}
		logger.Warn("防火墙: FET 命中 dport=%d，封锁端口（中国 IP）", dstPort)
		return nfqueue.NfDrop
	}

	return nfqueue.NfAccept
}
