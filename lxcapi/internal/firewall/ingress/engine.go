// Package ingress 实现 lxcfilter 入站防火墙检测引擎。
// 通过 NFQUEUE 拦截进入容器端口的 TCP 流量，检测全加密代理协议
//（FET 分析，参考 OpenGFW fet.go）和明文代理协议（SOCKS/HTTP CONNECT），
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

	fetBlockTTL = 90 * time.Second // FET 判定后封锁窗口
)

// IPMatcher 判断一个 IP 是否属于特定地理位置/名单。
// firewall.GeoIPMatcher 实现此接口。
type IPMatcher interface {
	Contains(ip net.IP) bool
}

// Rule 定义单个端口的检测规则。
type Rule struct {
	Port     int
	Protocol string // "tcp" / "udp" / "both"
	Mode     string // "fet_cn_block" / "proxy_block"
	Enabled  bool
}

// blockKey 唯一标识一个 (src IP, dst port) 封锁条目。
type blockKey struct {
	IP   [16]byte
	Port int
}

// Engine 在 NFQUEUE 上对入站 TCP 流量进行协议检测和访问控制。
type Engine struct {
	mu sync.RWMutex

	cnMatcher IPMatcher       // 中国 IP 名单
	rules     map[int][]*Rule // dst-port -> rules

	// FET 临时封锁：判定为全加密流量后，在 fetBlockTTL 时间内
	// 记录 (cn-src-ip, dst-port) 对，同一连接到来直接 drop。
	fetBlocked map[blockKey]time.Time

	nf     *nfqueue.Nfqueue
	ctx    context.Context
	cancel context.CancelFunc
}

// NewEngine 创建入站检测引擎，不立即启动 NFQUEUE 监听。
func NewEngine() *Engine {
	return &Engine{
		rules:      make(map[int][]*Rule),
		fetBlocked: make(map[blockKey]time.Time),
	}
}

// SetCNMatcher 设置/更新中国 IP 匹配器（热更新，线程安全）。
func (e *Engine) SetCNMatcher(m IPMatcher) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cnMatcher = m
}

// AddRule 追加端口规则（幂等，相同端口+模式不重复添加）。
func (e *Engine) AddRule(r *Rule) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, existing := range e.rules[r.Port] {
		if existing.Mode == r.Mode {
			*existing = *r
			return
		}
	}
	e.rules[r.Port] = append(e.rules[r.Port], r)
}

// RemoveRule 删除端口规则。
func (e *Engine) RemoveRule(port int, mode string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rules := e.rules[port]
	newRules := rules[:0]
	for _, r := range rules {
		if r.Mode != mode {
			newRules = append(newRules, r)
		}
	}
	if len(newRules) == 0 {
		delete(e.rules, port)
	} else {
		e.rules[port] = newRules
	}
}

// SetRules 替换全部规则（从数据库重建时使用）。
func (e *Engine) SetRules(rules []*Rule) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules = make(map[int][]*Rule)
	for _, r := range rules {
		e.rules[r.Port] = append(e.rules[r.Port], r)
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

	go e.cleanupLoop()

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
	// 解析 IP 层（根据版本号选择解码器）
	var srcIP net.IP
	var dstPort uint16
	var payload []byte

	layerType := layers.LayerTypeIPv4
	if raw[0]>>4 == 6 {
		layerType = layers.LayerTypeIPv6
	}
	packet := gopacket.NewPacket(raw, layerType, gopacket.DecodeOptions{Lazy: false, NoCopy: true})
	if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
		if ipLayer := packet.Layer(layers.LayerTypeIPv4); ipLayer != nil {
			srcIP = ipLayer.(*layers.IPv4).SrcIP
		} else if ip6 := packet.Layer(layers.LayerTypeIPv6); ip6 != nil {
			srcIP = ip6.(*layers.IPv6).SrcIP
		}
		dstPort = uint16(tcpLayer.(*layers.TCP).DstPort)
		payload = tcpLayer.(*layers.TCP).Payload
	} else if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
		// proxy_block / FET 均基于首包 payload，UDP 亦送检
		if ipLayer := packet.Layer(layers.LayerTypeIPv4); ipLayer != nil {
			srcIP = ipLayer.(*layers.IPv4).SrcIP
		} else if ip6 := packet.Layer(layers.LayerTypeIPv6); ip6 != nil {
			srcIP = ip6.(*layers.IPv6).SrcIP
		}
		dstPort = uint16(udpLayer.(*layers.UDP).DstPort)
		payload = udpLayer.(*layers.UDP).Payload
	}

	if srcIP == nil {
		// 非 TCP 或无法解析，放行
		return nfqueue.NfAccept
	}

	e.mu.RLock()
	rules := e.rules[int(dstPort)]
	cnMatcher := e.cnMatcher
	e.mu.RUnlock()

	if len(rules) == 0 {
		return nfqueue.NfAccept
	}

	// 检查 FET 临时封锁缓存
	key := makeBlockKey(srcIP, int(dstPort))
	e.mu.RLock()
	expiry, isFetBlocked := e.fetBlocked[key]
	e.mu.RUnlock()
	if isFetBlocked && time.Now().Before(expiry) {
		return nfqueue.NfDrop
	}

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		switch rule.Mode {
		case "proxy_block":
			if len(payload) > 0 && (IsSOCKSProxy(payload) || IsHTTPProxy(payload)) {
				logger.Info("防火墙: 封锁代理协议 src=%s dport=%d", srcIP, dstPort)
				return nfqueue.NfDrop
			}
		case "fet_cn_block":
			if len(payload) > 0 && IsFET(payload) {
				if cnMatcher != nil && cnMatcher.Contains(srcIP) {
					e.recordFETBlock(key)
					logger.Info("防火墙: 封锁中国 IP FET 流量 src=%s dport=%d", srcIP, dstPort)
					return nfqueue.NfDrop
				}
			}
		}
	}
	return nfqueue.NfAccept
}

func (e *Engine) recordFETBlock(key blockKey) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.fetBlocked[key] = time.Now().Add(fetBlockTTL)
}

// cleanupLoop 定期清除过期的 FET 封锁缓存。
func (e *Engine) cleanupLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			e.mu.Lock()
			now := time.Now()
			for k, exp := range e.fetBlocked {
				if now.After(exp) {
					delete(e.fetBlocked, k)
				}
			}
			e.mu.Unlock()
		case <-e.ctx.Done():
			return
		}
	}
}

func makeBlockKey(ip net.IP, port int) blockKey {
	var k blockKey
	k.Port = port
	normalized := ip.To16()
	if normalized != nil {
		copy(k.IP[:], normalized)
	}
	return k
}

// 以下为 nftables 管理辅助函数，构造 lxcfilter 表的 NFQUEUE 规则。

// NftRules 返回针对给定端口和协议的 nftables NFQUEUE 规则字符串列表。
// priority -150 确保在 lxcnat (-100) 之前运行。
func NftRules(port int, protocol string) []string {
	var rules []string
	protos := []string{protocol}
	if protocol == "both" {
		protos = []string{"tcp", "udp"}
	}
	for _, proto := range protos {
		rules = append(rules,
			fmt.Sprintf("%s dport %d queue num %d bypass", proto, port, queueNum),
		)
	}
	return rules
}

