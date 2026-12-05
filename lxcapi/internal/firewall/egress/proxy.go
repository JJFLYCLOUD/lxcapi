// Package egress implements the transparent proxy for container outbound traffic.
// It accepts TPROXY-redirected TCP connections, sniffs the destination domain
// via TLS SNI or HTTP Host, matches DomainRoute rules, and dials outbound using
// the selected IP family and network interface.
package egress

import (
	"context"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"lxcapi/pkg/logger"
)

// ListenPort is the TPROXY listen port; must match firewall.TproxyPort.
const ListenPort = 7892

// sniffTimeout 是等待客户端首个数据包的时长。超时后仍继续转发，
// 仅按默认路由处理（SMTP 等服务端先发 banner 的协议不会被断开）。
const sniffTimeout = 300 * time.Millisecond

// Server is the TPROXY transparent proxy server for egress traffic.
type Server struct {
	dialer   *Dialer
	iface    string // 绑定的入口网卡（LXC bridge），空表示不限
	listener net.Listener
	localIPs map[string]struct{}
	router   atomicRouter
	ctx      context.Context
	cancel   context.CancelFunc
}

// atomicRouter 允许热更新 Router 而不加锁。
type atomicRouter struct {
	mu sync.RWMutex
	r  *Router
}

func (a *atomicRouter) get() *Router {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.r
}

func (a *atomicRouter) set(r *Router) {
	a.mu.Lock()
	a.r = r
	a.mu.Unlock()
}

// NewServer creates an egress Server. Call Start() to begin listening.
// iface 非空时监听 socket 会通过 SO_BINDTODEVICE 只接收该网卡的流量。
func NewServer(router *Router, iface string) *Server {
	s := &Server{dialer: NewDialer(), iface: iface}
	s.router.set(router)
	return s
}

// Start begins listening for TPROXY-redirected connections.
func (s *Server) Start() error {
	ln, err := tproxyListen(ListenPort, s.iface)
	if err != nil {
		return err
	}

	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.listener = ln
	s.localIPs = collectLocalIPs()
	if s.iface != "" {
		logger.OK("防火墙出站代理已启动，监听 :%d (TPROXY, iface=%s)", ListenPort, s.iface)
	} else {
		logger.OK("防火墙出站代理已启动，监听 :%d (TPROXY)", ListenPort)
	}

	go s.acceptLoop()
	return nil
}

// Stop shuts down the server.
func (s *Server) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
	if s.listener != nil {
		s.listener.Close()
	}
}

func (s *Server) acceptLoop() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			logger.Warn("防火墙出站代理 accept 错误: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(src net.Conn) {
	defer src.Close()

	// 读取首批数据用于协议嗅探。不能用长超时决定连接生死：
	// 服务端先发 banner 的协议（SMTP/FTP/数据库等）此时没有客户端数据，
	// 超时后应继续正常转发，而不是断开。
	buf := make([]byte, 4096)
	_ = src.SetReadDeadline(time.Now().Add(sniffTimeout))
	n, err := src.Read(buf)
	_ = src.SetReadDeadline(time.Time{})
	if n == 0 {
		// 超时 → 服务端先说话，无域名可嗅探，继续按默认路由转发；
		// 其它错误（EOF/连接重置等）→ 客户端已关闭，直接结束。
		if err == nil || !isTimeout(err) {
			return
		}
	}
	var payload []byte
	if n > 0 {
		payload = buf[:n]
	}

	// TPROXY 保留原始目的地址：accepted 连接的 LocalAddr 即原始 dst
	dstAddr := src.LocalAddr()
	dstHost, dstPortStr, err := net.SplitHostPort(dstAddr.String())
	if err != nil {
		return
	}
	port, err := strconv.Atoi(dstPortStr)
	if err != nil {
		return
	}

	// 防止直接连接代理端口形成自递归：容器访问 bridge IP:7892 时
	// LocalAddr 就是本机地址，如果继续 Dial 会连回自己。
	if port == ListenPort {
		if _, local := s.localIPs[dstHost]; local {
			return
		}
	}

	// 嗅探域名
	sniff := Sniff(payload)
	host := dstHost
	if sniff.Domain != "" {
		host = sniff.Domain
	}

	// 域名路由匹配：先按嗅探到的域名匹配，未命中或无域名时回退到默认路由。
	var route *Route
	if router := s.router.get(); router != nil {
		if sniff.Domain != "" {
			route = router.Match(sniff.Domain)
		}
		if route == nil {
			route = router.MatchDefault()
		}
	}

	dst, err := s.dialer.Dial(s.ctx, "tcp", host, port, route)
	if err != nil {
		if route != nil && route.Action == "block" {
			logger.Info("防火墙: 出站封锁 %s", host)
		} else {
			logger.Warn("防火墙出站拨号失败 %s:%d: %v", host, port, err)
		}
		return
	}
	defer dst.Close()

	// 将已读的首批数据发出
	if len(payload) > 0 {
		if _, err := dst.Write(payload); err != nil {
			return
		}
	}

	// 双向复制
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(dst, src)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(src, dst)
		done <- struct{}{}
	}()
	<-done
}

// collectLocalIPs 收集本机所有接口地址，用于识别「直连代理端口」的自递归连接。
func collectLocalIPs() map[string]struct{} {
	set := make(map[string]struct{})
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return set
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && ipnet.IP != nil {
			set[ipnet.IP.String()] = struct{}{}
		}
	}
	return set
}

func isTimeout(err error) bool {
	if ne, ok := err.(net.Error); ok {
		return ne.Timeout()
	}
	return false
}
