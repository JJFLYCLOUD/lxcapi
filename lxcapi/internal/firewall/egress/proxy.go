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

// Server is the TPROXY transparent proxy server for egress traffic.
type Server struct {
	dialer   *Dialer
	listener net.Listener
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
func NewServer(router *Router) *Server {
	s := &Server{dialer: NewDialer()}
	s.router.set(router)
	return s
}

// SetRouter swaps the domain router atomically (hot-reload).
func (s *Server) SetRouter(r *Router) {
	s.router.set(r)
}

// Start begins listening for TPROXY-redirected connections.
func (s *Server) Start() error {
	ln, err := tproxyListen(ListenPort)
	if err != nil {
		return err
	}

	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.listener = ln
	logger.OK("防火墙出站代理已启动，监听 :%d (TPROXY)", ListenPort)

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

	// 读取首批数据（用于协议嗅探）
	buf := make([]byte, 4096)
	src.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := src.Read(buf)
	src.SetReadDeadline(time.Time{})
	if err != nil || n == 0 {
		return
	}
	payload := buf[:n]

	// TPROXY 保留原始目的地址：accepted 连接的 LocalAddr 即原始 dst
	dstAddr := src.LocalAddr()
	dstHost, dstPortStr, err := net.SplitHostPort(dstAddr.String())
	if err != nil {
		return
	}
	port, _ := strconv.Atoi(dstPortStr)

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
	if _, err := dst.Write(payload); err != nil {
		return
	}

	// 双向复制
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(dst, src)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(src, dst)
		done <- struct{}{}
	}()
	<-done
}
