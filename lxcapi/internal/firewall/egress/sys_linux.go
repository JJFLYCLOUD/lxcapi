//go:build linux

package egress

import (
	"context"
	"fmt"
	"net"
	"syscall"
)

// tproxyListen creates a TCP listener with IP_TRANSPARENT set so the kernel
// delivers TPROXY-redirected connections to us with their original dst address.
// iface 非空时同时设置 SO_BINDTODEVICE，只接受从该网卡进入的连接。
func tproxyListen(port int, iface string) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var ctrlErr error
			if err := c.Control(func(fd uintptr) {
				// IP_TRANSPARENT = 19: accept non-local destinations (TPROXY)
				if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, 19, 1); err != nil {
					ctrlErr = err
					return
				}
				// SO_REUSEADDR to allow quick restart
				if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
					ctrlErr = err
					return
				}
				if iface != "" {
					// SO_BINDTODEVICE = 25: 只接收该网卡进入的连接
					if err := syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, 25, iface); err != nil {
						ctrlErr = err
					}
				}
			}); err != nil {
				return err
			}
			return ctrlErr
		},
	}
	addr := fmt.Sprintf("0.0.0.0:%d", port)
	return lc.Listen(context.Background(), "tcp", addr)
}

// soBindToDevice returns a Control function that binds the socket to a named
// network interface via SO_BINDTODEVICE (Linux). Requires CAP_NET_RAW.
func soBindToDevice(iface string) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var ctrlErr error
		if err := c.Control(func(fd uintptr) {
			// SO_BINDTODEVICE = 25
			ctrlErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, 25, iface)
		}); err != nil {
			return err
		}
		return ctrlErr
	}
}
