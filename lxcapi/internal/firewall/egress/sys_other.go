//go:build !linux

package egress

import (
	"fmt"
	"net"
	"syscall"
)

// tproxyListen is a stub on non-Linux platforms; TPROXY requires Linux.
func tproxyListen(port int, iface string) (net.Listener, error) {
	return nil, fmt.Errorf("TPROXY 仅支持 Linux")
}

// soBindToDevice is a stub on non-Linux platforms; SO_BINDTODEVICE is Linux-only.
// It leaves the socket unbound, so the dial proceeds via the default route.
func soBindToDevice(iface string) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		return nil
	}
}
