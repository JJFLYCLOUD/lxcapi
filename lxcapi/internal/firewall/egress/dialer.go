package egress

import (
	"context"
	"fmt"
	"net"
	"time"
)

// Dialer dials outbound connections, applying per-route IP family and interface selection.
type Dialer struct{}

// NewDialer creates a Dialer.
func NewDialer() *Dialer { return &Dialer{} }

// Dial connects to host:port using network ("tcp"/"udp"), applying route policy.
// network should be "tcp" or "udp"; the dial may switch to "tcp4"/"tcp6" etc.
func (d *Dialer) Dial(ctx context.Context, network, host string, port int, route *Route) (net.Conn, error) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	family := "as_is"
	iface := ""
	if route != nil {
		if route.Action == "block" {
			return nil, fmt.Errorf("domain %s is blocked by firewall policy", host)
		}
		family = route.IPFamily
		iface = route.Interface
	}

	nd := &net.Dialer{Timeout: 15 * time.Second}
	if iface != "" {
		nd.Control = soBindToDevice(iface)
	}

	switch family {
	case "ipv4":
		return nd.DialContext(ctx, withSuffix(network, "4"), addr)
	case "ipv6":
		return nd.DialContext(ctx, withSuffix(network, "6"), addr)
	case "prefer_ipv4":
		if c, err := nd.DialContext(ctx, withSuffix(network, "4"), addr); err == nil {
			return c, nil
		}
		return nd.DialContext(ctx, withSuffix(network, "6"), addr)
	case "prefer_ipv6":
		if c, err := nd.DialContext(ctx, withSuffix(network, "6"), addr); err == nil {
			return c, nil
		}
		return nd.DialContext(ctx, withSuffix(network, "4"), addr)
	default: // as_is
		return nd.DialContext(ctx, network, addr)
	}
}

// withSuffix returns network with the address-family suffix ("4" or "6") appended,
// unless network already ends with that character.
// E.g. withSuffix("tcp", "4") = "tcp4", withSuffix("tcp4", "4") = "tcp4".
func withSuffix(network, suffix string) string {
	if len(network) > 0 && string(network[len(network)-1]) == suffix {
		return network
	}
	return network + suffix
}
