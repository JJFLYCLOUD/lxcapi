package ingress

import "testing"

func TestIsSOCKS5GreetingStrict(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{
			name: "no-auth greeting",
			data: []byte{0x05, 0x01, 0x00},
			want: true,
		},
		{
			name: "password + no-auth greeting",
			data: []byte{0x05, 0x02, 0x00, 0x02},
			want: true,
		},
		{
			name: "trailing garbage",
			data: []byte{0x05, 0x01, 0x00, 0xde, 0xad},
			want: false,
		},
		{
			name: "unknown method",
			data: []byte{0x05, 0x01, 0x05},
			want: false,
		},
		{
			name: "gssapi only",
			data: []byte{0x05, 0x01, 0x01},
			want: false,
		},
		{
			name: "zero methods",
			data: []byte{0x05, 0x00},
			want: false,
		},
		{
			name: "greeting plus ipv4 connect",
			data: []byte{
				0x05, 0x01, 0x00, // greeting
				0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x01, 0xbb, // CONNECT 1.2.3.4:443
			},
			want: true,
		},
		{
			name: "greeting plus domain connect",
			data: []byte{
				0x05, 0x01, 0x00,
				0x05, 0x01, 0x00, 0x03, 0x03, 'a', '.', 'b', 0x00, 0x50,
			},
			want: true,
		},
		{
			name: "greeting plus truncated connect",
			data: []byte{
				0x05, 0x01, 0x00,
				0x05, 0x01, 0x00, 0x03, 0x10, 'a',
			},
			want: false,
		},
	}
	for _, tt := range tests {
		if got := IsSOCKSProxy(tt.data); got != tt.want {
			t.Errorf("%s: IsSOCKSProxy = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestIsSOCKS4RequestStrict(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{
			name: "connect with empty userid",
			data: []byte{0x04, 0x01, 0x00, 0x50, 1, 2, 3, 4, 0x00},
			want: true,
		},
		{
			name: "connect with userid",
			data: []byte{0x04, 0x01, 0x01, 0xbb, 1, 2, 3, 4, 'u', 's', 'e', 'r', 0x00},
			want: true,
		},
		{
			name: "missing userid terminator",
			data: []byte{0x04, 0x01, 0x00, 0x50, 1, 2, 3, 4, 'u', 's', 'e', 'r'},
			want: false,
		},
		{
			name: "non-printable userid",
			data: []byte{0x04, 0x01, 0x00, 0x50, 1, 2, 3, 4, 0x01, 0x00},
			want: false,
		},
		{
			name: "trailing data after request",
			data: []byte{0x04, 0x01, 0x00, 0x50, 1, 2, 3, 4, 0x00, 0xff},
			want: false,
		},
		{
			name: "socks4a hostname",
			data: append(
				[]byte{0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1, 0x00},
				append([]byte("example.com"), 0x00)...,
			),
			want: true,
		},
		{
			name: "socks4a missing hostname",
			data: []byte{0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1, 0x00, 0x00},
			want: false,
		},
	}
	for _, tt := range tests {
		if got := IsSOCKSProxy(tt.data); got != tt.want {
			t.Errorf("%s: IsSOCKSProxy = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestIsHTTPProxy(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{
			name: "connect request",
			data: []byte("CONNECT example.com:443 HTTP/1.1\r\n\r\n"),
			want: true,
		},
		{
			name: "plain http request",
			data: []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
			want: false,
		},
		{
			name: "http with proxy header",
			data: []byte("GET http://example.com/ HTTP/1.1\r\nProxy-Connection: keep-alive\r\n\r\n"),
			want: true,
		},
	}
	for _, tt := range tests {
		if got := IsHTTPProxy(tt.data); got != tt.want {
			t.Errorf("%s: IsHTTPProxy = %v, want %v", tt.name, got, tt.want)
		}
	}
}
