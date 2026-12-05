package egress

import "testing"

func TestNeedMoreSniff(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want bool
	}{
		{
			name: "tls incomplete record",
			// handshake(0x16) version 1.2, record length 100, only 5 bytes present
			in:   []byte{0x16, 0x03, 0x03, 0x00, 0x64},
			want: true,
		},
		{
			name: "tls complete record",
			// record length 0 -> header alone is complete enough for sniffing
			in:   []byte{0x16, 0x03, 0x03, 0x00, 0x00},
			want: false,
		},
		{
			name: "http incomplete headers",
			in:   []byte("GET / HTTP/1.1\r\nHost: example.com"),
			want: true,
		},
		{
			name: "http complete headers",
			in:   []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
			want: false,
		},
		{
			name: "unknown protocol",
			in:   []byte{0x00, 0x01, 0x02, 0x03},
			want: false,
		},
	}
	for _, tt := range tests {
		if got := needMoreSniff(tt.in); got != tt.want {
			t.Errorf("%s: needMoreSniff = %v, want %v", tt.name, got, tt.want)
		}
	}
}
