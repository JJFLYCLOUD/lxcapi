package firewall

import "testing"

func TestNormalizeCmdline(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "absolute path with args",
			raw:  "/usr/local/bin/xray\x00--config\x00/etc/xray.json\x00",
			want: "/usr/local/bin/xray --config /etc/xray.json",
		},
		{
			name: "bare name",
			raw:  "board-node\x00",
			want: "board-node",
		},
		{
			name: "empty",
			raw:  "",
			want: "",
		},
		{
			name: "consecutive nul",
			raw:  "v2bx\x00\x00--run\x00",
			want: "v2bx --run",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := normalizeCmdline([]byte(tt.raw)); got != tt.want {
				t.Fatalf("normalizeCmdline = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFilterProcessIPs(t *testing.T) {
	tests := []struct {
		name               string
		v4, v6             string
		enableV4, enableV6 bool
		wantV4, wantV6     string
	}{
		{"both enabled", "1.2.3.4", "2001:db8::1", true, true, "1.2.3.4", "2001:db8::1"},
		{"v4 only", "1.2.3.4", "2001:db8::1", true, false, "1.2.3.4", ""},
		{"v6 only", "1.2.3.4", "2001:db8::1", false, true, "", "2001:db8::1"},
		{"both disabled", "1.2.3.4", "2001:db8::1", false, false, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v4, v6 := filterProcessIPs(tt.v4, tt.v6, tt.enableV4, tt.enableV6)
			if v4 != tt.wantV4 || v6 != tt.wantV6 {
				t.Fatalf("got v4=%q v6=%q, want v4=%q v6=%q", v4, v6, tt.wantV4, tt.wantV6)
			}
		})
	}
}

func TestMatchProcessCmdline(t *testing.T) {
	patterns := splitProcessNames("xrayr|v2bx|v2node|soga|heka|board-node|arinode|oxrift|/opt/custom-bin")

	tests := []struct {
		name  string
		procs []string
		want  bool
	}{
		{"absolute path xrayr", []string{normalizeCmdline([]byte("/usr/local/bin/xrayr\x00run\x00"))}, true},
		{"path with version suffix", []string{normalizeCmdline([]byte("/opt/v2bx-linux-amd64\x00"))}, true},
		{"full path pattern", []string{normalizeCmdline([]byte("/opt/custom-bin\x00serve\x00"))}, true},
		{"unrelated", []string{normalizeCmdline([]byte("/usr/bin/nginx\x00-g\x00daemon off;\x00"))}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchProcess(tt.procs, patterns); got != tt.want {
				t.Fatalf("matchProcess = %v, want %v", got, tt.want)
			}
		})
	}
}
