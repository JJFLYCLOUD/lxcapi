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
