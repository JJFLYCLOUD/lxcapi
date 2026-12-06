package firewall

import "testing"

func TestNormalizeBlockEntry(t *testing.T) {
	tests := []struct {
		in     string
		family string
		wantOK bool
	}{
		{"1.2.3.0/24", "v4", true},
		{" 1.2.3.0/24 ", "v4", true},
		{"8.8.8.8", "v4", true},
		{"2001:db8::/32", "v6", true},
		{"::1", "v6", true},
		{"not-a-cidr", "", false},
		{"1.2.3.0/33", "", false},
		{"", "", false},
		{"# comment", "", false},
	}
	for _, tt := range tests {
		_, family, ok := normalizeBlockEntry(tt.in)
		if ok != tt.wantOK || (ok && family != tt.family) {
			t.Errorf("normalizeBlockEntry(%q) = family=%q ok=%v, want family=%q ok=%v",
				tt.in, family, ok, tt.family, tt.wantOK)
		}
	}
}

func TestSplitValidBlockEntries(t *testing.T) {
	v4, v6, invalid := splitValidBlockEntries([]string{
		"1.2.3.0/24",
		"2001:db8::/32",
		"bad-entry",
		"",
		"# comment",
		"8.8.8.8",
	})
	if len(v4) != 2 || len(v6) != 1 || invalid != 1 {
		t.Fatalf("got v4=%v v6=%v invalid=%d", v4, v6, invalid)
	}
}

func TestCompactToRanges(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "adjacent /22 blocks merge",
			in:   []string{"111.235.156.0/22", "111.235.160.0/22"},
			want: []string{"111.235.156.0-111.235.163.255"},
		},
		{
			name: "overlapping prefixes merge",
			in:   []string{"10.0.0.0/24", "10.0.0.0/25"},
			want: []string{"10.0.0.0-10.0.0.255"},
		},
		{
			name: "disjoint prefixes stay separate",
			in:   []string{"10.0.0.0/24", "10.0.2.0/24"},
			want: []string{"10.0.0.0-10.0.0.255", "10.0.2.0-10.0.2.255"},
		},
		{
			name: "single ip inside cidr",
			in:   []string{"10.0.0.5", "10.0.0.0/24"},
			want: []string{"10.0.0.0-10.0.0.255"},
		},
		{
			name: "unsorted input",
			in:   []string{"192.168.3.0/24", "192.168.0.0/22", "192.168.2.0/24"},
			want: []string{"192.168.0.0-192.168.3.255"},
		},
		{
			name: "single address",
			in:   []string{"8.8.8.8"},
			want: []string{"8.8.8.8"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := compactToRanges(tt.in)
			if len(got) != len(tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("got %v, want %v", got, tt.want)
				}
			}
		})
	}
}

func TestCompactToRangesIPv6(t *testing.T) {
	got := compactToRanges([]string{"2001:db8::/64", "2001:db8:0:1::/64"})
	if len(got) != 1 {
		t.Fatalf("expected merged ipv6 range, got %v", got)
	}
	if got[0] != "2001:db8::-2001:db8:0:1:ffff:ffff:ffff:ffff" {
		t.Fatalf("unexpected merged ipv6 range: %s", got[0])
	}
}
