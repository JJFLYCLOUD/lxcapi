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
