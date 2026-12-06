package models

import (
	"reflect"
	"testing"
)

func TestParseHijackCIDRs(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{"json array", `["142.250.0.0/15","172.217.0.0/16"]`, []string{"142.250.0.0/15", "172.217.0.0/16"}},
		{"newline text", "142.250.0.0/15\n172.217.0.0/16\n", []string{"142.250.0.0/15", "172.217.0.0/16"}},
		{"comma text", "142.250.0.0/15, 172.217.0.0/16", []string{"142.250.0.0/15", "172.217.0.0/16"}},
		{"empty", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ParseHijackCIDRs(tt.in); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("ParseHijackCIDRs(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestNormalizeHijackCIDRs(t *testing.T) {
	got, err := NormalizeHijackCIDRs("142.250.0.0/15\n172.217.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	if got != `["142.250.0.0/15","172.217.0.0/16"]` {
		t.Fatalf("unexpected normalized value: %s", got)
	}

	empty, err := NormalizeHijackCIDRs("")
	if err != nil {
		t.Fatal(err)
	}
	if empty != "[]" {
		t.Fatalf("empty should normalize to [], got %s", empty)
	}
}
