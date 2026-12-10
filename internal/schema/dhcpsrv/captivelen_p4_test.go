package dhcpsrv

import (
	"strings"
	"testing"
)

// DHCPv4's captive-portal-url goes in an option whose length is one byte, so 255 bytes is
// the most; DHCPv6's option has a 16-bit length and keeps 512.
func TestCaptivePortalURLLengthMatchesTheOption(t *testing.T) {
	url := func(n int) string { return "https://portal.example/" + strings.Repeat("a", n-len("https://portal.example/")) }
	ft := Network.Field("captive-portal-url").Type
	if _, err := ft.Normalize(url(255)); err != nil {
		t.Errorf("255 bytes refused for DHCPv4: %v", err)
	}
	if _, err := ft.Normalize(url(256)); err == nil {
		t.Error("256 bytes accepted for DHCPv4, in an option that holds 255")
	}
	f6 := Server6.Field("captive-portal-url").Type
	if _, err := f6.Normalize(url(400)); err != nil {
		t.Errorf("400 bytes refused for DHCPv6: %v", err)
	}
}
