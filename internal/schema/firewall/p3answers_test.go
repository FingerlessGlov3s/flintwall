package firewall_test

import (
	"testing"

	"flintwall.org/flintwall/internal/schema/firewall"
)

// A-2382: proxy-ndp-max takes a count from 16 to 1048576, 8192 unless set. Deny: 0 (no limit is not offered, as
// a host on the link could then fill the table), 15, past the top, text. Control: the ends and the default.
func TestProxyNDPMaxBounds(t *testing.T) {
	f := firewall.NAT.Field("proxy-ndp-max")
	if f == nil {
		t.Fatal("proxy-ndp-max is not a field of /firewall/nat")
	}
	if f.Default != 8192 {
		t.Errorf("default %v, want 8192", f.Default)
	}
	for _, bad := range []any{0, 15, 1048577, -1, "many", ""} {
		if _, err := f.Type.Normalize(bad); err == nil {
			t.Errorf("%v was taken", bad)
		}
	}
	for _, ok := range []any{16, 8192, 1048576, 100000} {
		if _, err := f.Type.Normalize(ok); err != nil {
			t.Errorf("control: %v refused: %v", ok, err)
		}
	}
}
