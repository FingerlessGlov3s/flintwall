package ppp_test

import (
	"testing"

	"flintwall.org/flintwall/internal/schema/all"
)

// T-WANCHECK-4 (A-5583). A PPPoE client installs its default route unless told not to, as a DHCP client does,
// because a PPPoE session is a WAN; an L2TP client does not (a default through a tunnel can take the tunnel's
// own packets: W-L2TP-1), and neither installs an IPv6 default (the peer's router advertisement gives it).
// The defaults are read from the registry, beside a DHCP client's as the model.
func TestWANClientsDefaultRouteDefaults(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path, field string
		want        bool
	}{
		{"/interface/pppoe-client", "add-default-route", true},
		{"/interface/pppoe-client", "add-default-route6", false},
		{"/interface/l2tp-client", "add-default-route", false},
		{"/interface/l2tp-client", "add-default-route6", false},
	} {
		f := reg.Object(c.path).Field(c.field)
		if f == nil {
			t.Fatalf("%s has no %s", c.path, c.field)
		}
		if got := f.DefaultValue().Bool(); got != c.want {
			t.Errorf("%s %s defaults to %v, want %v", c.path, c.field, got, c.want)
		}
	}
	// The model: a DHCP client's default is yes.
	if got := reg.Object("/ip/dhcp-client").Field("add-default-route").DefaultValue().Str(); got != "yes" {
		t.Errorf("a DHCP client's add-default-route defaults to %q, the model for the PPPoE client's", got)
	}
}
