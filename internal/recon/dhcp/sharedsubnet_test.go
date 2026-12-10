package dhcp

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/wan/hook"
)

func envFor(addr, router string) map[string]string {
	return map[string]string{"reason": "BOUND", "protocol": "dhcp", "new_ip_address": addr, "new_subnet_cidr": "24",
		"new_routers": router, "new_dhcp_lease_time": "86400"}
}

// A-1160: two DHCP WANs on one upstream subnet (two access devices with one factory subnet)
// are served as sent, each default by its own interface, with no alarm. The control is a lease inside a
// configured prefix, which is still kept from making its subnet route (noprefixroute, A-3339), alarmed, and given the on-link mark so its
// default has a way out.
func TestTwoWANsOnOneSubnetAreServedAsSent(t *testing.T) {
	r := newRunRig(t)
	v4 := []map[string]any{{"interface": "wan0"}, {"interface": "wan1"}}
	e := r.cfg(t, v4, nil)
	r.s.Clients.Hook(hook.Message{Owner: Key("wan0", 4), Env: envFor("192.0.2.10", "192.0.2.1")})
	r.s.Clients.Hook(hook.Message{Owner: Key("wan1", 4), Env: envFor("192.0.2.20", "192.0.2.1")})
	text := layerText(r.rt.Layer(e.Config, nil, true))
	for _, want := range []string{"192.0.2.10/24", "192.0.2.20/24", "192.0.2.1%wan0", "192.0.2.1%wan1"} {
		if !strings.Contains(text, want) {
			t.Errorf("the layer has no %s:\n%s", want, text)
		}
	}
	if strings.Contains(text, "/32") || strings.Contains(text, "onlink") || strings.Contains(text, "noprefixroute") {
		t.Errorf("a lease was cut though no prefix of the box overlaps it:\n%s", text)
	}
	if got := r.s.Clients.overlapAlerts(); len(got) != 0 {
		t.Errorf("alarms for an ordinary setup: %+v", got)
	}

	// The control: the same leases with a LAN on that subnet are cut, alarmed, and still have a route out.
	lan := effective(t, map[string][]map[string]any{"/ip/dhcp-client": v4,
		"/ip/address": {{"address": "192.0.2.254/24", "interface": "ether2"}}})
	text = layerText(r.rt.Layer(lan.Config, nil, true))
	for _, want := range []string{"192.0.2.10/24", "192.0.2.20/24", "noprefixroute=true", "onlink=true"} {
		if !strings.Contains(text, want) {
			t.Errorf("the control: the layer has no %s:\n%s", want, text)
		}
	}
	if got := r.s.Clients.overlapAlerts(); len(got) != 2 {
		t.Errorf("the control: alarms %+v, want one for each WAN", got)
	}
}
