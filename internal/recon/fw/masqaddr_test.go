package fw

import (
	"net/netip"
	"reflect"
	"testing"

	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

func ifa(s string, global, dep bool) IfAddr {
	return IfAddr{Addr: netip.MustParseAddr(s), Global: global, Deprecated: dep}
}

// A-861: a family with no global address on an up interface is named; each has a control that
// differs in one thing, on both families.
func TestMasqMissing(t *testing.T) {
	both := fwschema.MasqCover{ID: "r", Name: "n", Ifaces: []string{"ppp0"}, V4: true, V6: true}
	v6 := fwschema.MasqCover{ID: "r", Name: "n", Ifaces: []string{"ppp0"}, V6: true}
	v4 := fwschema.MasqCover{ID: "r", Name: "n", Ifaces: []string{"ppp0"}, V4: true}
	up := map[string]int{"ppp0": 1492}
	cases := []struct {
		name string
		w    World
		mc   fwschema.MasqCover
		want []string
	}{
		{"link-local only v6", World{MTU: up, Addrs: map[string][]IfAddr{"ppp0": {ifa("192.0.2.1", true, false), ifa("fe80::1", false, false)}}}, both, []string{"ppp0 ipv6"}},
		{"control: global v6", World{MTU: up, Addrs: map[string][]IfAddr{"ppp0": {ifa("192.0.2.1", true, false), ifa("2001:db8::1", true, false)}}}, both, nil},
		{"no v4", World{MTU: up, Addrs: map[string][]IfAddr{"ppp0": {ifa("2001:db8::1", true, false)}}}, both, []string{"ppp0 ipv4"}},
		{"v4 row ignores missing v6", World{MTU: up, Addrs: map[string][]IfAddr{"ppp0": {ifa("192.0.2.1", true, false)}}}, v4, nil},
		{"v6 row, v4 only", World{MTU: up, Addrs: map[string][]IfAddr{"ppp0": {ifa("192.0.2.1", true, false)}}}, v6, []string{"ppp0 ipv6"}},
		{"deprecated does not count", World{MTU: up, Addrs: map[string][]IfAddr{"ppp0": {ifa("2001:db8::1", true, true)}}}, v6, []string{"ppp0 ipv6"}},
		{"down interface is not this alarm", World{MTU: map[string]int{}, Addrs: map[string][]IfAddr{}}, both, nil},
	}
	for _, c := range cases {
		if got := masqMissing(c.w, c.mc); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if a := masqAlerts(cases[0].w, []fwschema.MasqCover{both}); len(a) != 1 || a[0].Kind != "masquerade-no-address:r" {
		t.Errorf("alerts: %+v", a)
	}
	if a := masqAlerts(cases[1].w, []fwschema.MasqCover{both}); len(a) != 0 {
		t.Errorf("control raised: %+v", a)
	}
}
