package dhcp

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/wan"
	"flintwall.org/flintwall/internal/wan/hook"
)

// peerMTULab is a client set with one DHCPv4 lease on an interface, and the layer built over a config.
func peerMTULab(t *testing.T, rows map[string][]map[string]any, iface string, option int, limits func(string) (int, int, bool)) (mtu int, refused string) {
	t.Helper()
	dir, err := store.OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	e := effective(t, rows)
	rt := wan.New(e.Registry, log, func() time.Time { return now })
	c, err := NewClients(rt, dir, log)
	if err != nil {
		t.Fatal(err)
	}
	rt.Add(c)
	if limits != nil {
		c.SetLinkLimits(limits)
	}
	c.Hook(hook.Message{Owner: Key(iface, 4), Env: map[string]string{"reason": "BOUND", "protocol": "dhcp", "new_ip_address": "192.0.2.100", "new_subnet_cidr": "24",
		"new_dhcp_lease_time": "3600", "new_interface_mtu": fmt.Sprint(option)}})
	layer := rt.Layer(e.Config, nil, true)
	for k, f := range layer.Fields {
		if v, ok := f["mtu"]; ok && k.Path != "" {
			mtu = int(v.Value.Int())
		}
	}
	return mtu, strings.Join(c.Refused(Key(iface, 4)), "; ")
}

// The other half of the interface-MTU rule: option 26 is taken only inside what the kernel will take for the
// interface: the driver's maximum for a port, the parent's MTU for a VLAN, and 1280 where the
// interface has IPv6. Each refusal has a value beside it that is taken, so a clamp that refused
// everything fails.
func TestPeerMTUStaysInsideWhatTheLinkTakes(t *testing.T) {
	port := func(max int) func(string) (int, int, bool) {
		return func(iface string) (int, int, bool) { return 1500, max, true }
	}
	eth := map[string][]map[string]any{
		"/interface/ethernet": {{"default-name": "wan0", "mtu": 1500}},
		"/ip/dhcp-client":     {{"interface": "wan0", "use-peer-mtu": true}},
	}
	ethRA := map[string][]map[string]any{
		"/interface/ethernet":      {{"default-name": "wan0", "mtu": 1500}},
		"/ip/dhcp-client":          {{"interface": "wan0", "use-peer-mtu": true}},
		"/ipv6/settings/interface": {{"interface": "wan0", "accept-ra": "2"}},
	}
	ethOSPF := map[string][]map[string]any{
		"/interface/ethernet":    {{"default-name": "wan0", "mtu": 1500}},
		"/ip/dhcp-client":        {{"interface": "wan0", "use-peer-mtu": true}},
		"/routing/ospf/instance": {{"name": "o", "version": "3"}},
	}
	ethNo6 := map[string][]map[string]any{
		"/interface/ethernet":      {{"default-name": "wan0", "mtu": 1500}},
		"/ip/dhcp-client":          {{"interface": "wan0", "use-peer-mtu": true}},
		"/ipv6/settings/interface": {{"interface": "wan0", "disable-ipv6": true}},
	}
	ethOther6 := map[string][]map[string]any{
		"/interface/ethernet":      {{"default-name": "wan0", "mtu": 1500}},
		"/ip/dhcp-client":          {{"interface": "wan0", "use-peer-mtu": true}},
		"/ipv6/settings/interface": {{"interface": "lan0", "disable-ipv6": true}},
	}
	eth6 := map[string][]map[string]any{
		"/interface/ethernet": {{"default-name": "wan0", "mtu": 1500}},
		"/ip/dhcp-client":     {{"interface": "wan0", "use-peer-mtu": true}},
		"/ipv6/address":       {{"interface": "wan0", "address": "2001:db8:1::2/64"}},
	}
	eth6pd := map[string][]map[string]any{
		"/interface/ethernet": {{"default-name": "wan0", "mtu": 1500}},
		"/ip/dhcp-client":     {{"interface": "wan0", "use-peer-mtu": true}},
		"/ipv6/dhcp-client":   {{"interface": "wan0", "pool-name": "isp"}},
		"/ipv6/pool":          {{"name": "isp"}},
	}
	vlan := func(parentMTU int) map[string][]map[string]any {
		return map[string][]map[string]any{
			"/interface/ethernet": {{"default-name": "wan0", "mtu": parentMTU}},
			"/interface/vlan":     {{"name": "wan0.7", "parent": "wan0", "vlan-id": 7, "mtu": 1500}},
			"/ip/dhcp-client":     {{"interface": "wan0.7", "use-peer-mtu": true}},
		}
	}
	// A port with IPv6 off and a VLAN on it (and a VLAN on that) whose own settings are given.
	ethVLAN := func(offOnVLAN, offOnInner bool) map[string][]map[string]any {
		return map[string][]map[string]any{
			"/interface/ethernet": {{"default-name": "wan0", "mtu": 1500}},
			"/interface/vlan": {{"name": "wan0.7", "parent": "wan0", "vlan-id": 7, "mtu": 1500},
				{"name": "wan0.7.9", "parent": "wan0.7", "vlan-id": 9, "mtu": 1500}},
			"/ip/dhcp-client": {{"interface": "wan0", "use-peer-mtu": true}},
			"/ipv6/settings/interface": {{"interface": "wan0", "disable-ipv6": true}, {"interface": "wan0.7", "disable-ipv6": offOnVLAN},
				{"interface": "wan0.7.9", "disable-ipv6": offOnInner}},
		}
	}
	cases := []struct {
		name   string
		rows   map[string][]map[string]any
		iface  string
		option int
		limits func(string) (int, int, bool)
		want   int // 0: refused
	}{
		{"a port, option 26 under the driver's maximum (control)", eth, "wan0", 1400, port(9000), 1400},
		{"a port, exactly the maximum (control)", eth, "wan0", 1500, port(1500), 1500},
		{"a port, one above the maximum", eth, "wan0", 1501, port(1500), 0},
		{"a port, far above the maximum", eth, "wan0", 9000, port(1500), 0},
		{"a port the kernel has not shown yet", eth, "wan0", 1400, func(string) (int, int, bool) { return 0, 0, false }, 0},
		{"a port whose driver gives no maximum (control)", eth, "wan0", 9000, port(0), 9000},
		{"under the least RFC 2132 allows", eth, "wan0", 500, port(9000), 0},
		{"under 1280 on a port with no IPv6 row at all: its link-local address would go", eth, "wan0", 1000, port(9000), 0},
		{"under 1280 where IPv6 comes from router advertisements alone", ethRA, "wan0", 1000, port(9000), 0},
		{"under 1280 where only an OSPFv3 interface needs the link-local address", ethOSPF, "wan0", 1000, port(9000), 0},
		{"under 1280 where the interface's settings turn IPv6 off (control)", ethNo6, "wan0", 1000, port(9000), 1000},
		{"under 1280 where another interface has IPv6 off (not this one)", ethOther6, "wan0", 1000, port(9000), 0},
		{"under 1280 where a static IPv6 address is", eth6, "wan0", 1000, port(9000), 0},
		{"under 1280 where DHCPv6 runs", eth6pd, "wan0", 1000, port(9000), 0},
		{"exactly 1280 with IPv6 (control)", eth6, "wan0", 1280, port(9000), 1280},
		{"under 1280, IPv6 off on the port and on every VLAN above it (control)", ethVLAN(true, true), "wan0", 1000, port(9000), 1000},
		{"under 1280, IPv6 off on the port and not on its VLAN", ethVLAN(false, true), "wan0", 1000, port(9000), 0},
		{"under 1280, IPv6 off on the port and its VLAN, not on the VLAN on that", ethVLAN(true, false), "wan0", 1000, port(9000), 0},
		{"a VLAN under the parent's MTU (control)", vlan(1500), "wan0.7", 1400, port(65535), 1400},
		{"a VLAN exactly the parent's MTU (control)", vlan(1500), "wan0.7", 1500, port(65535), 1500},
		{"a VLAN one above the parent's MTU, though the kernel reports 65535", vlan(1500), "wan0.7", 1501, port(65535), 0},
		{"a VLAN of 9000 over a parent of 1500", vlan(1500), "wan0.7", 9000, port(65535), 0},
		{"a VLAN of 9000 over a parent of 9000 (control)", vlan(9000), "wan0.7", 9000, port(65535), 9000},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, why := peerMTULab(t, c.rows, c.iface, c.option, c.limits)
			if got != c.want {
				t.Errorf("option 26 of %d: the interface's MTU override is %d, want %d (refused: %q)", c.option, got, c.want, why)
			}
			if c.want == 0 && why == "" {
				t.Errorf("option 26 of %d was left out and nothing says so", c.option)
			}
			if c.want != 0 && why != "" {
				t.Errorf("option 26 of %d was taken but listed as refused: %q", c.option, why)
			}
		})
	}
}

// The earlier delegations kept for deprecation are limited in number and in time, whoever
// the server is, with the oldest put out first. Two renumberings stay (control).
func TestEarlierDelegationsAreLimited(t *testing.T) {
	c := newTestClients(t)
	key := Key("wan0", 6)
	renew := func(i int, vl string) {
		env := reply6("", fmt.Sprintf("2001:db8:%x::", 0x100+i), 48)
		env["reason"] = "RENEW6"
		env["new_dhcp6_ia_pd1_prefix1_vltime"] = vl
		c.Hook(hook.Message{Owner: key, Env: env})
	}
	renew(0, "7200")
	renew(1, "7200")
	renew(2, "7200")
	snap, _ := c.Snapshot(key)
	if len(snap.Previous) != 2 {
		t.Fatalf("two renumberings: %d earlier prefixes kept, want 2", len(snap.Previous))
	}
	for i := 3; i < 500; i++ {
		renew(i, "4294967295")
	}
	snap, _ = c.Snapshot(key)
	if len(snap.Previous) > MaxPreviousPrefixes {
		t.Errorf("%d earlier prefixes kept after 500 renumberings, the limit is %d", len(snap.Previous), MaxPreviousPrefixes)
	}
	if len(snap.Previous) == 0 {
		t.Error("the limit put them all out")
	}
	now := c.now()
	for _, o := range snap.Previous {
		if o.Until.After(now.Add(MaxPreviousHold)) {
			t.Errorf("%s is kept until %s, past the ceiling of %s", o.Prefix, o.Until, MaxPreviousHold)
		}
	}
	// The newest earlier one is kept, as the ones put out are the oldest.
	last := fmt.Sprintf("2001:db8:%x::/48", 0x100+498)
	found := false
	for _, o := range snap.Previous {
		found = found || o.Prefix.String() == last
	}
	if !found {
		t.Errorf("the newest earlier prefix %s was put out: %v", last, snap.Previous)
	}
}
