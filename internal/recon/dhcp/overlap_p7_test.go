package dhcp

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

// A lease's own subnet is held to the rules an option 121 route is. Each refused case has an
// accepted one beside it, so a rule that refused everything fails. A refused subnet keeps the lease and the
// refusal is said. How the address goes on (A-3339): over a network on another port, with
// the lease's own length and noprefixroute, so dhcpcd's renewal carries ciaddr; on its own port's static
// subnet, as sent (no alarm); the box's own address, or a subnet over prefixes on both, as a host address.
func TestALeasesOwnSubnetIsChecked(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	own := []netip.Prefix{pfx("10.0.0.1/8"), pfx("192.0.2.1/24")}
	cases := []struct {
		name, addr, bits, mode string
		want                   string // the address as installed
		noRoute                bool   // installed with noprefixroute (A-3339)
		said                   bool
		here                   []netip.Prefix // own prefixes on the client's port
		alarm                  bool           // said as an overlap, which raises wan-overlap
	}{
		{"a subnet elsewhere (control)", "203.0.113.5", "24", "yes", "203.0.113.5/24", false, false, nil, false},
		{"inside a LAN's", "10.1.2.3", "24", "yes", "10.1.2.3/24", true, true, nil, true},
		{"the LAN's own subnet", "192.0.2.77", "24", "yes", "192.0.2.77/24", true, true, nil, true},
		{"the box's own address", "10.0.0.1", "8", "yes", "10.0.0.1/32", false, true, nil, false},
		{"a block that holds the LAN is the more specific prefix's (control)", "198.51.100.9", "16", "yes", "198.51.100.9/16", false, false, nil, false},
		{"half the address space, no default allowed", "198.51.100.9", "1", "no", "198.51.100.9/1", true, true, nil, false},
		{"half the address space, default allowed (control)", "198.51.100.9", "1", "yes", "198.51.100.9/1", false, false, nil, false},
		{"the port's own static subnet: as sent", "192.0.2.77", "24", "yes", "192.0.2.77/24", false, true, []netip.Prefix{pfx("192.0.2.1/24")}, false},
		{"inside a static prefix on its own port: as sent", "10.1.2.3", "24", "yes", "10.1.2.3/24", false, true, []netip.Prefix{pfx("10.0.0.1/8")}, false},
		{"the box's own address on its own port: a host address", "192.0.2.1", "24", "yes", "192.0.2.1/32", false, true, []netip.Prefix{pfx("192.0.2.1/24")}, false},
		{"another port's static prefix with the port's own elsewhere (control): noprefixroute", "10.1.2.3", "24", "yes", "10.1.2.3/24", true, true, []netip.Prefix{pfx("192.0.2.1/24")}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l, err := ParseLease4(map[string]string{"new_ip_address": c.addr, "new_subnet_cidr": c.bits, "new_dhcp_lease_time": "3600"}, now)
			if err != nil {
				t.Fatal(err)
			}
			e := effective(t, map[string][]map[string]any{"/ip/dhcp-client": {{"interface": "wan0", "add-default-route": c.mode}}})
			rows, refused := Rows4(e.Rows("/ip/dhcp-client")[0], l, now, own, nil, c.here)
			if len(rows) == 0 || rows[0].Fields["address"] != c.want {
				t.Fatalf("installed %v, want %s", rows[0].Fields["address"], c.want)
			}
			if got := rows[0].Fields["noprefixroute"] == true; got != c.noRoute {
				t.Errorf("noprefixroute %v, want %v", got, c.noRoute)
			}
			if said := len(refused) > 0; said != c.said {
				t.Errorf("refused %v, want said=%v", refused, c.said)
			}
			if alarm := strings.Contains(strings.Join(refused, " "), OverlapWord); alarm != c.alarm {
				t.Errorf("refused %v: said as an overlap %v, want %v", refused, alarm, c.alarm)
			}
		})
	}
	// A subnet over static prefixes on its own port and another: a host address, as before.
	l, _ := ParseLease4(map[string]string{"new_ip_address": "10.1.2.3", "new_subnet_cidr": "24", "new_dhcp_lease_time": "3600"}, now)
	e := effective(t, map[string][]map[string]any{"/ip/dhcp-client": {{"interface": "wan0"}}})
	both := []netip.Prefix{pfx("10.0.0.1/8"), pfx("10.1.0.1/16")}
	if rows, _ := Rows4(e.Rows("/ip/dhcp-client")[0], l, now, both, nil, both[1:]); rows[0].Fields["address"] != "10.1.2.3/32" || rows[0].Fields["noprefixroute"] != nil {
		t.Errorf("over prefixes on both: %v", rows[0].Fields)
	}
}

// A prefix a router advertisement marks on-link that lies over a prefix the box has on another
// interface raises the alarm; the same prefix elsewhere (the control) and the box's own SLAAC
// prefix on its own interface do not. IPv6.
func TestAnAdvertisedPrefixOverALANRaisesTheAlarm(t *testing.T) {
	for _, c := range []struct {
		name  string
		held  []KernelPrefix
		alarm bool
	}{
		{"a half of the LAN's /64 on a WAN", []KernelPrefix{kp("2001:db8:1::/65", "wan0", "slaac")}, true},
		{"the LAN's /64 on a WAN", []KernelPrefix{kp("2001:db8:1::/64", "wan0", "slaac")}, true},
		{"a LAN host on a WAN", []KernelPrefix{kp("2001:db8:1::5/128", "wan0", "slaac")}, true},
		{"another prefix on a WAN (control)", []KernelPrefix{kp("2001:db8:9::/64", "wan0", "slaac")}, false},
		{"a wider prefix that holds the LAN (control)", []KernelPrefix{kp("2001:db8::/48", "wan0", "slaac")}, false},
		{"the LAN's prefix connected on the LAN (control)", []KernelPrefix{kp("2001:db8:1::/64", "lan0", "connected")}, false},
		{"the LAN's prefix learned on the LAN itself (control)", []KernelPrefix{kp("2001:db8:1::/64", "lan0", "slaac")}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cl := newTestClients(t)
			cl.cfgIface = map[netip.Prefix]string{pfx("2001:db8:1::/64"): "lan0"}
			k := &kernelFake{held: c.held}
			cl.SetKernel(k.read)
			got := cl.advertisedOverlaps()
			if (len(got) > 0) != c.alarm {
				t.Fatalf("alarms %v, want alarm=%v", got, c.alarm)
			}
			if c.alarm && (got[0].Kind != "wan-overlap:wan0" || !strings.Contains(got[0].Detail, "2001:db8:1::/64")) {
				t.Errorf("alarm %+v", got[0])
			}
		})
	}
}

// A refusal that names a takeover raises the alarm for its interface, and one that does not (a cap on a
// list) does not.
func TestARefusedTakeoverIsAnAlarmAndACapIsNot(t *testing.T) {
	cl := newTestClients(t)
	key := Key("wan0", 4)
	cl.rec.Clients[key] = &Client{Key: key, Iface: "wan0"}
	cl.refused[key] = []string{"DNS servers: more than 8, the last 2 ignored"}
	if got := cl.overlapAlerts(); len(got) != 0 {
		t.Errorf("a cap raised %v", got)
	}
	cl.refused[key] = []string{"address 10.1.2.3/24: its subnet " + OverlapWord + " 10.0.0.0/8, which the box has; installed as 10.1.2.3/32"}
	got := cl.overlapAlerts()
	if len(got) != 1 || got[0].Kind != "wan-overlap:wan0" {
		t.Errorf("alarms %v", got)
	}
	_ = recon.Alert{}
}

// A pass in which the kernel's prefixes cannot be read holds the overlap alarms that stand ("wan-overlap:")
// and raises none of its own, where it used to report nothing and clear them. The control is a read that works.
func TestAnUnreadKernelHoldsTheOverlapAlarm(t *testing.T) {
	cl := newTestClients(t)
	cl.cfgIface = map[netip.Prefix]string{pfx("2001:db8:1::/64"): "lan0"}
	k := &kernelFake{held: []KernelPrefix{kp("2001:db8:1::/64", "wan0", "slaac")}}
	cl.SetKernel(k.read)
	if got := cl.advertisedOverlaps(); len(got) != 1 || got[0].Kind != "wan-overlap:wan0" {
		t.Fatalf("the control: %v", got)
	}
	k.err = errors.New("netlink: the dump failed")
	got := cl.advertisedOverlaps()
	if len(got) != 1 || got[0].Kind != "" || !slices.Contains(got[0].Hold, "wan-overlap:") {
		t.Errorf("an unread kernel said %+v, want one hold-only alert for wan-overlap:", got)
	}
}

// A failed read of the kernel's prefixes leaves the alarm for an advertised prefix as it was: it
// neither clears nor comes back at the next good read. Controls: a good read that no longer shows the
// prefix does clear it; a failed read before any good one raises nothing. IPv6.
func TestAFailedReadOfThePrefixesHoldsTheOverlapAlarm(t *testing.T) {
	cl := newTestClients(t)
	cl.cfgIface = map[netip.Prefix]string{pfx("2001:db8:1::/64"): "lan0"}
	k := &kernelFake{err: errors.New("netlink busy")}
	cl.SetKernel(k.read)
	if got := cl.advertisedOverlaps(); len(got) != 1 || got[0].Kind != "" {
		t.Fatalf("a failed read before any good one raised %v", got)
	}
	k.err, k.held = nil, []KernelPrefix{kp("2001:db8:1::/64", "wan0", "slaac")}
	if got := cl.advertisedOverlaps(); len(got) != 1 {
		t.Fatalf("the control: no alarm on a good read: %v", got)
	}
	k.err, k.held = errors.New("netlink busy"), nil
	for i := 0; i < 3; i++ {
		if got := cl.advertisedOverlaps(); len(got) != 1 || got[0].Kind != "" || !slices.Contains(got[0].Hold, "wan-overlap:") {
			t.Fatalf("read %d: a failed read did not hold the alarm: %v", i, got)
		}
	}
	k.err = nil
	if got := cl.advertisedOverlaps(); len(got) != 0 {
		t.Errorf("a good read without the prefix did not clear the alarm: %v", got)
	}
}
