package netdev

import (
	"strconv"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// With accept-ra on and no mtu, the kernel lowers net.ipv6.conf.<i>.mtu from a router's
// MTU option, so the pass must not want the link's MTU there and write it back. A pinned mtu is
// still wanted, and with accept-ra off the link's MTU is.
func TestPassKeepsTheMTUARouterAdvertised(t *testing.T) {
	const idRow = "01J0000000000000000000000B"
	build := func(settings map[string]any) *SysctlDesired {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			s := map[string]any{"interface": "wan"}
			for k, v := range settings {
				s[k] = v
			}
			b.Put("/ipv6/settings/interface", row(t, o["/ipv6/settings/interface"], idRow, s))
		})
		d := sysctlDesired(e)
		return &d
	}
	const file = "ipv6/conf/%s/mtu"
	plan := func(d *SysctlDesired, kernel int) []recon.Op {
		// Everything as wanted, except the file under test, as an advertisement leaves it.
		st := IfaceValues{Exists: true, MTU: 1500, Values: d.wantOn("wan", IfaceValues{MTU: 1500})}
		st.Values[file] = strconv.Itoa(kernel)
		if _, ok := st.Values["ipv4/conf/%s/arp_ignore"]; !ok {
			t.Fatal("setup: the wanted values hold no arp_ignore")
		}
		return (&SysctlIf{}).Plan(d, &SysctlActual{Ifaces: map[string]IfaceValues{"wan": st}})
	}
	// An advertisement lowered the file to 1400 on a 1500 link.
	if ops := plan(build(map[string]any{"accept-ra": "2"}), 1400); len(ops) != 0 {
		t.Errorf("accept-ra 2 with no mtu: the advertised MTU was written over, %v", ops)
	}
	// Controls: each of these does write the file back.
	if ops := plan(build(map[string]any{}), 1400); len(ops) != 1 {
		t.Errorf("accept-ra off: the link's MTU is wanted, %v", ops)
	}
	if ops := plan(build(map[string]any{"accept-ra": "2", "accept-ra-mtu": false}), 1400); len(ops) != 1 {
		t.Errorf("accept-ra-mtu off: the link's MTU is wanted, %v", ops)
	}
	if ops := plan(build(map[string]any{"accept-ra": "2", "mtu": 1400}), 1500); len(ops) != 1 {
		t.Errorf("a pinned mtu is wanted: %v", ops)
	}
	// A pinned value that holds is no op.
	if ops := plan(build(map[string]any{"accept-ra": "2", "mtu": 1400}), 1400); len(ops) != 0 {
		t.Errorf("the pinned value held: %v", ops)
	}
}

// With accept-ra on and accept-ra-mtu left to follow it, a pinned mtu is the file's
// value, so the kernel must not be told to take the router's MTU over it.
func TestAPinnedIPv6MTUTurnsTheAdvertisedMTUOff(t *testing.T) {
	const idRow = "01J0000000000000000000000B"
	const raMTU = "ipv6/conf/%s/accept_ra_mtu"
	wanted := func(settings map[string]any) Values {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			s := map[string]any{"interface": "wan"}
			for k, v := range settings {
				s[k] = v
			}
			b.Put("/ipv6/settings/interface", row(t, o["/ipv6/settings/interface"], idRow, s))
		})
		d := sysctlDesired(e)
		return d.wantOn("wan", IfaceValues{MTU: 1500})
	}
	for _, c := range []struct {
		name     string
		settings map[string]any
		want     string
	}{
		{"accept-ra 2, mtu pinned", map[string]any{"accept-ra": "2", "mtu": 1400}, "0"},
		{"accept-ra 1, mtu pinned", map[string]any{"accept-ra": "1", "mtu": 1280}, "0"},
		// Controls: with no pin the advertisements set it, and an explicit yes is the E-SET-RAMTU case
		// the schema refuses, so it is left as written here.
		{"accept-ra 2, no pin", map[string]any{"accept-ra": "2"}, "1"},
		{"accept-ra off, pinned", map[string]any{"mtu": 1400}, "0"},
		{"accept-ra 2, accept-ra-mtu off", map[string]any{"accept-ra": "2", "accept-ra-mtu": false}, "0"},
	} {
		if got := wanted(c.settings)[raMTU]; got != c.want {
			t.Errorf("%s: accept_ra_mtu is %q, want %q", c.name, got, c.want)
		}
	}
	// The pinned file is still wanted as pinned.
	if got := wanted(map[string]any{"accept-ra": "2", "mtu": 1400})["ipv6/conf/%s/mtu"]; got != "1400" {
		t.Errorf("the pinned MTU is %q", got)
	}
}

// The PPP path: a settings row that pins mtu on a PPP client's interface keeps the
// client's accept-ra from turning the advertised MTU back on.
func TestAPinnedIPv6MTUHoldsOnAPPPInterface(t *testing.T) {
	const (
		idClient = "01J0000000000000000000000A"
		idRow    = "01J0000000000000000000000B"
	)
	build := func(settings map[string]any) Values {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			b.Put("/interface/l2tp-client", row(t, o["/interface/l2tp-client"], idClient,
				map[string]any{"name": "l2tp0", "connect-to": "198.51.100.1", "user": "u"}))
			s := map[string]any{"interface": "l2tp0"}
			for k, v := range settings {
				s[k] = v
			}
			b.Put("/ipv6/settings/interface", row(t, o["/ipv6/settings/interface"], idRow, s))
		})
		return sysctlDesired(e).Rows["l2tp0"]
	}
	if got := build(map[string]any{"mtu": 1400})["ipv6/conf/%s/accept_ra_mtu"]; got != "0" {
		t.Errorf("a pinned mtu on a PPP interface: accept_ra_mtu %q, want 0", got)
	}
	// Control: with no pin the client's accept-ra turns it on.
	if got := build(map[string]any{"return-path": "routes"})["ipv6/conf/%s/accept_ra_mtu"]; got != "1" {
		t.Errorf("no pin on a PPP interface: accept_ra_mtu %q, want 1", got)
	}
}
