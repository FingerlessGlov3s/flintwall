//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// T-PRIV-1 (NIC-PRIVFLAGS-1): a port's driver-private flags, set through priv-flags and read back with
// ethtool as the oracle. The lab's emulated cards are not the ones that matter: no card here has
// disable-fw-lldp (an i40e flag), and the only private flag any of them has is the e1000e's
// s0ix-enabled, which the emulated device refuses to turn on (EINVAL). So this runs what the lab can:
//
//   - status lists the flag the driver has, as ethtool reads it, and nothing on a port with none;
//   - the flag set to the state it has is taken, with nothing written;
//   - the flag turned on is refused by the driver when written, and the commit fails and reverts,
//     with the driver's error, leaving the port, its IPv4 and its IPv6 address as they were;
//   - a name the driver lacks is refused at commit before anything is applied, naming the flags the
//     driver has, on the port with flags, and saying so on a port with none;
//   - the control is the same row without priv-flags, which commits.
//
// The set path that works (a flag that is accepted) is unproven here, and so is disable-fw-lldp on
// a real card (A-2741). A port is found by what ethtool says it has, not by name.
func TestEthernetPrivFlags(t *testing.T) {
	var withFlags, without string
	for _, n := range []string{"eth1", "eth2", "eth3", "eth4", "eth5", "eth6"} {
		if _, err := try("ip", "link", "show", "dev", n); err != nil {
			continue
		}
		out, err := try("ethtool", "--show-priv-flags", n)
		switch {
		case err == nil && strings.Contains(out, ":") && withFlags == "":
			withFlags = n
		case err != nil && without == "":
			without = n
		}
	}
	if withFlags == "" || without == "" {
		t.Skipf("needs a port with private flags (e1000e) and one without (virtio): have %q and %q", withFlags, without)
	}
	flagName := ""
	for _, l := range strings.Split(run(t, "ethtool", "--show-priv-flags", withFlags), "\n") {
		if name, state, ok := strings.Cut(strings.TrimSpace(l), ": "); ok && (state == "on" || state == "off") && flagName == "" {
			flagName = name
		}
	}
	if flagName == "" {
		t.Fatalf("no flag name from ethtool on %s", withFlags)
	}
	t.Logf("port with flags %s (flag %s), without %s", withFlags, flagName, without)

	b := newBox(t, "fw")
	b.Start()
	x := b.Begin()
	sel := x.Add("/interface/ethernet", obj{"default-name": "tpf", "comment": "flags"})
	x.Add("/ip/address", obj{"address": "192.0.2.17/24", "interface": "tpf"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:17::1/64", "interface": "tpf", "no-dad": true})
	x.Commit()
	b.moveNIC(withFlags, "tpf")
	eventually(t, 20*time.Second, "the row applied to the port that arrived", func() bool {
		return show(b.NS.LinkJSON("tpf")["ifalias"]) == "flags"
	})
	addrs := func() string {
		return b.NS.IP("-4", "addr", "show", "dev", "tpf") + b.NS.IP("-6", "addr", "show", "dev", "tpf")
	}
	eventually(t, 20*time.Second, "both addresses on the port", func() bool {
		a := addrs()
		return strings.Contains(a, "192.0.2.17/24") && strings.Contains(a, "2001:db8:17::1/64")
	})
	oracle := func() string {
		for _, l := range strings.Split(b.NS.Run("ethtool", "--show-priv-flags", "tpf"), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), flagName+": "); ok {
				return v
			}
		}
		return ""
	}
	before := oracle()
	if before != "off" {
		t.Fatalf("the flag is %q before anything, wanted off, so on can be tried", before)
	}

	// The same state: taken, and status lists the flag as the kernel reads it.
	y := b.Begin()
	y.Set("/interface/ethernet", sel, obj{"priv-flags": []string{flagName + "=off"}})
	if r := y.commitAcked(); r.Status != "applied" {
		t.Fatalf("the flag in the state it has was refused:\n%s", r)
	}
	st := b.Status("/interface/ethernet", sel)
	if got := fmt.Sprint(st["priv-flags"]); got != "["+flagName+"=off]" {
		t.Errorf("status priv-flags is %s, ethtool says %s=%s", got, flagName, oracle())
	}
	if fmt.Sprint(st["driver-refuses"]) != "[]" {
		t.Errorf("driver-refuses on a flag the driver has: %v", st["driver-refuses"])
	}

	// On: the driver refuses the write. The commit fails and nothing moves.
	z := b.Begin()
	z.Set("/interface/ethernet", sel, obj{"priv-flags": []string{flagName + "=on"}})
	r := z.commitAcked()
	if r.Status == "applied" || r.Failed == nil {
		t.Errorf("the emulated device refuses %s=on, so the commit should fail:\n%s", flagName, r)
	}
	t.Logf("%s=on: %s", flagName, refusalText(r))
	if oracle() != "off" {
		t.Errorf("the flag moved to %q on a refused commit", oracle())
	}
	if a := addrs(); !strings.Contains(a, "192.0.2.17/24") || !strings.Contains(a, "2001:db8:17::1/64") {
		t.Errorf("a refused commit disturbed the addresses (IPv4 and IPv6 are both read here):\n%s", a)
	}

	// A name the driver lacks: refused before anything is applied, naming the ones it has.
	w := b.Begin()
	w.Set("/interface/ethernet", sel, obj{"priv-flags": []string{"disable-fw-lldp=on"}})
	r = w.commitAcked()
	if r.Status == "applied" || r.Failed == nil || r.Failed.Step == "apply" ||
		!strings.Contains(r.raw, "E-ETH-PRIVFLAG-DRIVER") || !strings.Contains(r.raw, "disable-fw-lldp") || !strings.Contains(r.raw, flagName) {
		t.Errorf("a flag the driver lacks should be refused at the check, naming %s:\n%s", flagName, r)
	}
	t.Logf("disable-fw-lldp on %s: %s", withFlags, refusalText(r))

	// The control: the same row without priv-flags commits.
	c := b.Begin()
	c.Set("/interface/ethernet", sel, obj{"priv-flags": nil, "comment": "control"})
	if r := c.commitAcked(); r.Status != "applied" {
		t.Errorf("the control commit didn't apply:\n%s", r)
	}

	// A port with no private flags at all: status lists none, and a flag is refused saying so.
	b2 := newBox(t, "fw2")
	b2.Start()
	x2 := b2.Begin()
	sel2 := x2.Add("/interface/ethernet", obj{"default-name": "tpn", "comment": "none"})
	x2.Commit()
	b2.moveNIC(without, "tpn")
	eventually(t, 20*time.Second, "the row applied to the port with no flags", func() bool {
		return show(b2.NS.LinkJSON("tpn")["ifalias"]) == "none"
	})
	if got := fmt.Sprint(b2.Status("/interface/ethernet", sel2)["priv-flags"]); got != "[]" {
		t.Errorf("status priv-flags on a port with none is %s", got)
	}
	v := b2.Begin()
	v.Set("/interface/ethernet", sel2, obj{"priv-flags": []string{"disable-fw-lldp=on"}})
	r = v.commitAcked()
	if r.Status == "applied" || r.Failed == nil || r.Failed.Step == "apply" || !strings.Contains(r.raw, "no private flags") {
		t.Errorf("a flag on a port with none should be refused at the check:\n%s", r)
	}
	t.Logf("disable-fw-lldp on %s: %s", without, refusalText(r))
	u := b2.Begin()
	u.Set("/interface/ethernet", sel2, obj{"priv-flags": nil, "comment": "control"})
	if r := u.commitAcked(); r.Status != "applied" {
		t.Errorf("the control commit on the port with none didn't apply:\n%s", r)
	}
}
