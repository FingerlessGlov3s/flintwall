//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// T-HA-6, HA-SPLIT-2: when the lower box leaves the active role because of a split, the box that stays
// active announces its virtual addresses (gratuitous ARP, unsolicited neighbour advertisements), read
// from a host's side. Before the split the host's and the server's neighbour entries for every virtual
// address are set to the lower box's MAC (what a host holds when the lower box answered last), on both
// families, then the split plays out, and the entries are read from those kernels: they move to the
// survivor's MAC, on IPv4 and IPv6, within seconds. The frames are captured on the host's and the
// server's wire too, so what moved the entries is named.
//
// The control is a pair with nothing changed: the same entries, set to the other box's MAC, for 25 s
// with no cut, are left alone and no unsolicited announcement is on the wire.

// vipEntries are the neighbour entries the hosts hold for the virtual addresses.
type vipEntry struct {
	ns   *NS
	fam  string
	ip   string
	lan  bool // the LAN VIP (answered from lan0) or the WAN one
	name string
}

func (p *haPair) vipEntries() []vipEntry {
	return []vipEntry{
		{p.host, "-4", "192.0.2.1", true, "host IPv4 VIP"}, {p.host, "-6", "fe80::1", true, "host IPv6 link-local VIP"}, {p.host, "-6", "2001:db8:1::1", true, "host IPv6 global VIP"},
		{p.server, "-4", "198.51.100.1", false, "server IPv4 VIP"}, {p.server, "-6", "fe80::1", false, "server IPv6 link-local VIP"}, {p.server, "-6", "2001:db8:2::1", false, "server IPv6 global VIP"},
	}
}

// seedEntries sets every entry to one box's MAC.
func (p *haPair) seedEntries(b *Box) {
	for _, e := range p.vipEntries() {
		dev := "lan0"
		if !e.lan {
			dev = "wan0"
		}
		e.ns.Run("ip", e.fam, "neigh", "replace", e.ip, "lladdr", mac(b, dev), "dev", "e0", "nud", "reachable")
	}
}

// entriesAt lists the entries not at the given box's MAC.
func (p *haPair) entriesNotAt(b *Box) []string {
	var bad []string
	for _, e := range p.vipEntries() {
		dev := "lan0"
		if !e.lan {
			dev = "wan0"
		}
		got := strings.ToLower(e.ns.neigh(e.fam, "e0")[e.ip].Lladdr)
		if want := mac(b, dev); got != want {
			bad = append(bad, fmt.Sprintf("%s %s is %q, want %s", e.name, e.ip, got, want))
		}
	}
	return bad
}

// unsolicited picks, from a capture of ARP and neighbour advertisements, the announcements nobody asked
// for: an ARP that names the same address as sender and target, and an advertisement without the
// solicited flag.
func unsolicited(lines []string) []string {
	var out []string
	for _, l := range lines {
		switch {
		case strings.Contains(l, "who-has") && strings.Contains(l, "tell"):
			f := strings.Fields(l)
			for i, w := range f {
				if w == "who-has" && i+1 < len(f) && strings.TrimRight(f[len(f)-1], ",") == f[i+1] {
					out = append(out, l)
				}
			}
		case strings.Contains(l, "is-at") && strings.Contains(l, "Reply"):
			out = append(out, l)
		case strings.Contains(l, "neighbor advertisement") && !strings.Contains(l, "solicited"):
			out = append(out, l)
		}
	}
	return out
}

const announceFilter = "arp or (icmp6 and ip6[40] == 136)"

func TestHASplitSurvivorAnnounces(t *testing.T) {
	t.Run("nothing-changed", func(t *testing.T) {
		p := newHAPair(t, nil)
		p.setHA(t, obj{"split-brain-hold": splitHold})
		time.Sleep(12 * time.Second) // the survivor has been active long enough to take part
		p.seedEntries(p.b)
		seenH := capture(t, p.host, "e0", announceFilter)
		seenS := capture(t, p.server, "e0", announceFilter)
		time.Sleep(25 * time.Second)
		h, s := unsolicited(seenH()), unsolicited(seenS())
		if len(h)+len(s) != 0 {
			t.Errorf("announcements on a pair where nothing changed:\nhost: %v\nserver: %v", h, s)
		}
		// The entries are where they were put (B's MAC, which A never claimed): nothing moved them.
		if bad := p.entriesNotAt(p.b); len(bad) != 0 {
			t.Errorf("entries moved with nothing changed: %v", bad)
		}
		p.onlyHolds(t, "A")
	})

	// fault-lower: both VRRP segments are cut with the sync cable up. B faults itself after the hold,
	// and A, which never changed state, hears it on the sync channel and announces.
	t.Run("fault-lower", func(t *testing.T) {
		p := newHAPair(t, nil)
		p.setHA(t, obj{"split-brain-hold": splitHold})
		time.Sleep(12 * time.Second)
		isolate(p.lan, true)
		isolate(p.wan, true)
		eventually(t, 30*time.Second, "both active", func() bool { return p.role(p.a) == "active" && p.role(p.b) == "active" })
		// The state a host is in when B answered last.
		p.seedEntries(p.b)
		seenH := capture(t, p.host, "e0", announceFilter)
		seenS := capture(t, p.server, "e0", announceFilter)
		eventually(t, 30*time.Second, "A active, B fault", func() bool { return p.role(p.a) == "active" && p.role(p.b) == "fault" })
		t0 := time.Now()
		var took time.Duration
		for time.Since(t0) < 30*time.Second && len(p.entriesNotAt(p.a)) != 0 {
			time.Sleep(100 * time.Millisecond)
		}
		took = time.Since(t0)
		time.Sleep(2 * time.Second)
		h, s := unsolicited(seenH()), unsolicited(seenS())
		t.Logf("fault-lower: the entries were at A's MACs %s after B's fault was seen; host saw %d announcements, server %d\nfirst on the host: %s\nfirst on the server: %s",
			took.Round(100*time.Millisecond), len(h), len(s), firstLines(h, 6), firstLines(s, 6))
		if bad := p.entriesNotAt(p.a); len(bad) != 0 {
			t.Errorf("the survivor did not announce: entries still not at A's MACs %s after B left the active role: %v", took.Round(time.Second), bad)
		}
		if took > 10*time.Second {
			t.Errorf("the entries moved only after %s (limit 10s)", took)
		}
		// The data path, on both families, as a host sees it.
		if !p.host.Ping("198.51.100.10") || !p.host.Ping("2001:db8:2::10") {
			t.Errorf("the host cannot reach the server after the announcement\n%s", p.view())
		}
		p.onlyHolds(t, "A")
	})

	// witness: everything cut, the witness lost from B alone. B faults as isolated, and A cannot hear it:
	// the sync channel is down. When the cables are back A sees B reachable and not active, and announces.
	t.Run("witness-heal", func(t *testing.T) {
		p := newHAPair(t, nil)
		x := p.a.Begin()
		wit := x.Add("/routing/check", obj{"name": "wit", "type": "icmp", "target": "192.0.2.10", "interval": "1s", "fail-threshold": 2, "recover-threshold": 1, "timeout": "500ms"})
		applied(t, x.commitAcked())
		p.setHA(t, obj{"split-brain-hold": splitHold, "witness": wit})
		for _, b := range []*Box{p.a, p.b} {
			b := b
			eventually(t, 30*time.Second, b.NS.Name+" sees the witness", func() bool { return fmt.Sprint(b.Status("/routing/check", wit)["state"]) == "up" })
		}
		time.Sleep(12 * time.Second)
		p.cutAll(true)
		p.witnessCut(p.b, true)
		eventually(t, 40*time.Second, "A active, B fault", func() bool { return p.role(p.a) == "active" && p.role(p.b) == "fault" })
		eventually(t, 20*time.Second, "neither hears the other", func() bool {
			return strings.HasPrefix(fmt.Sprint(p.a.Status("/system/ha/status", "")["peer-state"]), "unreachable")
		})
		p.seedEntries(p.b)
		seenH := capture(t, p.host, "e0", announceFilter)
		seenS := capture(t, p.server, "e0", announceFilter)
		// Nothing moves while the channel is down: A cannot know.
		time.Sleep(6 * time.Second)
		if bad := p.entriesNotAt(p.b); len(bad) != 0 {
			t.Errorf("the entries moved with the channel down: %v", bad)
		}
		p.cutAll(false)
		p.witnessCut(p.b, false)
		t0 := time.Now()
		for time.Since(t0) < 30*time.Second && len(p.entriesNotAt(p.a)) != 0 {
			time.Sleep(100 * time.Millisecond)
		}
		took := time.Since(t0)
		time.Sleep(2 * time.Second)
		h, s := unsolicited(seenH()), unsolicited(seenS())
		t.Logf("witness-heal: the entries were at A's MACs %s after the cables came back; host saw %d announcements, server %d\nfirst on the host: %s\nfirst on the server: %s",
			took.Round(100*time.Millisecond), len(h), len(s), firstLines(h, 6), firstLines(s, 6))
		if bad := p.entriesNotAt(p.a); len(bad) != 0 {
			t.Errorf("the survivor did not announce after the heal: %v", bad)
		}
		if took > 10*time.Second {
			t.Errorf("the entries moved only after %s (limit 10s)", took)
		}
		if !p.host.Ping("198.51.100.10") || !p.host.Ping("2001:db8:2::10") {
			t.Errorf("the host cannot reach the server after the heal\n%s", p.view())
		}
	})
}
