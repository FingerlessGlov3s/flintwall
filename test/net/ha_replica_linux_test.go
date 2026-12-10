//go:build linux

package nettest

import (
	"strings"
	"testing"
	"time"
)

// T-HA-7's first half, over the real sync link with mutual TLS: a shared commit on the primary
// arrives on the secondary, read from B's own running config and from the kernel; B's node settings
// stay its own; a shared commit on B is refused with E-HA-50 while a node one goes through; both
// boxes see each other, on both families of the WAN's VIPs.
func TestHAReplicates(t *testing.T) {
	p := newHAPair(t, nil)
	eventually(t, 20*time.Second, "each sees the other", func() bool {
		return p.a.Status("/system/ha/status", "")["peer-state"] == "up" && p.b.Status("/system/ha/status", "")["peer-state"] == "up"
	})
	x := p.a.Begin()
	// Node rows, one per family: they stay on A.
	x.Add("/ip/address", obj{"interface": "lo", "address": "192.0.2.200/32"})
	x.Add("/ipv6/address", obj{"interface": "lo", "address": "2001:db8:1::200/128"})
	x.Add("/firewall/zone", obj{"name": "DMZ", "interfaces": []string{"dmz0"}})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("the shared commit on A: %s\n%s", r.Status, r.raw)
	}
	eventually(t, 30*time.Second, "B has the DMZ zone", func() bool {
		for _, r := range p.b.Rows("/rest/firewall/zone") {
			if r["name"] == "DMZ" {
				return true
			}
		}
		return false
	})
	// The positive control: A has them, read from its kernel.
	for _, a := range []string{"192.0.2.200", "2001:db8:1::200"} {
		if !strings.Contains(p.a.NS.IP("addr", "show", "dev", "lo"), a+"/") {
			t.Errorf("A hasn't its own %s", a)
		}
		if strings.Contains(p.b.NS.IP("addr", "show", "dev", "lo"), a+"/") {
			t.Errorf("A's own %s reached B", a)
		}
	}
	// B's priority is its own.
	vrrp := p.b.Rows("/rest/system/ha/vrrp")
	if len(vrrp) != 4 {
		t.Errorf("B has %d vrrp rows, want 4", len(vrrp))
	}
	for _, r := range vrrp {
		if num(r["priority"]) != 90 {
			t.Errorf("B's priority became %v", r["priority"])
		}
	}
	// A shared commit on the secondary is refused, a node one isn't.
	x = p.b.Begin()
	x.Add("/firewall/zone", obj{"name": "ROGUE", "interfaces": []string{"rogue0"}})
	if rep := x.CommitRaw(); !strings.Contains(rep.String(), "E-HA-50") {
		t.Errorf("a shared commit on the secondary: %s", rep)
	}
	x = p.b.Begin()
	x.Add("/ip/address", obj{"interface": "lo", "address": "192.0.2.201/32"})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Errorf("a node commit on B: %s\n%s", r.Status, r.raw)
	}
	// In sync on both sides within a few heartbeats, as a node commit changes nothing shared, and no
	// lag: the primary's node commit sent nothing either.
	inSync := func(b *Box) bool {
		st := b.Status("/system/ha/status", "")
		return st["config-in-sync"] == "true" && st["replication-lag"] == "0 commits"
	}
	ok := true
	for _, b := range []*Box{p.a, p.b} {
		b := b
		deadline := time.Now().Add(10 * time.Second)
		for !inSync(b) && time.Now().Before(deadline) {
			time.Sleep(200 * time.Millisecond)
		}
		ok = ok && inSync(b)
	}
	if !ok {
		t.Errorf("not in sync after B's node commit:\nA: %v\nB: %v\nA's log:\n%s\nB's log:\n%s", p.a.Status("/system/ha/status", ""), p.b.Status("/system/ha/status", ""), haLines(p.a.Log()), haLines(p.b.Log()))
	}
}

// haLines is a box's log lines about HA, its replicator and conntrackd.
func haLines(log string) string {
	var out []string
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, "ha") || strings.Contains(l, "conntrackd") || strings.Contains(l, "replica") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
