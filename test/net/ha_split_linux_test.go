//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// T-HA-6, split brain on the two-box lab pair, by cutting each segment in turn. A segment is cut
// the way a partition is, not a cable pull: the two boxes' ports on the bridge are isolated from
// each other, so both links stay up and the host still reaches both (a port flag, read with
// bridge link). The sync link is a cable, and is cut by taking its two ends down. Everything is
// read from the kernel (the VIPs on each box) and from each box's own status.

// isolate cuts (or heals) the two boxes' ports on a bridge from each other.
func isolate(sw *NS, on bool) {
	v := "off"
	if on {
		v = "on"
	}
	sw.IP("link", "set", "pa", "type", "bridge_slave", "isolated", v)
	sw.IP("link", "set", "pb", "type", "bridge_slave", "isolated", v)
}

// cutSync takes the sync cable's ends down, or up.
func (p *haPair) cutSync(on bool) {
	d := "up"
	if on {
		d = "down"
	}
	p.a.NS.IP("link", "set", "sync0", d)
	p.b.NS.IP("link", "set", "sync0", d)
}

// setHA changes the shared HA settings on A and waits for B to have them.
func (p *haPair) setHA(t *testing.T, fields obj) {
	t.Helper()
	x := p.a.Begin()
	x.Set("/system/ha", "", fields)
	applied(t, x.commitAcked())
	eventually(t, 30*time.Second, fmt.Sprintf("B has %v", fields), func() bool {
		row := p.b.Get("/rest/system/ha")
		for k, v := range fields {
			if fmt.Sprint(row[k]) != fmt.Sprint(v) {
				return false
			}
		}
		return true
	})
}

// vipWatch samples both boxes' kernels for every VIP, and keeps the longest time both held the
// same one.
type vipWatch struct {
	mu       sync.Mutex
	stop     chan struct{}
	done     chan struct{}
	since    map[string]time.Time
	longest  map[string]time.Duration
	lastBoth map[string]time.Time
	total    map[string]time.Duration
}

func (p *haPair) watchVIPs() *vipWatch {
	w := &vipWatch{stop: make(chan struct{}), done: make(chan struct{}), since: map[string]time.Time{}, longest: map[string]time.Duration{}, lastBoth: map[string]time.Time{}, total: map[string]time.Duration{}}
	go func() {
		defer close(w.done)
		for {
			select {
			case <-w.stop:
				return
			default:
			}
			now := time.Now()
			for _, v := range haVIPs {
				k := v[0] + " " + v[1]
				both := hasVIP(p.a, v[0], v[1]) && hasVIP(p.b, v[0], v[1])
				w.mu.Lock()
				switch {
				case both && w.since[k].IsZero():
					w.since[k] = now
					w.lastBoth[k] = now
				case both:
					w.total[k] += now.Sub(w.lastBoth[k])
					w.lastBoth[k] = now
					if d := now.Sub(w.since[k]); d > w.longest[k] {
						w.longest[k] = d
					}
				default:
					w.since[k] = time.Time{}
				}
				w.mu.Unlock()
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	return w
}

// reset forgets what was seen, to measure from here.
func (w *vipWatch) reset() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.since, w.longest, w.lastBoth, w.total = map[string]time.Time{}, map[string]time.Duration{}, map[string]time.Time{}, map[string]time.Duration{}
}

// totalBoth is the most time any one VIP was on both boxes, in all, since the last reset: a box
// that comes back for a moment shows here and not in longestBoth.
func (w *vipWatch) totalBoth() (string, time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var kk string
	var d time.Duration
	for k, v := range w.total {
		if v > d {
			kk, d = k, v
		}
	}
	return kk, d
}

// longestBoth is the longest both boxes held any one VIP since the last reset.
func (w *vipWatch) longestBoth() (string, time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var kk string
	var d time.Duration
	for k, v := range w.longest {
		if v > d {
			kk, d = k, v
		}
	}
	return kk, d
}

func (w *vipWatch) end() { close(w.stop); <-w.done }

// holders names the boxes that hold a VIP, by the kernel.
func (p *haPair) holders(dev, addr string) string {
	var s []string
	if hasVIP(p.a, dev, addr) {
		s = append(s, "A")
	}
	if hasVIP(p.b, dev, addr) {
		s = append(s, "B")
	}
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, "+")
}

// view is one line for the log: the roles, what each box says, who holds which VIP.
func (p *haPair) view() string {
	var b strings.Builder
	for _, x := range []*Box{p.a, p.b} {
		st := x.Status("/system/ha/status", "")
		states := []string{}
		for _, r := range x.Rows("/rest/system/ha/vrrp") {
			vs := x.Status("/system/ha/vrrp", fmt.Sprint(r["name"]))
			states = append(states, fmt.Sprintf("%v=%v", r["name"], vs["state"]))
		}
		fmt.Fprintf(&b, "[%s role %v peer %v/%v split %v held %v inst %s alarms %v] ", x.NS.Name, st["role"], st["peer-state"], st["peer-role"],
			st["split-brain-suspected"], st["failover-held"], strings.Join(states, ","), x.alarms())
	}
	fmt.Fprintf(&b, "VIPs lan4 %s lan6 %s wan4 %s wan6 %s", p.holders("lan0", "192.0.2.1"), p.holders("lan0", "2001:db8:1::1"),
		p.holders("wan0", "198.51.100.1"), p.holders("wan0", "2001:db8:2::1"))
	return b.String()
}

// viewHolds is each of the six VIPs' holders, as one string, for a failure message.
func (p *haPair) holds() map[string]string {
	out := map[string]string{}
	for _, v := range haVIPs {
		out[v[0]+" "+v[1]] = p.holders(v[0], v[1])
	}
	return out
}

// onlyHolds checks the kernel: every VIP, on both families and both segments, is on this box and
// not on the other.
func (p *haPair) onlyHolds(t *testing.T, who string) {
	t.Helper()
	for k, h := range p.holds() {
		if h != who {
			t.Errorf("VIP %s: held by %s, want %s alone\n%s", k, h, who, p.view())
		}
	}
}

// bothHold checks the kernel: every VIP is on both boxes.
func (p *haPair) bothHold(t *testing.T) {
	t.Helper()
	for k, h := range p.holds() {
		if h != "A+B" {
			t.Errorf("VIP %s: held by %s, want both", k, h)
		}
	}
}

// stays checks that for d, no VIP is on both boxes (the watch is reset first), and the roles are
// as given.
func (p *haPair) stays(t *testing.T, w *vipWatch, d time.Duration, what, roleA, roleB string) {
	t.Helper()
	w.reset()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		if a, b := p.role(p.a), p.role(p.b); a != roleA || b != roleB {
			t.Fatalf("%s: A is %s and B %s, want %s and %s\n%s", what, a, b, roleA, roleB, p.view())
		}
	}
	if k, l := w.longestBoth(); l != 0 {
		t.Errorf("%s: %s was on both boxes for %s", what, k, l)
	}
}

// hostReaches reads the data path from the host: through whoever holds the VIP, to the server, on
// both families.
func (p *haPair) hostReaches(t *testing.T, what string) {
	t.Helper()
	// 60 s: the longest a host waits on a neighbour entry for a box that no longer holds the VIP (the
	// 30 s reachable time and the probes after it). HA-SPLIT-2 is the cases that need it.
	defer func() {
		if t.Failed() {
			t.Logf("%s: v4 ping %v, v6 ping %v\nhost v4 %v\nhost v6 %v\nserver v4 %v\nserver v6 %v\nMACs: A lan %s wan %s, B lan %s wan %s\n%s", what,
				p.host.Ping("198.51.100.10"), p.host.Ping("2001:db8:2::10"), p.host.neigh("-4", "e0"), p.host.neigh("-6", "e0"), p.server.neigh("-4", "e0"), p.server.neigh("-6", "e0"),
				mac(p.a, "lan0"), mac(p.a, "wan0"), mac(p.b, "lan0"), mac(p.b, "wan0"), p.view()+p.dataPathState())
		}
	}()
	eventually(t, 60*time.Second, what+": the host reaches the server on IPv4 and IPv6", func() bool {
		return p.host.Ping("198.51.100.10") && p.host.Ping("2001:db8:2::10")
	})
}

// witnessCut stops one box's frames reaching the LAN host, which is the witness: the host drops
// whatever arrives from the box's lan0 address, leaving everything else as it was.
func (p *haPair) witnessCut(b *Box, on bool) {
	if !on {
		p.host.Try("nft", "delete", "table", "netdev", "wcut-"+b.NS.Name)
		return
	}
	mac, _ := b.NS.LinkJSON("lan0")["address"].(string)
	tbl := "wcut-" + b.NS.Name
	p.host.Run("nft", "add", "table", "netdev", tbl)
	p.host.Run("nft", "add", "chain", "netdev", tbl, "c", "{ type filter hook ingress device \"e0\" priority -500; }")
	p.host.Run("nft", "add", "rule", "netdev", tbl, "c", "ether", "saddr", mac, "drop")
}

// name says which box this is in a message.
func (p *haPair) name(b *Box) string {
	if b == p.a {
		return "A"
	}
	return "B"
}

func (p *haPair) cutAll(on bool) { isolate(p.lan, on); isolate(p.wan, on); p.cutSync(on) }

const splitHold = 2 // seconds, split-brain-hold, short to keep the lab quick

// slack is what a split may last beyond its hold: keepalived's own settle, the 2 s reconcile pass
// the lab runs at, and the status poll.
const slack = 6 * time.Second

// T-HA-6, the cuts that must do nothing. The control: the pair left alone. The sync cable cut
// alone: both boxes still hear each other's VRRP, so neither moves, and each says the sync link
// is down. One VRRP segment cut alone: the sync group keeps B in backup because its other
// instances still hear A, so no VIP is ever on both boxes. In each, A stays active with every VIP
// on both families and B holds none, for the whole cut and after it. The positive control for
// the watcher itself is in TestHASplitBrainFaultLower, where the same watcher sees both boxes
// hold a VIP.
func TestHASplitNoCut(t *testing.T) {
	p := newHAPair(t, nil)
	p.setHA(t, obj{"split-brain-hold": splitHold})
	w := p.watchVIPs()
	defer w.end()
	for _, c := range []struct {
		name string
		do   func(on bool)
		sync bool
	}{
		{"nothing cut", func(bool) {}, false},
		{"sync cable", p.cutSync, true},
		{"LAN segment", func(on bool) { isolate(p.lan, on) }, false},
		{"WAN segment", func(on bool) { isolate(p.wan, on) }, false},
	} {
		c.do(true)
		p.stays(t, w, 10*time.Second, c.name+" cut", "active", "standby")
		p.onlyHolds(t, "A")
		for _, b := range []*Box{p.a, p.b} {
			st := b.Status("/system/ha/status", "")
			if st["split-brain-suspected"] != "false" {
				t.Errorf("%s cut: %s says split-brain-suspected %v", c.name, b.NS.Name, st["split-brain-suspected"])
			}
			if b.hasAlarm("ha-split-brain") {
				t.Errorf("%s cut: %s raised ha-split-brain", c.name, b.NS.Name)
			}
			if down := strings.HasPrefix(fmt.Sprint(st["peer-state"]), "unreachable"); down != c.sync {
				t.Errorf("%s cut: %s says peer-state %v", c.name, b.NS.Name, st["peer-state"])
			}
		}
		if c.sync {
			eventually(t, 10*time.Second, "A's ha-sync-link-down alarm", func() bool { return p.a.hasAlarm("ha-sync-link-down") })
		}
		p.hostReaches(t, c.name+" cut")
		c.do(false)
		p.waitRoles(t, "active", "standby")
		p.stays(t, w, 5*time.Second, c.name+" healed", "active", "standby")
		eventually(t, 20*time.Second, "both see each other again", func() bool {
			return p.a.Status("/system/ha/status", "")["peer-state"] == "up" && p.b.Status("/system/ha/status", "")["peer-state"] == "up"
		})
	}
}

// T-HA-6, both VRRP segments cut with the sync cable up: both boxes go master, the sync channel
// shows both active, and after split-brain-hold the lower-priority box (B) faults itself through
// the track file with the alarm, leaving A the only holder of every VIP on both families. The
// control is the same cut with split-brain-action=alarm-only, where nothing faults: both hold the
// VIPs, with the alarm on each, until the cut is healed and VRRP's own priorities settle it. The
// watcher's reading of both boxes holding a VIP is its own positive control.
func TestHASplitBrainAction(t *testing.T) {
	for _, action := range []string{"fault-lower", "alarm-only"} {
		t.Run(action, func(t *testing.T) {
			p := newHAPair(t, nil)
			set := obj{"split-brain-hold": splitHold}
			if action == "fault-lower" {
				set["split-brain-settle"] = 0 // the hold stays: HA-SPLIT-1's own test is TestHASplitHealsItself
			} else { // the default, which reads back unset
				set["split-brain-action"] = action
			}
			p.setHA(t, set)
			w := p.watchVIPs()
			defer w.end()
			w.reset()
			isolate(p.lan, true)
			isolate(p.wan, true)
			if action == "fault-lower" {
				eventually(t, 30*time.Second, "A active, B fault", func() bool { return p.role(p.a) == "active" && p.role(p.b) == "fault" })
				time.Sleep(1 * time.Second)
				k, l := w.longestBoth()
				t.Logf("both boxes held %s for %s (hold %ds)", k, l, splitHold)
				if l == 0 {
					t.Errorf("the watcher never saw both boxes hold a VIP: the cut made no split, so the test proves nothing")
				}
				if l > splitHold*time.Second+slack {
					t.Errorf("both boxes held %s for %s, more than the hold %ds plus %s", k, l, splitHold, slack)
				}
				p.stays(t, w, 8*time.Second, "after the fault", "active", "fault")
				p.onlyHolds(t, "A")
				bst := p.b.Status("/system/ha/status", "")
				if !strings.Contains(fmt.Sprint(bst["failover-held"]), "split-brain") {
					t.Errorf("B doesn't say why: failover-held %v", bst["failover-held"])
				}
				for _, r := range p.b.Rows("/rest/system/ha/vrrp") {
					if vs := p.b.Status("/system/ha/vrrp", fmt.Sprint(r["name"])); !strings.Contains(fmt.Sprint(vs["fault-reason"]), "split brain") || vs["state"] != "fault" {
						t.Errorf("B's instance %v: %v, reason %v", r["name"], vs["state"], vs["fault-reason"])
					}
				}
				if !p.b.hasAlarm("ha-split-brain") || !p.b.hasAlarm("ha-held") {
					t.Errorf("B's alarms: %v", p.b.alarms())
				}
				p.hostReaches(t, "one active")
				// Healed, B stays out while A is active (settings/ha.md: until the peer stops being
				// active), and takes over when A does.
				isolate(p.lan, false)
				isolate(p.wan, false)
				p.stays(t, w, 8*time.Second, "healed", "active", "fault")
				p.onlyHolds(t, "A")
				p.a.Action("/rest/system/ha/action/maintenance", obj{"force": true})
				eventually(t, 40*time.Second, "B takes over from A held in maintenance", func() bool { return p.role(p.b) == "active" && p.role(p.a) == "fault" })
				p.onlyHolds(t, "B")
				p.hostReaches(t, "after B took over")
				return
			}
			// alarm-only
			eventually(t, 30*time.Second, "both active, the alarm on both", func() bool {
				return p.role(p.a) == "active" && p.role(p.b) == "active" && p.a.hasAlarm("ha-split-brain") && p.b.hasAlarm("ha-split-brain")
			})
			time.Sleep((splitHold + 6) * time.Second)
			if p.role(p.a) != "active" || p.role(p.b) != "active" {
				t.Errorf("alarm-only acted: A %s, B %s\n%s", p.role(p.a), p.role(p.b), p.view())
			}
			p.bothHold(t)
			for _, b := range []*Box{p.a, p.b} {
				if st := b.Status("/system/ha/status", ""); st["split-brain-suspected"] != "true" {
					t.Errorf("%s: split-brain-suspected %v", b.NS.Name, st["split-brain-suspected"])
				}
			}
			isolate(p.lan, false)
			isolate(p.wan, false)
			p.waitRoles(t, "active", "standby")
			p.onlyHolds(t, "A")
			eventually(t, 20*time.Second, "the alarms clear", func() bool { return !p.a.hasAlarm("ha-split-brain") && !p.b.hasAlarm("ha-split-brain") })
			p.hostReaches(t, "after the heal")
		})
	}
}

// HA-SPLIT-1 (A-391): after a healed split the lower box's fault-lower hold lifts by itself, once
// the other box has been the one active box for split-brain-settle. B faults, the cut is healed at
// once, B stays in fault for most of the settle time (control: it does not lift early, and a settle of
// 0 keeps the hold, which TestHASplitBrainAction checks), then B is standby, A is still active, the
// alarms clear and every VIP, on both families, is on A alone and reachable from the host.
func TestHASplitHealsItself(t *testing.T) {
	p := newHAPair(t, nil)
	const settle = 12
	p.setHA(t, obj{"split-brain-hold": splitHold, "split-brain-settle": settle})
	w := p.watchVIPs()
	defer w.end()
	w.reset()
	isolate(p.lan, true)
	isolate(p.wan, true)
	eventually(t, 30*time.Second, "A active, B fault", func() bool { return p.role(p.a) == "active" && p.role(p.b) == "fault" })
	faulted := time.Now()
	if !p.b.hasAlarm("ha-split-brain") {
		t.Errorf("B has no split-brain alarm while held: %v", p.b.alarms())
	}
	isolate(p.lan, false)
	isolate(p.wan, false)
	p.stays(t, w, 4*time.Second, "healed, inside the settle time", "active", "fault")
	eventually(t, (settle+30)*time.Second, "B leaves fault by itself", func() bool { return p.role(p.b) == "standby" })
	took := time.Since(faulted)
	t.Logf("B left fault %s after it faulted (settle %ds)", took.Round(100*time.Millisecond), settle)
	if took < (settle-3)*time.Second {
		t.Errorf("B left fault after %s, before the settle time %ds", took, settle)
	}
	p.stays(t, w, 5*time.Second, "after the hold lifted", "active", "standby")
	p.onlyHolds(t, "A")
	eventually(t, 20*time.Second, "the alarms clear on both", func() bool {
		return !p.a.hasAlarm("ha-split-brain") && !p.b.hasAlarm("ha-split-brain") && !p.b.hasAlarm("ha-held")
	})
	if st := p.b.Status("/system/ha/status", ""); st["split-brain-suspected"] != "false" {
		t.Errorf("B: split-brain-suspected %v", st["split-brain-suspected"])
	}
	p.hostReaches(t, "after the hold lifted")
}

// T-HA-6, the witness. A /routing/check pings the LAN host from both boxes, and /system/ha names it
// as witness. The controls come first: the witness lost from one box with the peer reachable does
// nothing; everything cut with the witness reachable from both leaves both boxes active, which
// nothing can tell apart from the truth (the documented limit). Then, with everything cut: the
// witness lost from B alone faults B as isolated and leaves A active; lost from A alone faults A
// and B is the only active; lost from both faults both (fail closed). Healed, the pair is A active
// and B standby again. The kernel's VIPs are read at each step, on both families.
func TestHASplitWitness(t *testing.T) {
	p := newHAPair(t, nil)
	x := p.a.Begin()
	wit := x.Add("/routing/check", obj{"name": "wit", "type": "icmp", "target": "192.0.2.10", "interval": "1s", "fail-threshold": 2, "recover-threshold": 1, "timeout": "500ms"})
	applied(t, x.commitAcked())
	p.setHA(t, obj{"split-brain-hold": splitHold, "witness": wit})
	for _, b := range []*Box{p.a, p.b} {
		b := b
		eventually(t, 30*time.Second, b.NS.Name+" sees the witness", func() bool { return fmt.Sprint(b.Status("/routing/check", wit)["state"]) == "up" })
	}
	w := p.watchVIPs()
	defer w.end()
	// heal puts every cable back and waits for one active box and one standby, whichever they are
	// (the box that was faulted needn't preempt), and returns them.
	heal := func(what string) (act, stb *Box) {
		t.Helper()
		p.cutAll(false)
		p.witnessCut(p.a, false)
		p.witnessCut(p.b, false)
		eventually(t, 40*time.Second, what+": one active, one standby", func() bool {
			ra, rb := p.role(p.a), p.role(p.b)
			return (ra == "active" && rb == "standby") || (ra == "standby" && rb == "active")
		})
		act, stb = p.a, p.b
		if p.role(p.b) == "active" {
			act, stb = p.b, p.a
		}
		p.stays(t, w, 5*time.Second, what+": healed", p.role(p.a), p.role(p.b))
		p.onlyHolds(t, p.name(act))
		p.hostReaches(t, what+": healed")
		return act, stb
	}
	witnessState := func(b *Box) string { return fmt.Sprint(b.Status("/routing/check", wit)["state"]) }

	// Control: the witness lost from B with the peer reachable does nothing.
	p.witnessCut(p.b, true)
	eventually(t, 20*time.Second, "B's witness check down", func() bool { return witnessState(p.b) != "up" })
	p.stays(t, w, 8*time.Second, "witness lost from B, peer reachable", "active", "standby")
	p.onlyHolds(t, "A")
	p.witnessCut(p.b, false)
	eventually(t, 20*time.Second, "B's witness check up", func() bool { return witnessState(p.b) == "up" })

	// Control: everything cut, the witness reachable from both: both stay active.
	w.reset()
	p.cutAll(true)
	eventually(t, 30*time.Second, "both active, neither hearing the other", func() bool {
		return p.role(p.a) == "active" && p.role(p.b) == "active" && strings.HasPrefix(fmt.Sprint(p.a.Status("/system/ha/status", "")["peer-state"]), "unreachable")
	})
	time.Sleep((splitHold + 6) * time.Second)
	if p.role(p.a) != "active" || p.role(p.b) != "active" {
		t.Errorf("everything cut, witness reachable from both: A %s, B %s", p.role(p.a), p.role(p.b))
	}
	p.bothHold(t)
	t.Logf("everything cut, witness reachable from both: %s", p.view())
	heal("everything cut")

	act, stb := p.a, p.b
	for _, c := range []struct {
		name             string
		cutAct, cutStb   bool
		wantAct, wantStb string
		holder           string // "active" keeps the VIPs, "standby" gets them, "" nobody
	}{
		{"witness lost from the standby", false, true, "active", "fault", "active"},
		{"witness lost from the active", true, false, "fault", "active", "standby"},
		{"witness lost from both", true, true, "fault", "fault", ""},
	} {
		w.reset()
		p.cutAll(true)
		p.witnessCut(act, c.cutAct)
		p.witnessCut(stb, c.cutStb)
		eventually(t, 40*time.Second, c.name+": the old active "+c.wantAct+", the old standby "+c.wantStb, func() bool { return p.role(act) == c.wantAct && p.role(stb) == c.wantStb })
		// Wait for the cut to be seen on both sides before judging why.
		eventually(t, 20*time.Second, c.name+": neither hears the other", func() bool {
			return strings.HasPrefix(fmt.Sprint(act.Status("/system/ha/status", "")["peer-state"]), "unreachable") &&
				strings.HasPrefix(fmt.Sprint(stb.Status("/system/ha/status", "")["peer-state"]), "unreachable")
		})
		time.Sleep(5 * time.Second)
		k, l := w.longestBoth()
		k2, tot := w.totalBoth()
		t.Logf("%s: both held %s for %s at most, %s for %s in all", c.name, k, l, k2, tot)
		if tot > splitHold*time.Second+slack {
			t.Errorf("%s: both boxes held %s for %s in all", c.name, k2, tot)
		}
		p.stays(t, w, 6*time.Second, c.name, p.role(p.a), p.role(p.b))
		if p.role(act) != c.wantAct || p.role(stb) != c.wantStb {
			t.Errorf("%s: after settling, active-before is %s and standby-before %s\n%s", c.name, p.role(act), p.role(stb), p.view())
		}
		for _, box := range []*Box{p.a, p.b} {
			if p.role(box) != "fault" {
				continue
			}
			// Why it is held now: the track file's current bits. (An instance's own reason is the one at
			// its transition, and a box that faulted on a stale view of its peer says split brain there.)
			if held := fmt.Sprint(box.Status("/system/ha/status", "")["failover-held"]); !strings.Contains(held, "isolated") {
				t.Errorf("%s: %s is in fault but its track file doesn't hold isolated: %s", c.name, box.NS.Name, held)
			}
		}
		want := map[string]string{"active": p.name(act), "standby": p.name(stb), "": "none"}[c.holder]
		for k, h := range p.holds() {
			if h != want {
				t.Errorf("%s: VIP %s held by %s, want %s", c.name, k, h, want)
			}
		}
		act, stb = heal(c.name)
	}
}

// pingLoss pings from a namespace every 200 ms, until stopped, and says the longest run of
// consecutive lost replies as a time.
func pingGap(t *testing.T, n *NS, addr string, v6 bool) (stop func() time.Duration) {
	t.Helper()
	done := make(chan struct{})
	finished := make(chan struct{})
	var mu sync.Mutex
	var worst, cur time.Duration
	go func() {
		defer close(finished)
		for {
			select {
			case <-done:
				return
			default:
			}
			args := []string{"-c", "1", "-W", "1", "-i", "0.2", addr}
			if v6 {
				args = append([]string{"-6"}, args...)
			}
			start := time.Now()
			_, err := n.Try("ping", args...)
			mu.Lock()
			if err != nil {
				cur += time.Since(start)
				if cur > worst {
					worst = cur
				}
			} else {
				cur = 0
			}
			mu.Unlock()
			time.Sleep(200 * time.Millisecond)
		}
	}()
	return func() time.Duration {
		close(done)
		<-finished
		mu.Lock()
		defer mu.Unlock()
		return worst
	}
}

// T-HA-6, after the partition heals. Both boxes were master and the hosts last heard the lower box
// (B) answer for the VIPs. B gives the VIPs up when it hears A, and A, which never changed state,
// has to say it is the router again: the hosts' entries for the VIPs move to A's MAC and the data
// path carries on within seconds, not at the neighbour table's timeout. The entries are set to B's
// MAC on the host and the server just before the heal (the state a host is in when B answered last),
// and the host pings the server on both families throughout. Both families' entries are read from
// the kernels' tables, and the worst gap in the pings is reported.
func TestHASplitHealAnnounces(t *testing.T) {
	p := newHAPair(t, nil)
	p.setHA(t, obj{"split-brain-hold": splitHold, "split-brain-action": "alarm-only"})
	isolate(p.lan, true)
	isolate(p.wan, true)
	eventually(t, 30*time.Second, "both active", func() bool { return p.role(p.a) == "active" && p.role(p.b) == "active" })
	bl, bw, al, aw := mac(p.b, "lan0"), mac(p.b, "wan0"), mac(p.a, "lan0"), mac(p.a, "wan0")
	for _, c := range []struct {
		ns  *NS
		fam string
		ip  string
		mac string
	}{
		{p.host, "-4", "192.0.2.1", bl}, {p.host, "-6", "fe80::1", bl}, {p.host, "-6", "2001:db8:1::1", bl},
		{p.server, "-4", "198.51.100.1", bw}, {p.server, "-6", "fe80::1", bw}, {p.server, "-6", "2001:db8:2::1", bw},
	} {
		c.ns.Run("ip", c.fam, "neigh", "replace", c.ip, "lladdr", c.mac, "dev", "e0", "nud", "reachable")
	}
	seenH := capture(t, p.host, "e0", "arp or (icmp6 and ip6[40] == 136)")
	seenS := capture(t, p.server, "e0", "arp or (icmp6 and ip6[40] == 136)")
	gap4 := pingGap(t, p.host, "198.51.100.10", false)
	gap6 := pingGap(t, p.host, "2001:db8:2::10", true)
	t0 := time.Now()
	isolate(p.lan, false)
	isolate(p.wan, false)
	p.waitRoles(t, "active", "standby")
	moved := func() bool {
		h4, h6 := p.host.neigh("-4", "e0"), p.host.neigh("-6", "e0")
		s4, s6 := p.server.neigh("-4", "e0"), p.server.neigh("-6", "e0")
		l := func(m map[string]neighEntry, ip string) string { return strings.ToLower(m[ip].Lladdr) }
		return l(h4, "192.0.2.1") == al && l(h6, "fe80::1") == al && l(h6, "2001:db8:1::1") == al &&
			l(s4, "198.51.100.1") == aw && l(s6, "fe80::1") == aw && l(s6, "2001:db8:2::1") == aw
	}
	var took time.Duration
	for time.Since(t0) < 40*time.Second && !moved() {
		time.Sleep(100 * time.Millisecond)
	}
	took = time.Since(t0)
	time.Sleep(3 * time.Second)
	g4, g6 := gap4(), gap6()
	t.Logf("ARP and NA on the host's wire after the heal: %s\nand on the server's: %s", firstLines(seenH(), 12), firstLines(seenS(), 12))
	t.Logf("after the heal: the entries moved to A's MACs after %s (limit 40s); worst ping gap IPv4 %s, IPv6 %s\nhost v4 %v\nhost v6 %v\nserver v4 %v\nserver v6 %v",
		took.Round(100*time.Millisecond), g4.Round(100*time.Millisecond), g6.Round(100*time.Millisecond),
		p.host.neigh("-4", "e0"), p.host.neigh("-6", "e0"), p.server.neigh("-4", "e0"), p.server.neigh("-6", "e0"))
	if limit := 8 * time.Second; took > limit || g4 > limit || g6 > limit {
		t.Errorf("A did not announce itself after the heal: entries moved after %s, ping gaps %s (IPv4) and %s (IPv6), limit %s", took.Round(100*time.Millisecond), g4.Round(100*time.Millisecond), g6.Round(100*time.Millisecond), limit)
	}
}

// dataPathState is what could stop a forwarding box passing traffic, for a failure message: each
// box's gate, its takeover steps, conntrackd, the forwarding sysctls, and the routes the host and the
// server use.
func (p *haPair) dataPathState() string {
	var b strings.Builder
	for _, x := range []*Box{p.a, p.b} {
		v4, v6 := gateOpen(x)
		st := x.Status("/system/ha/status", "")
		fmt.Fprintf(&b, "\n%s: gate ipv4 %v ipv6 %v; forwarding %s/%s; takeover %v; conntrackd %v; sync %v", x.NS.Name, v4, v6,
			x.NS.Sysctl("net.ipv4.ip_forward"), x.NS.Sysctl("net.ipv6.conf.all.forwarding"), lastBytes(fmt.Sprint(st["takeover-steps"]), 900), st["conntrackd-state"], st["peer-state"])
		fmt.Fprintf(&b, "\n%s ha log (end):\n%s", x.NS.Name, lastBytes(haLines(x.Log()), 2500))
	}
	fmt.Fprintf(&b, "\nhost routes: %s %s\nserver routes: %s %s", p.host.IP("route"), p.host.IP("-6", "route"), p.server.IP("route"), p.server.IP("-6", "route"))
	return b.String()
}

func lastBytes(s string, n int) string {
	if len(s) > n {
		return "..." + s[len(s)-n:]
	}
	return s
}
