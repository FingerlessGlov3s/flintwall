//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// HA review S-2 (A-812): config-sync=no stops config being copied, never the pair's channel. With
// it off on both boxes, each still hears the other on the sync link (peer-state up, the peer's role
// read from its heartbeat), the box's own firewall counts the channel's packets, and a shared commit
// on the primary stays there. The positive control is config-sync=yes, where the same commit is
// copied to B, read from B's kernel. Both families of sync link.
func TestHAChannelWithoutConfigSync(t *testing.T) {
	for _, sync6 := range []bool{false, true} {
		for _, copyOn := range []bool{false, true} {
			name := fmt.Sprintf("sync-ipv%d/config-sync=%v", map[bool]int{false: 4, true: 6}[sync6], copyOn)
			t.Run(name, func(t *testing.T) {
				var f obj
				if !copyOn {
					f = obj{"config-sync": false}
				}
				p := newHAPairOn(t, f, sync6)
				eventually(t, 20*time.Second, "each box hears the other on the sync link", func() bool {
					a, b := p.a.Status("/system/ha/status", ""), p.b.Status("/system/ha/status", "")
					return a["peer-state"] == "up" && b["peer-state"] == "up" && a["peer-role"] == "standby" && b["peer-role"] == "active"
				})
				// The kernel's truth: the channel's row in A's own firewall has counted packets.
				ctr, _ := p.a.NS.Try("nft", "list", "counter", "inet", "flintwall", "ha-config-sync")
				if !strings.Contains(ctr, "packets") || strings.Contains(ctr, "packets 0 ") {
					t.Errorf("A's ha-config-sync counter:\n%s", ctr)
				}
				st := p.a.Status("/system/ha/status", "")
				t.Logf("A: peer-state %v, peer-role %v, config-in-sync %v", st["peer-state"], st["peer-role"], st["config-in-sync"])
				if !copyOn && st["config-in-sync"] != "not compared: config-sync=no" {
					t.Errorf("A's config-in-sync with config-sync=no: %v", st["config-in-sync"])
				}
				if s := strings.TrimSpace(p.b.NS.Sysctl("net.netfilter.nf_conntrack_tcp_loose")); s != "1" {
					t.Fatalf("B's loose tracking before the commit: %q", s)
				}
				x := p.a.Begin()
				x.Set("/firewall/conntrack", "", obj{"loose-tcp-tracking": false})
				applied(t, x.commitAcked())
				if s := strings.TrimSpace(p.a.NS.Sysctl("net.netfilter.nf_conntrack_tcp_loose")); s != "0" {
					t.Fatalf("A's own commit didn't apply: %q", s)
				}
				if copyOn {
					eventually(t, 30*time.Second, "B has A's conntrack setting", func() bool {
						return strings.TrimSpace(p.b.NS.Sysctl("net.netfilter.nf_conntrack_tcp_loose")) == "0"
					})
					return
				}
				// The primary would send within a heartbeat or two, and resends every 10 s: 15 s is past both.
				time.Sleep(15 * time.Second)
				if s := strings.TrimSpace(p.b.NS.Sysctl("net.netfilter.nf_conntrack_tcp_loose")); s != "1" {
					t.Errorf("config-sync=no copied A's commit to B: loose tracking %q", s)
				}
				// And the channel is still up after it.
				if a := p.a.Status("/system/ha/status", ""); a["peer-state"] != "up" {
					t.Errorf("A's peer-state after the commit: %v", a["peer-state"])
				}
			})
		}
	}
}

// HA review S-5 (A-811): VRRP instances added on the active box, one per family, leave it active
// throughout, with its gate open, its existing VIPs on both families never gone (read from the
// kernel), and no give-up or second takeover in its steps, and the new instances end up master on
// A. Without the join outside the sync group, keepalived took the whole group through backup and
// all of this failed (the lab). Role, gate and VIPs are sampled every 100 ms from the commit until
// a few seconds after the new instances joined the group. The positive control is a planned failover
// after it, which the same sampler and step list show.
func TestHAInstanceAddedKeepsRole(t *testing.T) {
	p := newHAPair(t, nil)
	gateOpen := func() bool {
		out, _ := p.a.NS.Try("nft", "list", "set", "inet", "flintwall", "ha_gate_open")
		return strings.Contains(out, "ipv4") && strings.Contains(out, "ipv6")
	}
	eventually(t, 10*time.Second, "A's gate open", gateOpen)
	steps := func() []string {
		var out []string
		if l, ok := p.a.Status("/system/ha/status", "")["takeover-steps"].([]any); ok {
			for _, s := range l {
				out = append(out, fmt.Sprint(s))
			}
		}
		return out
	}
	before := len(steps())

	var (
		mu      sync.Mutex
		samples []string
		stop    = make(chan struct{})
		done    = make(chan struct{})
		once    sync.Once
	)
	// The sampler reads A through the box's API, which fails the test on an error: it must have stopped
	// before the test returns, also when the test stops early on a failure, or its next read fails a
	// finished test and panics the binary, which ends every test after this one.
	stopSampler := func() {
		once.Do(func() { close(stop) })
		<-done
	}
	defer stopSampler()
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			s := p.role(p.a) + fmt.Sprintf("/gate=%v/vips=%v", gateOpen(), hasVIP(p.a, "lan0", "192.0.2.1") && hasVIP(p.a, "lan0", "2001:db8:1::1") && hasVIP(p.a, "wan0", "198.51.100.1"))
			mu.Lock()
			samples = append(samples, s)
			mu.Unlock()
			time.Sleep(100 * time.Millisecond)
		}
	}()
	sample := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := samples
		samples = nil
		return out
	}

	x := p.a.Begin()
	x.Add("/system/ha/vrrp", obj{"name": "lan4b", "interface": "lan0", "virtual-router-id": 3, "virtual-address": []string{"192.0.2.254/24"}, "priority": 150, "advert-interval": "200ms"})
	x.Add("/system/ha/vrrp", obj{"name": "lan6b", "interface": "lan0", "virtual-router-id": 3, "virtual-address": []string{"fe80::3/64", "2001:db8:1::fe/64"}, "priority": 150, "advert-interval": "200ms"})
	applied(t, x.commitAcked())
	eventually(t, 30*time.Second, "A holds the new VIPs on both families", func() bool {
		return hasVIP(p.a, "lan0", "192.0.2.254") && hasVIP(p.a, "lan0", "2001:db8:1::fe") && hasVIP(p.a, "lan0", "fe80::3")
	})
	eventually(t, 30*time.Second, "the new instances joined A's sync group", func() bool {
		return strings.Contains(p.a.Log(), "instances join the sync group")
	})
	// A few more polls after the join's reload, so a late give-up would show.
	time.Sleep(3 * time.Second)
	got := sample()
	bad := 0
	for _, s := range got {
		if s != "active/gate=true/vips=true" {
			bad++
		}
	}
	if bad > 0 || len(got) < 10 {
		t.Errorf("A while instances were added: %d of %d samples not active with the gate open: %v", bad, len(got), got)
	}
	for _, v := range []string{"192.0.2.254", "2001:db8:1::fe"} {
		if hasVIP(p.b, "lan0", v) {
			t.Errorf("B holds %s too", v)
		}
	}
	added := steps()[before:]
	for _, s := range added {
		for _, w := range []string{"active-only-stop", "gate-close", "routes-standby", "conntrackd-commit", "conntrackd-flush", "gate-open"} {
			if strings.Contains(s, " "+w+" ") {
				t.Errorf("A ran %s when instances were added: %s", w, s)
			}
		}
	}
	t.Logf("A's steps after the add: %v; samples %d; A's instance states:\n%s", added, len(got), instanceLines(p.a.Log()))

	// The positive control: a planned failover, which the sampler and the step list both see.
	before = len(steps())
	plannedFailover(t, p.a)
	p.waitRoles(t, "fault", "active")
	time.Sleep(time.Second)
	stopSampler()
	got = sample()
	notActive := 0
	for _, s := range got {
		if s != "active/gate=true/vips=true" {
			notActive++
		}
	}
	if notActive == 0 {
		t.Errorf("the control: the sampler never saw A leave active: %v", got)
	}
	ctl := strings.Join(steps()[before:], "\n")
	if !strings.Contains(ctl, " active-only-stop ") || !strings.Contains(ctl, " gate-close ") {
		t.Errorf("the control: A's failover steps:\n%s", ctl)
	}
}

// instanceLines are a box's log lines with keepalived's instance states.
func instanceLines(log string) string {
	var out []string
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, "instance state") || strings.Contains(l, "role") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
