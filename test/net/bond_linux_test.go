//go:build linux

package nettest

import (
	"maps"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// lossDuring pings at 100 packets a second while f runs, and says how many were lost.
func lossDuring(t *testing.T, n *NS, addr string, seconds int, f func()) (sent, lost int) {
	t.Helper()
	fam := "-4"
	if strings.Contains(addr, ":") {
		fam = "-6"
	}
	cmd := exec.Command("ip", "netns", "exec", n.Name, "ping", fam, "-i", "0.01", "-W", "1", "-c", strconv.Itoa(seconds*100), "-q", addr)
	var out strings.Builder
	cmd.Stdout = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	f()
	cmd.Wait()
	m := regexp.MustCompile(`(\d+) packets transmitted, (\d+) received`).FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("ping said: %s", out.String())
	}
	s, _ := strconv.Atoi(m[1])
	r, _ := strconv.Atoi(m[2])
	return s, s - r
}

// bondRig is a box bond of two ports, facing a plain Linux bond of the same mode.
type bondRig struct {
	b   *Box
	far *NS
	id  string
	// pull takes the link under a far member, q1 or q2, up or down, so the box's member loses carrier.
	pull func(member, state string)
}

func newBondRig(t *testing.T, row obj, farArgs ...string) *bondRig {
	t.Helper()
	b := newBox(t, "fw")
	far := newNS(t, "far")
	var pull func(member, state string)
	if m := row["mode"]; m == "balance-tlb" || m == "balance-alb" {
		// These two modes receive only on the active member and expect a switch. Cabled straight to
		// each other, frames sent down the far bond's inactive member are dropped: on the plain kernel,
		// IPv6 failed in 20 of 20 rounds like that, and passed in every round through a bridge.
		sw := newNS(t, "sw")
		sw.IP("link", "add", "sw0", "type", "bridge")
		sw.IP("link", "set", "sw0", "up")
		ports := map[string]string{"q1": "s1", "q2": "s2"}
		for _, c := range []struct {
			ns             *NS
			member, swPort string
		}{{b.NS, "m1", "s1"}, {b.NS, "m2", "s2"}, {far, "q1", "s3"}, {far, "q2", "s4"}} {
			veth(t, c.ns, c.member, sw, c.swPort)
			sw.IP("link", "set", c.swPort, "master", "sw0")
			sw.IP("link", "set", c.swPort, "up")
		}
		pull = func(member, state string) { sw.IP("link", "set", ports[member], state) }
	} else {
		veth(t, b.NS, "m1", far, "q1")
		veth(t, b.NS, "m2", far, "q2")
		pull = func(member, state string) { far.IP("link", "set", member, state) }
	}
	b.Start()
	// The far end first, so a monitor has something to see from the start.
	far.IP(append([]string{"link", "add", "fb", "type", "bond"}, farArgs...)...)
	for _, q := range []string{"q1", "q2"} {
		far.IP("link", "set", q, "down")
		far.IP("link", "set", q, "master", "fb")
		far.IP("link", "set", q, "up")
	}
	far.IP("addr", "add", "192.0.2.2/24", "dev", "fb")
	far.IP("addr", "add", "2001:db8:7::2/64", "dev", "fb")
	far.IP("link", "set", "fb", "up")
	x := b.Begin()
	r := obj{"name": "bd", "slaves": []string{"m1", "m2"}}
	for k, v := range row {
		r[k] = v
	}
	id := x.Add("/interface/bond", r)
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "bd"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:7::1/64", "interface": "bd"})
	x.Commit()
	return &bondRig{b: b, far: far, id: id, pull: pull}
}

// T-BOND-1: each bond mode, with miimon and ARP monitoring. Pull a member and traffic moves,
// with the loss measured and the change logged. The far end is a second Linux bond: a real
// switch's behaviour waits for real hardware, as 13-roadmap.md lists.
func TestBondModes(t *testing.T) {
	modes := []struct {
		mode string
		row  obj
		far  []string
		arp  bool
	}{
		{mode: "balance-rr", far: []string{"mode", "balance-rr", "miimon", "100"}},
		{mode: "active-backup", far: []string{"mode", "active-backup", "miimon", "100"}},
		{mode: "balance-xor", row: obj{"xmit-hash-policy": "layer3+4"}, far: []string{"mode", "balance-xor", "miimon", "100", "xmit_hash_policy", "layer3+4"}},
		{mode: "broadcast", far: []string{"mode", "broadcast", "miimon", "100"}},
		{mode: "802.3ad", row: obj{"lacp-rate": "fast", "xmit-hash-policy": "layer3+4"}, far: []string{"mode", "802.3ad", "miimon", "100", "lacp_rate", "fast", "xmit_hash_policy", "layer3+4"}},
		{mode: "balance-tlb", far: []string{"mode", "balance-tlb", "miimon", "100"}},
		{mode: "balance-alb", far: []string{"mode", "balance-alb", "miimon", "100"}},
		// ARP monitoring, in the modes that have it. The far end answers ARP, so the links stay up.
		{mode: "active-backup", arp: true, row: obj{"miimon": "0s", "link-monitoring": "arp", "arp-interval": "100ms", "arp-ip-targets": []string{"192.0.2.2"}}, far: []string{"mode", "active-backup", "miimon", "100"}},
		{mode: "balance-rr", arp: true, row: obj{"miimon": "0s", "link-monitoring": "arp", "arp-interval": "100ms", "arp-ip-targets": []string{"192.0.2.2"}}, far: []string{"mode", "balance-rr", "miimon", "100"}},
		{mode: "balance-xor", arp: true, row: obj{"miimon": "0s", "link-monitoring": "arp", "arp-interval": "100ms", "arp-ip-targets": []string{"192.0.2.2"}, "xmit-hash-policy": "layer3+4"}, far: []string{"mode", "balance-xor", "miimon", "100", "xmit_hash_policy", "layer3+4"}},
		{mode: "broadcast", arp: true, row: obj{"miimon": "0s", "link-monitoring": "arp", "arp-interval": "100ms", "arp-ip-targets": []string{"192.0.2.2"}}, far: []string{"mode", "broadcast", "miimon", "100"}},
		// Neighbour solicitation monitoring is ARP monitoring's IPv6 side.
		{mode: "active-backup", arp: true, row: obj{"miimon": "0s", "link-monitoring": "arp", "arp-interval": "100ms", "ns-ip6-targets": []string{"2001:db8:7::2"}}, far: []string{"mode", "active-backup", "miimon", "100"}},
	}
	var summary []string
	for _, m := range modes {
		m := m
		name := m.mode
		if m.arp {
			name += "-arp"
			if _, v6 := m.row["ns-ip6-targets"]; v6 {
				name = m.mode + "-ns"
			}
		}
		t.Run(name, func(t *testing.T) {
			row := obj{"mode": m.mode}
			for k, v := range m.row {
				row[k] = v
			}
			r := newBondRig(t, row, m.far...)
			b := r.b
			info, _ := b.NS.LinkJSON("bd")["linkinfo"].(map[string]any)
			data, _ := info["info_data"].(map[string]any)
			if data["mode"] != m.mode {
				t.Fatalf("the kernel's mode is %v", data["mode"])
			}
			eventually(t, 15*time.Second, "both families through the bond", func() bool {
				return b.NS.Ping("192.0.2.2") && b.NS.Ping("2001:db8:7::2")
			})
			st := b.Status("/interface/bond", r.id)
			if st["mode"] != m.mode {
				t.Errorf("status mode: %v", st["mode"])
			}

			// Which member is carrying it? Pull that one, if a mode says so, or the first.
			pull := "q1"
			if act, _ := st["active-slave"].(string); act == "m2" {
				pull = "q2"
			}
			sent, lost := lossDuring(t, b.NS, "192.0.2.2", 8, func() {
				r.pull(pull, "down")
			})
			summary = append(summary, fmt.Sprintf("%s: %d of %d lost pulling a member (10 ms apart)", name, lost, sent))
			t.Logf("%s: pulled %s: %d of %d lost", name, pull, lost, sent)
			if lost >= sent/2 {
				t.Errorf("traffic didn't move: %d of %d lost", lost, sent)
			}
			// It carries on working afterwards, on both families.
			eventually(t, 15*time.Second, "traffic on the remaining member", func() bool {
				return b.NS.Ping("192.0.2.2") && b.NS.Ping("2001:db8:7::2")
			})
			// The change is logged, and status shows it, for the monitor that can see it. The
			// member lost its carrier, so its peer in this namespace did too.
			want := "m1 carrier off"
			if pull == "q2" {
				want = "m2 carrier off"
			}
			eventually(t, 5*time.Second, "the watcher to log the member", func() bool { return strings.Contains(b.Log(), want) })
			mon := b.Status("/interface/bond", r.id)
			if !m.arp && !strings.Contains(fmt.Sprint(mon["member-link"]), strings.Replace(want, " carrier off", "=down", 1)) {
				t.Errorf("status member-link: %v", mon["member-link"])
			}
			// The member comes back.
			r.pull(pull, "up")
			eventually(t, 15*time.Second, "traffic after the member returned", func() bool { return b.NS.Ping("192.0.2.2") })
			// No drift from any of that: a member's carrier isn't the config's business.
			rep := commitOf(b, func(x *Tx) { x.Set("/system/identity", "", obj{"name": "x" + strconv.Itoa(sent)}) })
			if rep.Touches("links") {
				t.Errorf("after a failover, a commit wanted to change links: %+v", rep.Plan)
			}
		})
	}
	for _, s := range summary {
		t.Log(s)
	}
}

// LACP: the partner shows in status, its key and system id are read from the kernel, and
// min-links takes the bond down as set. Against a second Linux bond.
func TestBondLACP(t *testing.T) {
	r := newBondRig(t, obj{"mode": "802.3ad", "lacp-rate": "fast", "min-links": 2, "xmit-hash-policy": "layer3+4", "lacp-system-priority": 100}, "mode", "802.3ad", "miimon", "100", "lacp_rate", "fast", "xmit_hash_policy", "layer3+4", "ad_actor_sys_prio", "200")
	b := r.b
	farMAC := show(r.far.LinkJSON("fb")["address"])
	eventually(t, 15*time.Second, "the partner", func() bool {
		st := b.Status("/interface/bond", r.id)
		return st["lacp-partner-system-id"] == farMAC
	})
	st := b.Status("/interface/bond", r.id)
	if num(st["lacp-partner-key"]) == 0 || num(st["lacp-actor-key"]) == 0 {
		t.Errorf("lacp keys: %v", st)
	}
	proc := b.NS.Run("cat", "/proc/net/bonding/bd")
	if !strings.Contains(proc, "Partner Mac Address: "+farMAC) {
		t.Errorf("the kernel's own report disagrees:\n%s", proc)
	}
	if !strings.Contains(fmt.Sprint(st["member-aggregator"]), "m1=") || len(st["member-actor-state"].([]any)) != 2 {
		t.Errorf("member state: %v, %v", st["member-aggregator"], st["member-actor-state"])
	}
	// The far end's priority is 200 and this box's is 100: the field is the partner's.
	if got := num(st["partner-sys-priority"]); got != 200 {
		t.Errorf("partner system priority: %v, want 200", st["partner-sys-priority"])
	}
	// A member's churn state is read from the kernel's report, for each member: each entry is
	// compared with the member's own two lines of the bond's /proc file, read here and not by the product's
	// parser. The states change as the LACP machines run, so a read in which the file and the
	// status agree is waited for; a count of two entries would pass a parse that gave every member the same
	// state, or the actor's as the partner's.
	churnOf := func(proc string) map[string]string {
		out := map[string]string{}
		member := ""
		var actor string
		for _, line := range strings.Split(proc, "\n") {
			line = strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(line, "Slave Interface: "):
				member = strings.TrimPrefix(line, "Slave Interface: ")
			case member != "" && strings.HasPrefix(line, "Actor Churn State: "):
				actor = strings.TrimPrefix(line, "Actor Churn State: ")
			case member != "" && strings.HasPrefix(line, "Partner Churn State: "):
				out[member] = "actor " + actor + ", partner " + strings.TrimPrefix(line, "Partner Churn State: ")
			}
		}
		return out
	}
	eventually(t, 20*time.Second, "each member's churn state as the kernel's own report has it", func() bool {
		before := churnOf(b.NS.Run("cat", "/proc/net/bonding/bd"))
		cs, _ := b.Status("/interface/bond", r.id)["member-churn-state"].([]any)
		after := churnOf(b.NS.Run("cat", "/proc/net/bonding/bd"))
		if len(before) != 2 || len(cs) != 2 || !maps.Equal(before, after) {
			return false
		}
		for _, e := range cs {
			member, state, ok := strings.Cut(fmt.Sprint(e), "=")
			if !ok || before[member] != state {
				return false
			}
		}
		return true
	})
	carrier := func() bool {
		for _, f := range b.NS.LinkJSON("bd")["flags"].([]any) {
			if f == "LOWER_UP" {
				return true
			}
		}
		return false
	}
	eventually(t, 10*time.Second, "the bond's carrier", carrier)
	// Min-links is 2. Pull one, and the bond goes down though one member still works.
	r.far.IP("link", "set", "q2", "down")
	eventually(t, 10*time.Second, "min-links to take the carrier", func() bool { return !carrier() })
	r.far.IP("link", "set", "q2", "up")
	eventually(t, 15*time.Second, "the carrier back", carrier)
	// Positive control: with min-links 1, losing one member leaves the bond up.
	commitOf(b, func(x *Tx) { x.Set("/interface/bond", r.id, obj{"min-links": 1}) })
	r.far.IP("link", "set", "q2", "down")
	time.Sleep(2 * time.Second)
	if !carrier() {
		t.Error("with min-links 1, losing one member took the bond down")
	}
}

// A VLAN on a bond carries traffic, and survives a member going.
func TestVLANOnBond(t *testing.T) {
	r := newBondRig(t, obj{"mode": "active-backup"}, "mode", "active-backup", "miimon", "100")
	b := r.b
	r.far.IP("link", "add", "fv", "link", "fb", "type", "vlan", "id", "40")
	r.far.IP("addr", "add", "198.51.100.2/24", "dev", "fv")
	r.far.IP("addr", "add", "2001:db8:40::2/64", "dev", "fv")
	r.far.IP("link", "set", "fv", "up")
	x := b.Begin()
	x.Add("/interface/vlan", obj{"name": "bv", "vlan-id": 40, "parent": "bd"})
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "bv"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:40::1/64", "interface": "bv"})
	x.Commit()
	if !b.NS.Ping("198.51.100.2") || !b.NS.Ping("2001:db8:40::2") {
		t.Fatal("no traffic through the VLAN on the bond")
	}
	r.far.IP("link", "set", "q1", "down")
	eventually(t, 10*time.Second, "the VLAN to carry on, on the other member", func() bool { return b.NS.Ping("198.51.100.2") && b.NS.Ping("2001:db8:40::2") })
	// PPPoE on a bond waits for PPPoE, at M7.
}

// A mode change really takes effect, with members released and re-added, and the preview says.
func TestBondModeChange(t *testing.T) {
	r := newBondRig(t, obj{"mode": "active-backup"}, "mode", "active-backup", "miimon", "100")
	b := r.b
	idx := b.NS.Index("bd")
	rep := commitOf(b, func(x *Tx) { x.Set("/interface/bond", r.id, obj{"mode": "balance-xor"}) })
	info, _ := b.NS.LinkJSON("bd")["linkinfo"].(map[string]any)
	data, _ := info["info_data"].(map[string]any)
	if data["mode"] != "balance-xor" {
		t.Errorf("the mode is %v", data["mode"])
	}
	for _, m := range []string{"m1", "m2"} {
		if got := b.NS.LinkJSON(m)["master"]; got != "bd" {
			t.Errorf("%s's master is %v after the change", m, got)
		}
	}
	if b.NS.Index("bd") != idx {
		t.Error("a mode change recreated the bond, when it only has to empty it")
	}
	flap := false
	for _, p := range rep.Plan {
		if p.Impact == "flap" || p.Impact == "recreate" {
			flap = true
		}
	}
	if !flap {
		t.Errorf("the preview didn't warn: %+v", rep.Plan)
	}
	// A set-active-slave action works, and reads back.
	r2 := newBondRig(t, obj{"mode": "active-backup"}, "mode", "active-backup", "miimon", "100")
	r2.b.Action("/rest/interface/bond/"+r2.id+"/action/set-active-slave", obj{"member": "m2"})
	st := r2.b.Status("/interface/bond", r2.id)
	if st["active-slave"] != "m2" {
		t.Errorf("active-slave: %v", st["active-slave"])
	}
}

// A VLAN table on a filtering bridge, read with bridge vlan, and traffic that proves it: a
// tagged host in the VLAN reaches the far side, and one outside doesn't.
func TestBridgeVLANTable(t *testing.T) {
	b := newBox(t, "fw")
	a := newNS(t, "a")
	c := newNS(t, "c")
	veth(t, b.NS, "pa", a, "a0")
	veth(t, b.NS, "pc", c, "c0")
	b.Start()
	x := b.Begin()
	x.Add("/interface/bridge", obj{"name": "br1", "vlan-filtering": true, "pvid": 1})
	x.Add("/interface/bridge/port", obj{"interface": "pa", "bridge": "br1", "pvid": 10})
	pcRow := x.Add("/interface/bridge/port", obj{"interface": "pc", "bridge": "br1", "frame-types": "admit-only-vlan-tagged"})
	row := x.Add("/interface/bridge/vlan", obj{"bridge": "br1", "vlan-ids": []string{"10"}, "tagged": []string{"pc"}, "untagged": []string{"pa"}})
	x.Commit()
	vlans := b.NS.Run("bridge", "-j", "vlan", "show")
	if !strings.Contains(vlans, `"ifname":"pa"`) || !strings.Contains(vlans, `"vlan":10`) {
		t.Errorf("bridge vlan show: %s", vlans)
	}
	// pa: VLAN 10 is its PVID and untagged. pc: tagged only, with no PVID.
	pa := b.NS.Run("bridge", "vlan", "show", "dev", "pa")
	if !strings.Contains(pa, "10 PVID Egress Untagged") {
		t.Errorf("pa's vlan table: %s", pa)
	}
	pc := b.NS.Run("bridge", "vlan", "show", "dev", "pc")
	if !strings.Contains(pc, "10") || strings.Contains(pc, "PVID") {
		t.Errorf("pc's vlan table: %s", pc)
	}
	self := b.NS.Run("bridge", "vlan", "show", "dev", "br1")
	if !strings.Contains(self, "1 PVID Egress Untagged") {
		t.Errorf("the bridge's own vlan: %s", self)
	}
	st := b.Status("/interface/bridge/vlan", row)
	if !strings.Contains(fmt.Sprint(st["current-tagged"]), "pc:10") || !strings.Contains(fmt.Sprint(st["current-untagged"]), "pa:10") || !strings.Contains(fmt.Sprint(st["pvid-ports"]), "pa:10") {
		t.Errorf("status: %v", st)
	}
	// The traffic that proves it: a is untagged, so it's in VLAN 10, and c tags 10 and 20.
	a.IP("addr", "add", "192.0.2.1/24", "dev", "a0")
	a.IP("addr", "add", "2001:db8:a::1/64", "dev", "a0")
	c.IP("link", "add", "c10", "link", "c0", "type", "vlan", "id", "10")
	c.IP("addr", "add", "192.0.2.2/24", "dev", "c10")
	c.IP("addr", "add", "2001:db8:a::2/64", "dev", "c10")
	c.IP("link", "set", "c10", "up")
	c.IP("link", "add", "c20", "link", "c0", "type", "vlan", "id", "20")
	c.IP("addr", "add", "198.51.100.2/24", "dev", "c20")
	c.IP("link", "set", "c20", "up")
	if !a.Ping("192.0.2.2") || !a.Ping("2001:db8:a::2") {
		t.Error("no traffic in VLAN 10, the positive control")
	}
	a.IP("addr", "add", "198.51.100.1/24", "dev", "a0")
	if a.Ping("198.51.100.2") {
		t.Error("traffic reached VLAN 20, which isn't in the table")
	}
	// Disabling the only row that names pc, which admits tagged frames only, would leave pc
	// carrying nothing. E-BR-EMPTY refuses that (the code is right: the test used to commit it
	// and fail on the refusal), and nothing in the kernel changes.
	x = b.Begin()
	x.Set("/interface/bridge/vlan", row, obj{"disabled": true})
	r := x.CommitRaw()
	refused := false
	for _, p := range r.Problems {
		if p.Code == "E-BR-EMPTY" && strings.Contains(p.Message, "port pc ") {
			refused = true
		}
	}
	if r.Status == "applied" || !refused {
		t.Errorf("disabling the only VLAN row of a tagged-only port: status %s, E-BR-EMPTY %v: %s", r.Status, refused, r)
	}
	if got := b.NS.Run("bridge", "vlan", "show", "dev", "pc"); !strings.Contains(got, "10") {
		t.Errorf("a refused commit changed pc's VLANs: %s", got)
	}
	// The positive control: the same disable with pc admitting untagged frames too is
	// accepted, and removes the row's entries, and only those (the bridge's own VLAN stays).
	commitOf(b, func(x *Tx) {
		x.Set("/interface/bridge/vlan", row, obj{"disabled": true})
		x.Set("/interface/bridge/port", pcRow, obj{"frame-types": "admit-all"})
	})
	pc = b.NS.Run("bridge", "vlan", "show", "dev", "pc")
	if strings.Contains(pc, " 10") || strings.HasPrefix(strings.TrimSpace(pc), "10") {
		t.Errorf("a disabled row's VLAN is still on pc: %s", pc)
	}
	if self = b.NS.Run("bridge", "vlan", "show", "dev", "br1"); !strings.Contains(self, "1 PVID Egress Untagged") {
		t.Errorf("disabling the row touched the bridge's own VLAN: %s", self)
	}
}

// Membership of a bridge, and what happens when a port's row goes or is disabled.
func TestBridgePortMembership(t *testing.T) {
	b := newBox(t, "fw")
	a := newNS(t, "a")
	c := newNS(t, "c")
	veth(t, b.NS, "pa", a, "a0")
	veth(t, b.NS, "pc", c, "c0")
	a.IP("addr", "add", "192.0.2.1/24", "dev", "a0")
	c.IP("addr", "add", "192.0.2.2/24", "dev", "c0")
	a.IP("addr", "add", "2001:db8:a::1/64", "dev", "a0")
	c.IP("addr", "add", "2001:db8:a::2/64", "dev", "c0")
	b.Start()
	x := b.Begin()
	x.Add("/interface/bridge", obj{"name": "br1"})
	p1 := x.Add("/interface/bridge/port", obj{"interface": "pa", "bridge": "br1"})
	x.Add("/interface/bridge/port", obj{"interface": "pc", "bridge": "br1"})
	x.Commit()
	if !a.Ping("192.0.2.2") || !a.Ping("2001:db8:a::2") {
		t.Fatal("no traffic across the bridge")
	}
	if st := b.Status("/interface/bridge/port", p1); st["status"] != "in-bridge" || st["state"] != "forwarding" {
		t.Errorf("port status: %v", st)
	}
	if st := b.Status("/interface/bridge", "br1"); num(st["port-count"]) != 2 {
		t.Errorf("port-count: %v", st["port-count"])
	}
	commitOf(b, func(x *Tx) { x.Set("/interface/bridge/port", p1, obj{"disabled": true}) })
	if m := b.NS.LinkJSON("pa")["master"]; m != nil {
		t.Errorf("a disabled port's master is %v", m)
	}
	if a.Ping("192.0.2.2") {
		t.Error("traffic crossed a disabled port")
	}
	if st := b.Status("/interface/bridge/port", p1); st["status"] != "inactive" {
		t.Errorf("port status: %v", st)
	}
	commitOf(b, func(x *Tx) { x.Set("/interface/bridge/port", p1, obj{"disabled": false}) })
	if m := b.NS.LinkJSON("pa")["master"]; m != "br1" {
		t.Errorf("master %v", m)
	}
	// Removing the row lets the port go.
	commitOf(b, func(x *Tx) { x.Del("/interface/bridge/port", p1) })
	if m := b.NS.LinkJSON("pa")["master"]; m != nil {
		t.Errorf("a removed port's master is %v", m)
	}
}

// Link modes, on a port whose driver has them: an emulated e1000e. A veth or virtio NIC has
// no autonegotiation or flow control, so this is the only place they can be read back in a VM.
func TestEthernetLinkModes(t *testing.T) {
	b := newBox(t, "fw")
	b.moveNIC("eth3", "ep0")
	b.Start()
	drv := b.NS.Run("ethtool", "-i", "ep0")
	if !strings.Contains(drv, "e1000") {
		t.Fatalf("this NIC isn't an e1000 family one: %s", drv)
	}
	x := b.Begin()
	id := x.Add("/interface/ethernet", obj{"default-name": "ep0"})
	x.Commit()
	st := b.Status("/interface/ethernet", id)
	if !strings.Contains(fmt.Sprint(st["driver"]), "e1000") || st["orig-mac-address"] != show(b.NS.LinkJSON("ep0")["permaddr"]) && st["orig-mac-address"] != show(b.NS.LinkJSON("ep0")["address"]) {
		t.Errorf("status: driver %v, orig-mac %v", st["driver"], st["orig-mac-address"])
	}
	if got := fmt.Sprint(st["supported"]); !strings.Contains(got, "1G-baseT-full") {
		t.Errorf("supported: %s", got)
	}
	read := func(key string) string {
		for _, l := range strings.Split(b.NS.Run("ethtool", "ep0"), "\n") {
			l = strings.TrimSpace(l)
			if v, ok := strings.CutPrefix(l, key+":"); ok {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	// Advertise only 100M: the kernel's own report shows it.
	commitOf(b, func(x *Tx) { x.Set("/interface/ethernet", id, obj{"advertise": []string{"100M-baseT-full"}}) })
	if got := read("Advertised link modes"); !strings.Contains(got, "100baseT/Full") || strings.Contains(got, "1000baseT") {
		t.Errorf("advertised: %q", got)
	}
	commitOf(b, func(x *Tx) { x.Set("/interface/ethernet", id, obj{"advertise": nil}) })
	// Forced: speed and duplex, read back.
	commitOf(b, func(x *Tx) {
		x.Set("/interface/ethernet", id, obj{"auto-negotiation": false, "speed": "100M", "duplex": "half"})
	})
	if got := read("Auto-negotiation"); got != "off" {
		t.Errorf("autoneg: %q", got)
	}
	eventually(t, 15*time.Second, "the forced speed and duplex, once the link retrains", func() bool { return read("Speed") == "100Mb/s" && read("Duplex") == "Half" })
	commitOf(b, func(x *Tx) {
		x.Set("/interface/ethernet", id, obj{"auto-negotiation": nil, "speed": nil, "duplex": nil})
	})
	if got := read("Auto-negotiation"); got != "on" {
		t.Errorf("autoneg back: %q", got)
	}
	// Flow control. e1000e allows forced values.
	commitOf(b, func(x *Tx) {
		x.Set("/interface/ethernet", id, obj{"rx-flow-control": "no", "tx-flow-control": "yes"})
	})
	pause := b.NS.Run("ethtool", "-a", "ep0")
	if !regexp.MustCompile(`RX:\s+off`).MatchString(pause) || !regexp.MustCompile(`TX:\s+on`).MatchString(pause) {
		t.Errorf("pause: %s", pause)
	}
	// The default writes nothing: a commit with the row unchanged leaves the driver alone.
	rep := commitOf(b, func(x *Tx) { x.Set("/system/identity", "", obj{"name": "second"}) })
	if rep.Touches("links") {
		t.Errorf("an unrelated commit touched links: %+v", rep.Plan)
	}
	// A rename is found by the port's permanent address, and removing the row lets it go,
	// back to its own name and MTU.
	commitOf(b, func(x *Tx) { x.Set("/interface/ethernet", id, obj{"name": "wan9", "mtu": 1400}) })
	if !b.NS.Has("wan9") || b.NS.MTU("wan9") != 1400 {
		t.Fatalf("rename and mtu: %s", b.NS.IP("-br", "link"))
	}
	if st := b.Status("/interface/ethernet", id); st["default-name"] != "ep0" {
		t.Errorf("default-name: %v", st["default-name"])
	}
	// reset-mac-address goes back to the permanent address, read from the kernel.
	perm := show(b.NS.LinkJSON("wan9")["permaddr"])
	if perm == "" {
		perm = show(b.NS.LinkJSON("wan9")["address"])
	}
	commitOf(b, func(x *Tx) { x.Del("/interface/ethernet", id) })
	if !b.NS.Has("ep0") || b.NS.MTU("ep0") != 1500 {
		t.Errorf("released port: %s", b.NS.IP("-br", "link"))
	}
	if got := show(b.NS.LinkJSON("ep0")["address"]); got != perm {
		t.Errorf("released port has address %s, not %s", got, perm)
	}
}

// Every other setting works in a namespace. The neighbour limits are the one thing the kernel
// keeps global, so those files exist only in the root namespace, and that's where this runs:
// the real daemon, on the VM itself. It stays in the VM, and owns no interface here.
func TestNeighbourLimitsInTheRootNamespace(t *testing.T) {
	bin := requireLab(t)
	names := map[string]string{
		"ipv4-neighbor-gc-thresh1": "net.ipv4.neigh.default.gc_thresh1", "ipv4-neighbor-gc-thresh2": "net.ipv4.neigh.default.gc_thresh2", "ipv4-neighbor-gc-thresh3": "net.ipv4.neigh.default.gc_thresh3",
		"ipv6-neighbor-gc-thresh1": "net.ipv6.neigh.default.gc_thresh1", "ipv6-neighbor-gc-thresh2": "net.ipv6.neigh.default.gc_thresh2", "ipv6-neighbor-gc-thresh3": "net.ipv6.neigh.default.gc_thresh3",
	}
	for _, s := range names {
		before := strings.TrimSpace(run(t, "sysctl", "-n", s))
		t.Cleanup(func() { exec.Command("sysctl", "-qw", s+"="+before).Run() })
	}
	dir := t.TempDir()
	b := &Box{NS: &NS{t: t}, t: t, bin: bin, dir: dir, socket: dir + "/api.sock", Args: []string{"--no-firewall"}} // In the root namespace, a firewall would lock the VM out
	b.client = unixClient(b.socket)
	b.Start()
	t.Cleanup(b.Stop)
	want := map[string]string{}
	x := b.Begin()
	vals := obj{}
	base := map[string]int{"gc-thresh1": 500, "gc-thresh2": 2000, "gc-thresh3": 3000}
	for field := range names {
		v := base[field[len("ipv4-neighbor-"):]]
		if strings.HasPrefix(field, "ipv6") {
			v++
		}
		vals[field] = v
		want[field] = strconv.Itoa(v)
	}
	x.Set("/ip/settings", "", vals)
	x.Commit()
	for field, s := range names {
		if got := strings.TrimSpace(run(t, "sysctl", "-n", s)); got != want[field] {
			t.Errorf("%s: the kernel has %s, not %s", s, got, want[field])
		}
	}
	// neighbor-gc-stale-time is the same: only the root namespace has the default table's file.
	// Set on each family's settings, read on both, and set back, with the kernel's 60 as the control.
	stale := func(fam string) string {
		b, err := os.ReadFile("/proc/sys/net/" + fam + "/neigh/default/gc_stale_time")
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	for _, fam := range []string{"ipv4", "ipv6"} {
		before := stale(fam)
		t.Cleanup(func() { os.WriteFile("/proc/sys/net/"+fam+"/neigh/default/gc_stale_time", []byte(before), 0o644) })
		if before != "60" {
			t.Errorf("the control: %s gc_stale_time is %s, not the kernel's 60", fam, before)
		}
	}
	y := b.Begin()
	y.Set("/ip/settings", "", obj{"neighbor-gc-stale-time": 120})
	y.Set("/ipv6/settings", "", obj{"neighbor-gc-stale-time": 120})
	y.Commit()
	for _, fam := range []string{"ipv4", "ipv6"} {
		if got := stale(fam); got != "120" {
			t.Errorf("neighbor-gc-stale-time 120: %s has %s", fam, got)
		}
	}
	z := b.Begin()
	z.Set("/ip/settings", "", obj{"neighbor-gc-stale-time": nil})
	z.Set("/ipv6/settings", "", obj{"neighbor-gc-stale-time": nil})
	z.Commit()
	for _, fam := range []string{"ipv4", "ipv6"} {
		if got := stale(fam); got != "60" {
			t.Errorf("neighbor-gc-stale-time unset: %s has %s, not 60", fam, got)
		}
	}
}
