//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// T-HO-3 (A-5713): the handover for a bond, a bridge and each tunnel kind, on a real kernel. One commit
// removes the interface's rows (the interface, its members' rows, its VLAN filter row, its addresses) and adds
// them again with the same name, other ids and another setting. The expected result is the policy that the
// interface the new row stands for is the kernel's own, kept: the same ifindex, no link event that takes it
// or a member down, none that deletes it, the new row's setting in the kernel, the member ports, the addresses
// of both families and a route still on it, and nothing in the report's drift. All is read from the kernel
// with ip and the monitor, never from the reply. Controls, for each kind: before the commit the kernel holds
// the old setting; a row of another name in place of the row takes a new ifindex and the old interface goes
// (the monitor sees it deleted, so it can see a flap); a changed immutable setting (the bond's mode, a
// tunnel's remote) is applied or the commit is refused, and the kernel agrees with the report either way,
// except that a bond's mode must be applied, with the addresses and the route on it put back by the same
// commit, and so must the change back in place (A-5754); a row removed for good is deleted, and the monitor
// sees that.

// linkWatch watches the link events of a namespace: which names went down (an event without UP) and which
// were deleted.
type linkWatch struct {
	cmd *exec.Cmd
	buf *lockedBuf
}

func hoWatch(t *testing.T, n *NS) *linkWatch {
	t.Helper()
	cmd := exec.Command("ip", "netns", "exec", n.Name, "ip", "-o", "monitor", "link")
	buf := &lockedBuf{}
	cmd.Stdout = buf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	time.Sleep(300 * time.Millisecond)
	return &linkWatch{cmd: cmd, buf: buf}
}

// take returns, since the last take, the count of down events and of deletions by name, and the raw text.
func (w *linkWatch) take() (down, deleted map[string]int, raw string) {
	time.Sleep(time.Second)
	raw = w.buf.take()
	down, deleted = map[string]int{}, map[string]int{}
	for _, l := range strings.Split(raw, "\n") {
		del := strings.HasPrefix(l, "Deleted ")
		f := strings.Fields(strings.TrimPrefix(l, "Deleted "))
		if len(f) < 3 {
			continue
		}
		name := strings.SplitN(strings.TrimSuffix(f[1], ":"), "@", 2)[0]
		if del {
			deleted[name]++
			continue
		}
		if strings.HasPrefix(f[2], "<") && !strings.Contains(f[2], ",UP") && !strings.Contains(f[2], "<UP") {
			down[name]++
		}
	}
	return
}

// hoKind is one kind under test.
type hoKind struct {
	name    string
	path    string // the interface rows' path
	iface   string
	two     string // another name, for the control
	setup   func(t *testing.T, b *Box, far *NS)
	row     func(set string) obj     // the interface row, with the setting's value
	extra   func(x *Tx, name string) // member and filter rows, which follow the name
	members []string                 // kernel ports that stay under it
	v4, v6  bool
	// read gives the setting from the kernel; two values of it, as the row is given them.
	read         func(b *Box, name string) string
	oldV, newV   string                           // what the row says
	oldK, newK   string                           // what the kernel then reads
	members_ok   func(b *Box, name string) string // empty when the members are in place
	immutable    obj                              // fields to change that the kernel does not take in place
	immutableOld obj                              // the same fields as they were
	readImm      func(b *Box, name string) string
	wantImm      string // what the kernel reads after the change, when applied
	wasImm       string
	// mustApply says the immutable change has to be applied, with what is on the interface put back in the
	// same commit, and so does the change back, made in place: a bond's mode (A-5754).
	mustApply bool
}

func linkInfo(b *Box, name string, key string) string {
	info, _ := b.NS.LinkJSON(name)["linkinfo"].(map[string]any)
	data, _ := info["info_data"].(map[string]any)
	return fmt.Sprint(data[key])
}

func sysfs(b *Box, name, file string) string {
	out, _ := b.NS.Try("cat", "/sys/class/net/"+name+"/"+file)
	return strings.TrimSpace(out)
}

func (k *hoKind) fillRows(x *Tx, name, set string) {
	row := k.row(set)
	row["name"] = name
	x.Add(k.path, row)
	if k.extra != nil {
		k.extra(x, name)
	}
	if k.v4 {
		x.Add("/ip/address", obj{"address": "10.77.0.1/30", "interface": name})
	}
	if k.v6 {
		x.Add("/ipv6/address", obj{"address": "2001:db8:77::1/64", "interface": name, "no-dad": true})
	}
}

func (k *hoKind) addRoutes(x *Tx, name string) {
	if k.v4 {
		x.Add("/ip/route", obj{"dst-address": "192.0.2.0/25", "gateway": []string{name}})
	}
	if k.v6 {
		x.Add("/ipv6/route", obj{"dst-address": "2001:db8:79::/48", "gateway": []string{name}})
	}
}

// delRows removes every row that belongs to the interface: its row, rows that name it as the bridge or the
// interface, and (with routes) the routes through it.
func delRows(b *Box, x *Tx, name string, routes bool) {
	paths := []string{k0.path, "/interface/bridge/port", "/interface/bridge/vlan", "/ip/address", "/ipv6/address"}
	if routes {
		paths = append(paths, "/ip/route", "/ipv6/route")
	}
	for _, p := range paths {
		for _, row := range b.Rows("/rest" + p) {
			if row["name"] == name || row["interface"] == name || row["bridge"] == name ||
				(strings.HasSuffix(p, "route") && strings.Contains(fmt.Sprint(row["gateway"]), name)) {
				x.Del(p, row["id"].(string))
			}
		}
	}
}

var k0 hoKind // the kind running, for delRows

func hoRun(t *testing.T, k hoKind) {
	k0 = k
	b := newBox(t, "fw")
	far := newNS(t, "far")
	k.setup(t, b, far)
	b.Start()

	// The first configuration, with the old setting.
	x := b.Begin()
	k.fillRows(x, k.iface, k.oldV)
	k.addRoutes(x, k.iface)
	x.Commit()
	routeOn := func(name string) bool {
		ok := true
		if k.v4 {
			r := b.NS.route(ipv4, "main", "192.0.2.0/25", -1)
			ok = ok && r != nil && r["dev"] == name
		}
		if k.v6 {
			r := b.NS.route(ipv6, "main", "2001:db8:79::/48", -1)
			ok = ok && r != nil && r["dev"] == name
		}
		return ok
	}
	inPlace := func(name string) string {
		var miss []string
		if k.v4 && !contains(b.NS.Addrs(name), "10.77.0.1/30") {
			miss = append(miss, "IPv4 address")
		}
		if k.v6 && !contains(b.NS.Addrs(name), "2001:db8:77::1/64") {
			miss = append(miss, "IPv6 address")
		}
		if !routeOn(name) {
			miss = append(miss, "route")
		}
		if m := k.members_ok(b, name); m != "" {
			miss = append(miss, m)
		}
		return strings.Join(miss, ", ")
	}
	eventually(t, 20*time.Second, "the first configuration is in the kernel", func() bool {
		return b.NS.Has(k.iface) && inPlace(k.iface) == "" && k.read(b, k.iface) == k.oldK
	})
	idx := b.NS.Index(k.iface)
	if k.read(b, k.iface) == k.newK {
		t.Fatalf("control: the kernel already holds the new setting %q", k.newK)
	}
	oldID := b.Rows("/rest" + k.path)[0]["id"].(string)
	w := hoWatch(t, b.NS)

	replace := func(name, set string, mutate func(r obj)) *Report {
		x := b.Begin()
		delRows(b, x, k.iface, name != k.iface)
		row := k.row(set)
		row["name"] = name
		if mutate != nil {
			mutate(row)
		}
		x.Add(k.path, row)
		if k.extra != nil {
			k.extra(x, name)
		}
		if k.v4 {
			x.Add("/ip/address", obj{"address": "10.77.0.1/30", "interface": name})
		}
		if k.v6 {
			x.Add("/ipv6/address", obj{"address": "2001:db8:77::1/64", "interface": name, "no-dad": true})
		}
		if name != k.iface {
			k.addRoutes(x, name)
		}
		return x.commitAcked()
	}

	// 1. The same interface, new rows with other ids and the new setting.
	r := replace(k.iface, k.newV, nil)
	if r.Status != "applied" {
		t.Fatalf("the replacement was %s: %s", r.Status, r.raw)
	}
	eventually(t, 20*time.Second, "the new setting is in the kernel", func() bool { return k.read(b, k.iface) == k.newK })
	down, deleted, raw := w.take()
	if got := b.NS.Index(k.iface); got != idx {
		t.Errorf("the interface was made again: ifindex %d, now %d", idx, got)
	}
	for _, n := range append([]string{k.iface}, k.members...) {
		if down[n] != 0 || deleted[n] != 0 {
			t.Errorf("%s went down %d times and was deleted %d times in the replacement:\n%s", n, down[n], deleted[n], raw)
		}
	}
	if m := inPlace(k.iface); m != "" {
		t.Errorf("after the replacement missing: %s", m)
	}
	if len(linkDrift(r)) != 0 {
		t.Errorf("verify reported drift: %+v", linkDrift(r))
	}
	if newID := b.Rows("/rest" + k.path)[0]["id"].(string); newID == oldID {
		t.Errorf("control: the interface's row kept its id, so nothing was handed over")
	}
	if !adminUp(b.NS.LinkJSON(k.iface)) {
		t.Errorf("%s is not up", k.iface)
	}

	// 1b. Replaced again with nothing changed, so the commit's only work is the handover, then removed for
	// good: the record went with the handover, so the removal deletes the interface (a lost record would
	// leave it in the kernel as not the box's). Then the rows are made again for the steps below.
	w.take()
	if r := replace(k.iface, k.newV, nil); r.Status != "applied" {
		t.Fatalf("the second replacement was %s: %s", r.Status, r.raw)
	}
	if got := b.NS.Index(k.iface); got != idx {
		t.Errorf("the second replacement made the interface again: ifindex %d, now %d", idx, got)
	}
	if down, deleted, raw := w.take(); down[k.iface] != 0 || deleted[k.iface] != 0 {
		t.Errorf("%s flapped in the second replacement:\n%s", k.iface, raw)
	}
	x = b.Begin()
	delRows(b, x, k.iface, true)
	x.Commit()
	eventually(t, 20*time.Second, "the replaced rows' removal deletes the interface", func() bool { return !b.NS.Has(k.iface) })
	if _, deleted, raw := w.take(); deleted[k.iface] == 0 {
		t.Errorf("control: the monitor did not see %s deleted:\n%s", k.iface, raw)
	}
	x = b.Begin()
	k.fillRows(x, k.iface, k.oldV)
	k.addRoutes(x, k.iface)
	x.Commit()
	eventually(t, 20*time.Second, "the rows made again are in the kernel", func() bool {
		return b.NS.Has(k.iface) && inPlace(k.iface) == "" && k.read(b, k.iface) == k.oldK
	})
	idx = b.NS.Index(k.iface)

	// 2. A changed immutable setting with the handover: applied (the kernel then reads the new value) or
	// refused (the kernel keeps the old one), and the commit's status says which.
	if k.immutable != nil {
		before := k.readImm(b, k.iface)
		if before != k.wasImm {
			t.Fatalf("control: immutable setting reads %q before, want %q", before, k.wasImm)
		}
		r := replace(k.iface, k.newV, func(row obj) {
			for f, v := range k.immutable {
				row[f] = v
			}
		})
		got := k.readImm(b, k.iface)
		_, _, raw := w.take()
		t.Logf("immutable change: status %s, kernel reads %q (was %q), same ifindex %v", r.Status, got, before, b.NS.Has(k.iface) && b.NS.Index(k.iface) == idx)
		if k.mustApply && r.Status != "applied" {
			t.Errorf("the immutable change with the handover was %s, want applied: %s", r.Status, r.raw)
		}
		switch r.Status {
		case "applied":
			if got != k.wantImm {
				t.Errorf("applied, but the kernel reads %q, want %q", got, k.wantImm)
			}
			if len(linkDrift(r)) != 0 {
				t.Errorf("applied with drift: %+v", linkDrift(r))
			}
		default:
			if got != before {
				t.Errorf("refused (%s), but the kernel changed to %q", r.Status, got)
			}
			if r.Failed != nil {
				t.Logf("refused at %s/%s: %s", r.Failed.Step, r.Failed.Subsystem, r.Failed.Error)
			}
			// Control: the same change made in place, with no handover, ends the same way, so the refusal is
			// the kernel's rule and not the handover's doing.
			y := b.Begin()
			y.Set(k.path, b.Rows("/rest" + k.path)[0]["id"].(string), k.immutable)
			if r2 := y.commitAcked(); r2.Status == "applied" {
				t.Errorf("control: the change in place was applied, though the handover's was %s", r.Status)
			}
		}
		if !b.NS.Has(k.iface) {
			t.Errorf("after the immutable change the interface is gone:\n%s", raw)
		} else if m := inPlace(k.iface); m != "" {
			t.Errorf("after the immutable change missing: %s", m)
		}
		if k.mustApply && r.Status == "applied" {
			// The same kind of change back, in place with no handover: applied too, with the addresses, the
			// route and the members where they were, read at once after the commit.
			y := b.Begin()
			y.Set(k.path, b.Rows("/rest" + k.path)[0]["id"].(string), k.immutableOld)
			r2 := y.commitAcked()
			back, m := k.readImm(b, k.iface), inPlace(k.iface)
			if r2.Status != "applied" || back != k.wasImm || m != "" || len(linkDrift(r2)) != 0 {
				t.Errorf("the change back in place: status %s, kernel reads %q (want %q), missing %q, drift %v\n%s", r2.Status, back, k.wasImm, m, linkDrift(r2), r2.raw)
			}
			// Positive control: the monitor saw it go down, so the route had gone and was put back.
			if down, _, raw2 := w.take(); down[k.iface] == 0 {
				t.Errorf("control: the monitor didn't see %s go down for the change back:\n%s", k.iface, raw2)
			}
		}
		idx = b.NS.Index(k.iface)
	}

	// 3. Control: a row of another name in place of the row. The old interface goes (the monitor sees it
	// deleted) and the new one has its own ifindex.
	w.take()
	r = replace(k.two, k.newV, nil)
	if r.Status != "applied" {
		t.Fatalf("the rename-replacement was %s: %s", r.Status, r.raw)
	}
	eventually(t, 20*time.Second, "the other name's interface is there and the old one gone", func() bool {
		return b.NS.Has(k.two) && !b.NS.Has(k.iface) && inPlace(k.two) == ""
	})
	_, deleted, raw = w.take()
	if b.NS.Index(k.two) == idx {
		t.Errorf("control: a row of another name kept ifindex %d", idx)
	}
	if deleted[k.iface] == 0 {
		t.Errorf("control: the monitor did not see %s deleted:\n%s", k.iface, raw)
	}

	// 4. Control: a row removed for good is deleted, and the monitor sees it.
	x = b.Begin()
	delRows(b, x, k.two, true)
	x.Commit()
	eventually(t, 20*time.Second, "the interface is removed with its rows", func() bool { return !b.NS.Has(k.two) })
	_, deleted, raw = w.take()
	if deleted[k.two] == 0 {
		t.Errorf("control: the monitor did not see %s deleted:\n%s", k.two, raw)
	}
	for _, m := range k.members {
		if !b.NS.Has(m) {
			t.Errorf("member %s vanished with its interface", m)
		}
	}
}

func TestHandoverBond(t *testing.T) {
	hoRun(t, hoKind{
		name: "bond", path: "/interface/bond", iface: "bd", two: "bd2", v4: true, v6: true,
		setup: func(t *testing.T, b *Box, far *NS) {
			veth(t, b.NS, "m1", far, "q1")
			veth(t, b.NS, "m2", far, "q2")
		},
		row: func(set string) obj {
			return obj{"mode": "active-backup", "slaves": []string{"m1", "m2"}, "miimon": set}
		},
		oldV: "100ms", newV: "250ms", oldK: "100", newK: "250",
		read:    func(b *Box, n string) string { return sysfs(b, n, "bonding/miimon") },
		members: []string{"m1", "m2"},
		members_ok: func(b *Box, n string) string {
			if got := sysfs(b, n, "bonding/slaves"); got != "m1 m2" && got != "m2 m1" {
				return "members (" + got + ")"
			}
			return ""
		},
		// The mode changes only with the bond down and empty: applied, with what is on it put back.
		immutable: obj{"mode": "balance-xor"}, immutableOld: obj{"mode": "active-backup"}, mustApply: true,
		wasImm: "active-backup 1", wantImm: "balance-xor 2",
		readImm: func(b *Box, n string) string { return sysfs(b, n, "bonding/mode") },
	})
}

func TestHandoverBridge(t *testing.T) {
	hoRun(t, hoKind{
		name: "bridge", path: "/interface/bridge", iface: "br0", two: "br1", v4: true, v6: true,
		setup: func(t *testing.T, b *Box, far *NS) {
			veth(t, b.NS, "m1", far, "q1")
		},
		row: func(set string) obj { return obj{"vlan-filtering": true, "ageing-time": set} },
		extra: func(x *Tx, name string) {
			x.Add("/interface/bridge/port", obj{"bridge": name, "interface": "m1"})
			x.Add("/interface/bridge/vlan", obj{"bridge": name, "vlan-ids": []string{"30"}, "tagged": []string{"m1", name}})
		},
		oldV: "5m", newV: "10m", oldK: "30000", newK: "60000",
		read:    func(b *Box, n string) string { return linkInfo(b, n, "ageing_time") },
		members: []string{"m1"},
		members_ok: func(b *Box, n string) string {
			if out, _ := b.NS.Try("readlink", "/sys/class/net/m1/master"); !strings.HasSuffix(strings.TrimSpace(out), "/"+n) {
				return "port m1 not under " + n
			}
			out, _ := b.NS.Try("bridge", "-j", "vlan", "show", "dev", "m1")
			var rows []struct {
				Vlans []struct{ Vlan int } `json:"vlans"`
			}
			json.Unmarshal([]byte(out), &rows)
			for _, r := range rows {
				for _, v := range r.Vlans {
					if v.Vlan == 30 {
						return ""
					}
				}
			}
			return "VLAN 30 on m1"
		},
		// VLAN filtering is the bridge's own setting; turning it off is the changed setting here.
		immutable: obj{"vlan-filtering": false}, wasImm: "1", wantImm: "0",
		readImm: func(b *Box, n string) string { return linkInfo(b, n, "vlan_filtering") },
	})
}

func TestHandoverTunnels(t *testing.T) {
	tunnels := []struct {
		name, path, kind string
		local, remote    string
		newRemote        string
		v4, v6           bool
	}{
		{"gre4", "/interface/gre", "gre", "198.51.100.1", "198.51.100.2", "198.51.100.9", true, true},
		{"ip6gre", "/interface/gre", "ip6gre", "2001:db8:1::1", "2001:db8:1::2", "2001:db8:1::9", true, true},
		{"ipip", "/interface/ipip", "ipip", "198.51.100.1", "198.51.100.2", "198.51.100.9", true, false},
		{"sit", "/interface/sit", "sit", "198.51.100.1", "198.51.100.2", "198.51.100.9", false, true},
	}
	for _, tn := range tunnels {
		tn := tn
		t.Run(tn.name, func(t *testing.T) {
			hoRun(t, hoKind{
				name: tn.name, path: tn.path, iface: "tun1", two: "tun2", v4: tn.v4, v6: tn.v6,
				setup: func(t *testing.T, b *Box, far *NS) {
					veth(t, b.NS, "u0", far, "u1")
					b.NS.IP("addr", "add", "198.51.100.1/24", "dev", "u0")
					b.NS.IP("-6", "addr", "add", "2001:db8:1::1/64", "dev", "u0", "nodad")
				},
				row: func(set string) obj {
					return obj{"local-address": tn.local, "remote-address": tn.remote, "ttl": hoInt(set)}
				},
				oldV: "64", newV: "33", oldK: "64", newK: "33",
				read:       func(b *Box, n string) string { return linkInfo(b, n, "ttl") },
				members_ok: func(b *Box, n string) string { return "" },
				immutable:  obj{"remote-address": tn.newRemote}, wasImm: tn.remote, wantImm: tn.newRemote,
				readImm: func(b *Box, n string) string { return linkInfo(b, n, "remote") },
			})
		})
	}
}

// linkDrift is the report's drift without the pool's: a net VM has no ZFS pool to read.
func linkDrift(r *Report) []string {
	var out []string
	for _, d := range r.Drift {
		if d.Subsystem != "pool" {
			out = append(out, fmt.Sprintf("%s %s %s: want %s, got %s", d.Subsystem, d.Object, d.Field, d.Want, d.Got))
		}
	}
	return out
}

func hoInt(s string) int {
	var n int
	fmt.Sscan(s, &n)
	return n
}
