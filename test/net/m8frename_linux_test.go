//go:build linux

package nettest

import (
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A-4437: one commit renames ports and puts what goes on them there under the new names: IPv4 and
// IPv6 addresses (with and without no-dad, duplicate detection on), a VLAN over a renamed port and a
// bond whose members are renamed ports, as the reference topology is written on a box whose kernel
// names its ports eth2 onwards. Each is read back from the kernel. Controls: an unrenamed port in the
// same commit, and the rename and the address in two commits.
//
// A-4438: a commit that removes the bond leaves its members up, with their own rows' names, and the
// bond's addresses gone. Control: a commit that keeps the bond doesn't touch its members.
func TestRenamedPortsInOneCommit(t *testing.T) {
	b, index := boxWithPorts(t)
	b.Start()

	x := b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "eth2", "name": "e-trust"})
	x.Add("/ip/address", obj{"interface": "e-trust", "address": "192.0.2.1/28"})
	x.Add("/ipv6/address", obj{"interface": "e-trust", "address": "2001:db8:10::1/64", "no-dad": true})
	x.Add("/ipv6/address", obj{"interface": "e-trust", "address": "2001:db8:11::1/64"})
	x.Add("/interface/ethernet", obj{"default-name": "eth3", "name": "e-trunk"})
	x.Add("/interface/vlan", obj{"name": "e-v10", "vlan-id": 10, "parent": "e-trunk"})
	x.Add("/ip/address", obj{"interface": "e-v10", "address": "198.51.100.1/24"})
	x.Add("/ipv6/address", obj{"interface": "e-v10", "address": "2001:db8:12::1/64", "no-dad": true})
	x.Add("/interface/ethernet", obj{"default-name": "eth4", "name": "e-srv-a"})
	x.Add("/interface/ethernet", obj{"default-name": "eth5", "name": "e-srv-b"})
	bond := x.Add("/interface/bond", obj{"name": "bond0", "mode": "active-backup", "slaves": []string{"e-srv-a", "e-srv-b"}, "miimon": "100ms"})
	bondV4 := x.Add("/ip/address", obj{"interface": "bond0", "address": "203.0.113.1/24"})
	bondV6 := x.Add("/ipv6/address", obj{"interface": "bond0", "address": "2001:db8:13::1/64", "no-dad": true})
	// Control: a port that keeps its name, in the same commit.
	ctrl := x.Add("/interface/ethernet", obj{"default-name": "eth6"})
	ctrlV4 := x.Add("/ip/address", obj{"interface": "eth6", "address": "192.0.2.17/28"})
	ctrlV6 := x.Add("/ipv6/address", obj{"interface": "eth6", "address": "2001:db8:14::1/64", "no-dad": true})
	r := x.Commit()
	t.Logf("one commit: %s, rev %d", r.Status, r.Rev)

	hasAll := func(name string, want ...string) bool {
		if !b.NS.Has(name) {
			return false
		}
		got := b.NS.Addrs(name)
		for _, w := range want {
			if !slices.Contains(got, w) {
				return false
			}
		}
		return true
	}
	if !hasAll("e-trust", "192.0.2.1/28", "2001:db8:10::1/64", "2001:db8:11::1/64") {
		t.Logf("not there at once. Kernel:\n%s\nReport: %s", b.NS.IP("-br", "addr"), r)
	}
	eventually(t, 20*time.Second, "addresses on the renamed port, IPv4 and IPv6", func() bool {
		return hasAll("e-trust", "192.0.2.1/28", "2001:db8:10::1/64", "2001:db8:11::1/64")
	})
	for _, gone := range []string{"eth2", "eth3", "eth4", "eth5"} {
		if b.NS.Has(gone) {
			t.Errorf("%s is still there under its kernel name", gone)
		}
	}
	// Renamed, not made again: the same interfaces.
	for old, now := range map[string]string{"eth2": "e-trust", "eth3": "e-trunk", "eth4": "e-srv-a", "eth5": "e-srv-b", "eth6": "eth6"} {
		if got := b.NS.Index(now); got != index[old] {
			t.Errorf("%s has index %d, %s had %d", now, got, old, index[old])
		}
	}
	// The address without no-dad went through duplicate detection and is not left tentative or failed.
	eventually(t, 10*time.Second, "the IPv6 address without no-dad leaves duplicate detection", func() bool {
		out := b.NS.IP("-6", "addr", "show", "dev", "e-trust")
		return strings.Contains(out, "2001:db8:11::1/64") && !strings.Contains(out, "tentative") && !strings.Contains(out, "dadfailed")
	})
	// The VLAN is over the renamed port.
	v := b.NS.LinkJSON("e-v10")
	if show(v["link"]) != "e-trunk" || show(jsonAt(v, "linkinfo", "info_data", "id")) != "10" {
		t.Errorf("e-v10 is not VLAN 10 over e-trunk: link %v, data %v", v["link"], jsonAt(v, "linkinfo", "info_data"))
	}
	if !hasAll("e-v10", "198.51.100.1/24", "2001:db8:12::1/64") {
		t.Errorf("the VLAN's addresses: %v", b.NS.Addrs("e-v10"))
	}
	// The bond has both renamed ports, and its addresses.
	for _, m := range []string{"e-srv-a", "e-srv-b"} {
		if l := b.NS.LinkJSON(m); show(l["master"]) != "bond0" || !adminUp(l) {
			t.Errorf("%s: master %v, flags %v", m, l["master"], l["flags"])
		}
	}
	if !hasAll("bond0", "203.0.113.1/24", "2001:db8:13::1/64") {
		t.Errorf("the bond's addresses: %v", b.NS.Addrs("bond0"))
	}
	// Control: the unrenamed port in the same commit.
	if !hasAll("eth6", "192.0.2.17/28", "2001:db8:14::1/64") {
		t.Errorf("the unrenamed port's addresses: %v", b.NS.Addrs("eth6"))
	}
	// A port renamed with addresses already on it, whose rows follow it in the same commit: they go
	// with the interface, and are found there, not made again (their valid lifetime keeps counting
	// from when they were made, so a remake would show). Then, as the control, an address added in a
	// commit of its own after the rename.
	x = b.Begin()
	x.Set("/interface/ethernet", ctrl, obj{"name": "e-mgmt"})
	x.Set("/ip/address", ctrlV4, obj{"interface": "e-mgmt"})
	x.Set("/ip/address", ctrlV6, obj{"interface": "e-mgmt"})
	r = x.Commit()
	for _, p := range r.Plan {
		if p.Subsystem == "addresses" && (p.Kind == "create" || p.Kind == "remove" || strings.Contains(p.Detail, "network")) {
			t.Errorf("an address the rename keeps is planned: %+v", p)
		}
	}
	if !hasAll("e-mgmt", "192.0.2.17/28", "2001:db8:14::1/64") || b.NS.Index("e-mgmt") != index["eth6"] || b.NS.Has("eth6") {
		t.Errorf("renamed with its addresses: %v", b.NS.Addrs("e-mgmt"))
	}
	x = b.Begin()
	x.Add("/ip/address", obj{"interface": "e-mgmt", "address": "198.51.100.129/25"})
	x.Add("/ipv6/address", obj{"interface": "e-mgmt", "address": "2001:db8:15::1/64", "no-dad": true})
	x.Commit()
	if !hasAll("e-mgmt", "192.0.2.17/28", "2001:db8:14::1/64", "198.51.100.129/25", "2001:db8:15::1/64") {
		t.Errorf("two commits: %v", b.NS.Addrs("e-mgmt"))
	}

	// From here every link event is watched: a link that goes down shows as one without UP.
	downs := watchDowns(t, b)
	// Control for A-4438: a commit that keeps the bond leaves its members alone.
	x = b.Begin()
	x.Add("/ip/address", obj{"interface": "e-mgmt", "address": "192.0.2.20/28"})
	x.Commit()
	if d := downs(); len(d) != 0 {
		t.Errorf("a commit that keeps the bond took links down: %v", d)
	}
	for _, n := range []string{"e-srv-a", "e-srv-b"} {
		if show(b.NS.LinkJSON(n)["master"]) != "bond0" {
			t.Errorf("a commit that keeps the bond moved %s", n)
		}
	}
	// A-4438: the bond removed. Its members stay up, under their rows' names, with no master.
	x = b.Begin()
	x.Del("/ip/address", bondV4)
	x.Del("/ip/address", bondV6)
	x.Del("/interface/bond", bond)
	r = x.Commit()
	t.Logf("bond removed: %s, rev %d", r.Status, r.Rev)
	if b.NS.Has("bond0") {
		t.Error("the bond is still there")
	}
	for _, m := range []string{"e-srv-a", "e-srv-b"} {
		l := b.NS.LinkJSON(m)
		if !adminUp(l) || l["master"] != nil {
			t.Errorf("%s after the bond went: flags %v, master %v", m, l["flags"], l["master"])
		}
		for _, a := range b.NS.Addrs(m) {
			if strings.HasPrefix(a, "203.0.113.") || strings.HasPrefix(a, "2001:db8:13:") {
				t.Errorf("%s has the bond's address %s", m, a)
			}
		}
	}
	// Nothing else went down. The members did, as the kernel closes a member a bond lets go of.
	d := downs()
	t.Logf("links seen down while the bond went: %v", d)
	for _, n := range []string{"e-trust", "e-trunk", "e-v10", "e-mgmt"} {
		if d[n] != 0 {
			t.Errorf("%s went down while the bond was removed", n)
		}
	}
	if !hasAll("e-trust", "192.0.2.1/28", "2001:db8:10::1/64", "2001:db8:11::1/64") || !hasAll("e-v10", "198.51.100.1/24", "2001:db8:12::1/64") {
		t.Errorf("addresses lost on the bond's removal: e-trust %v, e-v10 %v", b.NS.Addrs("e-trust"), b.NS.Addrs("e-v10"))
	}
	t.Logf("kernel after:\n%s\n%s", b.NS.IP("-br", "addr"), b.NS.IP("-br", "link"))
}

// A-4438 on ports that keep their names: a bond of three, one of them a disabled row, is removed in
// a commit that also puts addresses on a former member. The members whose rows are up come back up,
// the disabled one stays down, the new IPv4 and IPv6 addresses are on the port and the bond's are
// gone. Control: a commit that keeps the bond takes nothing down.
func TestBondRemovedLeavesItsMembersAsTheirRowsSay(t *testing.T) {
	b, _ := boxWithPorts(t)
	b.Start()
	x := b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "eth4"})
	x.Add("/interface/ethernet", obj{"default-name": "eth5"})
	x.Add("/interface/ethernet", obj{"default-name": "eth6", "disabled": true})
	x.Add("/interface/ethernet", obj{"default-name": "eth2"})
	bond := x.Add("/interface/bond", obj{"name": "bond0", "mode": "active-backup", "slaves": []string{"eth4", "eth5", "eth6"}, "miimon": "100ms"})
	v4 := x.Add("/ip/address", obj{"interface": "bond0", "address": "203.0.113.1/24"})
	v6 := x.Add("/ipv6/address", obj{"interface": "bond0", "address": "2001:db8:13::1/64", "no-dad": true})
	x.Add("/ip/address", obj{"interface": "eth2", "address": "192.0.2.49/28"})
	x.Add("/ipv6/address", obj{"interface": "eth2", "address": "2001:db8:17::1/64", "no-dad": true})
	x.Commit()
	for _, m := range []string{"eth4", "eth5", "eth6"} {
		if show(b.NS.LinkJSON(m)["master"]) != "bond0" {
			t.Fatalf("%s is not in the bond: %v", m, b.NS.LinkJSON(m))
		}
	}
	downs := watchDowns(t, b)
	x = b.Begin()
	x.Add("/ip/address", obj{"interface": "eth2", "address": "192.0.2.50/28"})
	x.Commit()
	if d := downs(); len(d) != 0 {
		t.Errorf("control: a commit that keeps the bond took links down: %v", d)
	}
	x = b.Begin()
	x.Del("/ip/address", v4)
	x.Del("/ip/address", v6)
	x.Del("/interface/bond", bond)
	x.Add("/ip/address", obj{"interface": "eth4", "address": "192.0.2.33/28"})
	x.Add("/ipv6/address", obj{"interface": "eth4", "address": "2001:db8:16::1/64", "no-dad": true})
	r := x.Commit()
	t.Logf("bond removed: %s, rev %d", r.Status, r.Rev)
	if b.NS.Has("bond0") {
		t.Error("the bond is still there")
	}
	for m, up := range map[string]bool{"eth4": true, "eth5": true, "eth6": false} {
		l := b.NS.LinkJSON(m)
		if adminUp(l) != up || l["master"] != nil {
			t.Errorf("%s after the bond went: flags %v, master %v, want up %v", m, l["flags"], l["master"], up)
		}
	}
	got := b.NS.Addrs("eth4")
	for _, w := range []string{"192.0.2.33/28", "2001:db8:16::1/64"} {
		if !slices.Contains(got, w) {
			t.Errorf("eth4 lacks %s: %v", w, got)
		}
	}
	for _, m := range []string{"eth4", "eth5", "eth6"} {
		for _, a := range b.NS.Addrs(m) {
			if strings.HasPrefix(a, "203.0.113.") || strings.HasPrefix(a, "2001:db8:13:") {
				t.Errorf("%s has the bond's address %s", m, a)
			}
		}
	}
	d := downs()
	t.Logf("links seen down while the bond went: %v", d)
	if d["eth2"] != 0 {
		t.Error("eth2, not in the bond, went down")
	}
	t.Logf("kernel after:\n%s", b.NS.IP("-br", "addr"))
}

// boxWithPorts is a box with five of the VM's NICs, named as a kernel names them on a box whose
// ports start at eth2 (eth2 to eth6), and each one's index. Real NICs, as an ethernet row only takes
// a physical port.
func boxWithPorts(t *testing.T) (*Box, map[string]int) {
	t.Helper()
	b := newBox(t, "fw")
	// Duplicate detection on in the box, so the address without no-dad goes through it.
	b.NS.Run("sysctl", "-qw", "net.ipv6.conf.all.accept_dad=1", "net.ipv6.conf.default.accept_dad=1")
	// Highest first, so no name moved in is still wanted by a port yet to come.
	ports := []string{"eth6", "eth5", "eth4", "eth3", "eth2"}
	for _, name := range ports {
		b.moveNIC("eth"+string(rune(name[3]-1)), name)
	}
	// Each goes back under its box name, so moveNIC's cleanup can send it home. The core stops first,
	// or it would rename it again.
	t.Cleanup(func() {
		b.Stop()
		for now, name := range map[string]string{"e-trust": "eth2", "e-trunk": "eth3", "e-srv-a": "eth4", "e-srv-b": "eth5", "e-mgmt": "eth6"} {
			if b.NS.Has(now) {
				exec.Command("ip", "netns", "exec", b.NS.Name, "ip", "link", "set", now, "nomaster").Run()
				exec.Command("ip", "netns", "exec", b.NS.Name, "ip", "link", "set", now, "down").Run()
				exec.Command("ip", "netns", "exec", b.NS.Name, "ip", "link", "set", now, "name", name).Run()
			}
		}
	})
	index := map[string]int{}
	for _, p := range ports {
		index[p] = b.NS.Index(p)
	}
	return b, index
}

// watchDowns watches every link event of the box from now on. Each call says which links went down
// since the last, by name: a link event without UP.
func watchDowns(t *testing.T, b *Box) func() map[string]int {
	t.Helper()
	mon := exec.Command("ip", "netns", "exec", b.NS.Name, "ip", "-o", "monitor", "link")
	events := &lockedBuf{}
	mon.Stdout = events
	if err := mon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mon.Process.Kill(); mon.Wait() })
	return func() map[string]int {
		time.Sleep(time.Second)
		out := map[string]int{}
		for _, l := range strings.Split(events.take(), "\n") {
			f := strings.Fields(l)
			if len(f) < 3 || !strings.HasPrefix(f[2], "<") {
				continue
			}
			name := strings.SplitN(strings.TrimSuffix(f[1], ":"), "@", 2)[0]
			if !strings.Contains(f[2], ",UP") && !strings.Contains(f[2], "<UP") {
				out[name]++
			}
		}
		return out
	}
}

// lockedBuf is a writer a running command and the test can share.
type lockedBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// take returns what was written since the last take.
func (l *lockedBuf) take() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.b.String()
	l.b.Reset()
	return s
}

func adminUp(l map[string]any) bool {
	fl, _ := l["flags"].([]any)
	for _, f := range fl {
		if f == "UP" {
			return true
		}
	}
	return false
}

func jsonAt(m map[string]any, keys ...string) any {
	var cur any = m
	for _, k := range keys {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}
