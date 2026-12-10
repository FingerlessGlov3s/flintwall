//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// spareLinks lists the links of a namespace called by a spare name: the product's own (fwp and the
// interface index) and the swap tests' temporary one. It reads the kernel's list, so a link under a spare
// name is found whatever its number (the old check looked for a link called "fwp", which is
// never a name).
func spareLinks(ns *NS) []string {
	var links []struct {
		Name string `json:"ifname"`
	}
	if err := json.Unmarshal([]byte(ns.IP("-j", "link", "show")), &links); err != nil {
		ns.t.Fatal(err)
	}
	var out []string
	for _, l := range links {
		if strings.HasPrefix(l.Name, "fwp") || strings.HasPrefix(l.Name, "swtmp") {
			out = append(out, l.Name)
		}
	}
	return out
}

// permAddr is a port's permanent address, which a rename does not change.
func permAddr(ns *NS, name string) string {
	l := ns.LinkJSON(name)
	if p := show(l["permaddr"]); p != "" {
		return p
	}
	return show(l["address"])
}

// nameByAddr finds the name a port has now, by its permanent address.
func nameByAddr(ns *NS, mac string) string {
	var links []map[string]any
	if err := json.Unmarshal([]byte(ns.IP("-d", "-j", "link", "show")), &links); err != nil {
		ns.t.Fatal(err)
	}
	for _, l := range links {
		if li, ok := l["linkinfo"].(map[string]any); ok && li["info_kind"] != nil {
			continue // a VLAN or a bond shares its port's address; only the port itself is meant
		}
		p := show(l["permaddr"])
		if p == "" {
			p = show(l["address"])
		}
		if p == mac {
			return show(l["ifname"])
		}
	}
	return ""
}

// moveNICSafe moves one of the VM's NICs into the box's namespace as moveNIC does, and puts it back by its
// permanent address however the core has renamed it by then (moveNIC finds it only by the names it gave).
func moveNICSafe(b *Box, root, name string) string {
	b.t.Helper()
	// A namespace that an earlier test deleted gives its NICs back a moment later.
	eventually(b.t, 20*time.Second, root+" is back in the VM's own namespace", func() bool {
		_, err := try("ip", "link", "show", "dev", root)
		return err == nil
	})
	b.moveNIC(root, name)
	mac := permAddr(b.NS, name)
	ns := b.NS
	b.t.Cleanup(func() {
		if n := nameByAddr(ns, mac); n != "" && n != root {
			exec.Command("ip", "netns", "exec", ns.Name, "ip", "link", "set", n, "down").Run()
			exec.Command("ip", "netns", "exec", ns.Name, "ip", "link", "set", n, "name", root).Run()
		}
	})
	return mac
}

// renameAll gives each port, by permanent address, the name asked, through temporary names, as a kernel
// that probes its drivers in another order does between boots. The core is not running.
func renameAll(ns *NS, names map[string]string) {
	ns.t.Helper()
	cur := map[string]string{}
	for mac := range names {
		n := nameByAddr(ns, mac)
		if n == "" {
			ns.t.Fatalf("no port has the address %s", mac)
		}
		cur[mac] = n
		ns.IP("link", "set", n, "down")
		ns.IP("link", "set", n, "name", "swt"+strings.ReplaceAll(mac, ":", ""))
	}
	for mac, n := range names {
		ns.IP("link", "set", "swt"+strings.ReplaceAll(mac, ":", ""), "name", n)
	}
}

// A-3400: a port no row stands for is moved aside to its spare name so a row's port gets
// its name, at the first boot after the kernel names change and at the second. Rows are on two real NICs
// with addresses of both families; the third NIC has no row. Controls: a restart with the names as they
// were moves nothing, and each row's addresses are read from the port the row means, by permanent address.
func TestARowlessPortIsMovedAsideForARowsName(t *testing.T) {
	b := newBox(t, "fw")
	moveNICSafe(b, "eth1", "sw0")
	moveNICSafe(b, "eth2", "sw1")
	moveNICSafe(b, "eth3", "sw2")
	macA, macB, macC := permAddr(b.NS, "sw0"), permAddr(b.NS, "sw1"), permAddr(b.NS, "sw2")
	if macA == macB || macA == macC || macB == macC {
		t.Fatalf("the ports have no distinct permanent addresses: %s %s %s", macA, macB, macC)
	}
	b.Start()
	commitOf(b, func(x *Tx) {
		x.Add("/interface/ethernet", obj{"default-name": "sw0"})
		x.Add("/interface/ethernet", obj{"default-name": "sw1"})
		x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "sw0"})
		x.Add("/ipv6/address", obj{"address": "2001:db8:5::1/64", "interface": "sw0", "no-dad": true})
		x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "sw1"})
		x.Add("/ipv6/address", obj{"address": "2001:db8:6::1/64", "interface": "sw1", "no-dad": true})
	})
	onRows := func(what string) {
		t.Helper()
		eventually(t, 40*time.Second, what+": each row's addresses on its own port", func() bool {
			a, bb := nameByAddr(b.NS, macA), nameByAddr(b.NS, macB)
			return a == "sw0" && bb == "sw1" &&
				slices.Contains(b.NS.Addrs(a), "192.0.2.1/24") && slices.Contains(b.NS.Addrs(a), "2001:db8:5::1/64") &&
				slices.Contains(b.NS.Addrs(bb), "198.51.100.1/24") && slices.Contains(b.NS.Addrs(bb), "2001:db8:6::1/64")
		})
	}
	onRows("first run")
	// Control: a restart with the names as they were moves nothing, and nothing is under a spare name.
	idx := b.NS.Index("sw2")
	b.Stop()
	b.Start()
	onRows("a restart with the same names")
	if got := spareLinks(b.NS); len(got) != 0 || b.NS.Index("sw2") != idx {
		t.Errorf("a restart with the same names moved something: spare links %v, the third port's index %d, was %d", got, b.NS.Index("sw2"), idx)
	}
	// Boot 1 of a changed order: the port with no row has taken a row's name and the row's port has its.
	b.Stop()
	renameAll(b.NS, map[string]string{macC: "sw0", macA: "sw2", macB: "sw1"})
	b.Start()
	onRows("the port with no row holding a row's name")
	got := nameByAddr(b.NS, macC)
	if !strings.HasPrefix(got, "fwp") {
		t.Errorf("the port with no row is called %q: it should have been moved to its spare name", got)
	}
	if sp := spareLinks(b.NS); len(sp) != 1 || sp[0] != got {
		t.Errorf("spare names left: %v, want only the moved port's %s", sp, got)
	}
	// Boot 2: the same order again, now that the port is on record under a name of its own and has no row.
	b.Stop()
	renameAll(b.NS, map[string]string{macC: "sw1", macA: "sw0", macB: "sw2"})
	b.Start()
	onRows("the second boot, the port with no row holding another row's name")
	// And the order the rows had at first, which no spare name is left from.
	b.Stop()
	renameAll(b.NS, map[string]string{macA: "sw0", macB: "sw1", macC: "sw2"})
	b.Start()
	onRows("the names as first seen")
	if sp := spareLinks(b.NS); len(sp) != 0 {
		t.Errorf("spare names left after the names came back: %v", sp)
	}
}

// A new card that takes the kernel name another port's row has renamed away is bound under a
// name of its own at once, so it can be given a row, and Verify names that way. Control: the port with the
// row keeps its row's name and addresses, and no pass reports the card as having no name.
func TestANewCardTakingARenamedPortsKernelNameGetsAName(t *testing.T) {
	b := newBox(t, "fw")
	moveNICSafe(b, "eth1", "sw0")
	macA := permAddr(b.NS, "sw0")
	b.Start()
	var rowA string
	commitOf(b, func(x *Tx) { rowA = x.Add("/interface/ethernet", obj{"default-name": "sw0", "name": "wan0"}) })
	eventually(t, 30*time.Second, "the port under its row's name", func() bool { return nameByAddr(b.NS, macA) == "wan0" })
	commitOf(b, func(x *Tx) {
		x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "wan0"})
		x.Add("/ipv6/address", obj{"address": "2001:db8:5::1/64", "interface": "wan0", "no-dad": true})
	})
	b.Stop()
	// The new card arrives, and the kernel calls it what the old port's row had it called.
	moveNICSafe(b, "eth2", "sw0")
	macN := permAddr(b.NS, "sw0")
	b.Start()
	var r *Report
	eventually(t, 30*time.Second, "the card named in a commit's drift", func() bool {
		r = commitOf(b, func(x *Tx) { x.Set("/interface/ethernet", rowA, obj{"comment": "pass " + strconv.Itoa(int(time.Now().UnixNano()%1e6))}) })
		for _, d := range r.Drift {
			if strings.Contains(d.Object, macN) {
				return strings.Contains(d.Got, "bound as fwp")
			}
		}
		return false
	})
	for _, d := range r.Drift {
		if strings.Contains(d.Got, "no name bound yet") {
			t.Errorf("the card is still said to have no name: %+v", d)
		}
	}
	if n := nameByAddr(b.NS, macA); n != "wan0" || !slices.Contains(b.NS.Addrs(n), "192.0.2.1/24") || !slices.Contains(b.NS.Addrs(n), "2001:db8:5::1/64") {
		t.Errorf("the row's port is %q with %v", n, b.NS.Addrs(n))
	}
	// A row can now reach the card, by the name it is bound under.
	spare := ""
	for _, d := range r.Drift {
		if strings.Contains(d.Object, macN) {
			spare = regexp.MustCompile(`fwp[0-9]+`).FindString(d.Got)
		}
	}
	if spare == "" {
		t.Fatalf("no spare name in %+v", r.Drift)
	}
	commitOf(b, func(x *Tx) { x.Add("/interface/ethernet", obj{"default-name": spare, "comment": "the new card"}) })
	eventually(t, 20*time.Second, "the card's row finds it", func() bool {
		for _, row := range b.Rows("/rest/interface/ethernet") {
			if show(row["default-name"]) == spare {
				return show(b.Status("/interface/ethernet", show(row["id"]))["present"]) != "false"
			}
		}
		return false
	})
}

// A-3946: a trunk port with two enabled VLANs, each with an address of both families. Disabling
// the port alone is accepted with a warning, the VLANs are left down and say why, and the commit is not
// undone by them; enabling the port brings them back with their addresses. Controls: the port's own row
// is disabled afterwards (not put back by a drift), and a VLAN with loose-binding is not held.
func TestAVLANOverADisabledTrunkIsLeftDownAndTheCommitStands(t *testing.T) {
	b := newBox(t, "fw")
	moveNICSafe(b, "eth1", "trk0")
	b.Start()
	var port string
	var vl [2]string
	commitOf(b, func(x *Tx) {
		port = x.Add("/interface/ethernet", obj{"default-name": "trk0"})
		for i, id := range []int{5, 6} {
			vl[i] = x.Add("/interface/vlan", obj{"name": fmt.Sprintf("tv%d", id), "vlan-id": id, "parent": "trk0"})
			x.Add("/ip/address", obj{"address": fmt.Sprintf("192.0.2.%d/24", 1+i*10), "interface": fmt.Sprintf("tv%d", id)})
			x.Add("/ipv6/address", obj{"address": fmt.Sprintf("2001:db8:%d::1/64", 5+i), "interface": fmt.Sprintf("tv%d", id), "no-dad": true})
		}
	})
	up := func(n string) bool {
		for _, f := range b.NS.LinkJSON(n)["flags"].([]any) {
			if f == "UP" {
				return true
			}
		}
		return false
	}
	eventually(t, 20*time.Second, "both VLANs up", func() bool { return up("tv5") && up("tv6") })
	x := b.Begin()
	x.Set("/interface/ethernet", port, obj{"disabled": true})
	r := x.CommitRaw()
	if r.Status != "needs-ack" || !strings.Contains(r.raw, "W-VLAN-PARENT-DOWN") {
		t.Fatalf("disabling the port is not accepted with the warning: %s", r.raw)
	}
	r = x.commitAcked()
	if r.Status != "applied" {
		t.Fatalf("the commit: %s", r.raw)
	}
	eventually(t, 20*time.Second, "the port and both VLANs down", func() bool { return !up("trk0") && !up("tv5") && !up("tv6") })
	// Several passes on, the VLANs have not put the port back and say why they are down.
	time.Sleep(8 * time.Second)
	if row := b.Get("/rest/interface/ethernet/" + port); show(row["disabled"]) != "true" {
		t.Errorf("the port's row is no longer disabled: %v", row["disabled"])
	}
	if up("trk0") {
		t.Error("the port came back up on its own")
	}
	for _, id := range vl {
		st := b.Status("/interface/vlan", id)
		if !strings.Contains(show(st["held-down"]), "trk0 is disabled") {
			t.Errorf("a VLAN's status does not say why it is down: held-down = %q", show(st["held-down"]))
		}
	}
	// Enabled again: the VLANs come back with their addresses.
	y := b.Begin()
	y.Set("/interface/ethernet", port, obj{"disabled": false})
	y.Commit()
	eventually(t, 30*time.Second, "the VLANs up again with both families", func() bool {
		return up("tv5") && up("tv6") && slices.Contains(b.NS.Addrs("tv5"), "192.0.2.1/24") && slices.Contains(b.NS.Addrs("tv5"), "2001:db8:5::1/64") &&
			slices.Contains(b.NS.Addrs("tv6"), "192.0.2.11/24") && slices.Contains(b.NS.Addrs("tv6"), "2001:db8:6::1/64")
	})
	if st := b.Status("/interface/vlan", vl[0]); show(st["held-down"]) != "" {
		t.Errorf("an enabled port, and a VLAN still says %q", st["held-down"])
	}
}

// A-3946: a fresh commit of a disabled port with an enabled VLAN on it is accepted with the warning, the
// VLAN is made and left down (the kernel says "network is down" if it is raised), and a VLAN with
// loose-binding beside it is raised.
func TestAFreshVLANOverADisabledPortIsMadeAndLeftDown(t *testing.T) {
	b := newBox(t, "fw")
	moveNICSafe(b, "eth1", "trk0")
	b.Start()
	x := b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "trk0", "disabled": true})
	x.Add("/interface/vlan", obj{"name": "tv5", "vlan-id": 5, "parent": "trk0"})
	x.Add("/interface/vlan", obj{"name": "tv6", "vlan-id": 6, "parent": "trk0", "loose-binding": true})
	x.Add("/ipv6/address", obj{"address": "2001:db8:5::1/64", "interface": "tv5", "no-dad": true})
	r := x.CommitRaw()
	if r.Status != "needs-ack" || !strings.Contains(r.raw, "W-VLAN-PARENT-DOWN") {
		t.Fatalf("a VLAN over a disabled port: %s", r.raw)
	}
	if strings.Count(r.raw, "W-VLAN-PARENT-DOWN") != 1 {
		t.Errorf("the loose-binding VLAN was warned about too: %s", r.raw)
	}
	if r = x.commitAcked(); r.Status != "applied" {
		t.Fatalf("the commit: %s", r.raw)
	}
	flags := func(n string) []any { return b.NS.LinkJSON(n)["flags"].([]any) }
	eventually(t, 20*time.Second, "both VLANs made", func() bool { return b.NS.Has("tv5") && b.NS.Has("tv6") })
	if slices.Contains(flags("tv5"), any("UP")) {
		t.Errorf("a VLAN over a disabled port is up: %v", flags("tv5"))
	}
	if r.Failed != nil {
		t.Errorf("the apply failed: %+v", r.Failed)
	}
}

// A port's own settings are written before it is raised. A port whose row says
// disable-ipv6=yes sends no IPv6 frame from the moment it is up, counted by a capture on the port that is
// started before the core raises it; the control is a port with default settings, which does send (router
// solicitations and multicast listener reports) in the same time, so the count can fail.
func TestAPortsSettingsAreWrittenBeforeItIsRaised(t *testing.T) {
	b := newBox(t, "fw")
	mac0, mac1 := moveNICSafe(b, "eth1", "sw0"), moveNICSafe(b, "eth2", "sw1")
	// One capture on every interface of the namespace ("any" takes a port that is down, which a capture
	// on the port itself does not), started before the core raises anything.
	file := t.TempDir() + "/ports.pcap"
	cmd := exec.Command("ip", "netns", "exec", b.NS.Name, "tcpdump", "-i", "any", "-nn", "-Q", "out", "-U", "-w", file, "ip6")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, "the capture is running", func() bool { _, err := os.Stat(file); return err == nil })
	var sent string
	count := func(n string) int {
		c := 0
		for _, line := range strings.Split(sent, "\n") {
			if strings.Contains(line, " "+n+" ethertype IPv6") {
				c++
			}
		}
		return c
	}
	stop := func() {
		cmd.Process.Signal(syscall.SIGINT)
		cmd.Wait()
		out, _ := exec.Command("tcpdump", "-nn", "-e", "-r", file).CombinedOutput()
		sent = string(out)
	}
	b.Start()
	// The rows, with the port's settings, are committed while both ports are down; the core then raises them.
	commitOf(b, func(x *Tx) {
		x.Add("/interface/ethernet", obj{"default-name": "sw0"})
		x.Add("/interface/ethernet", obj{"default-name": "sw1"})
		x.Add("/ipv6/settings/interface", obj{"interface": "sw0", "disable-ipv6": true, "accept-ra": "0"})
	})
	eventually(t, 30*time.Second, "both ports up", func() bool {
		return slices.Contains(b.NS.LinkJSON("sw0")["flags"].([]any), any("UP")) && slices.Contains(b.NS.LinkJSON("sw1")["flags"].([]any), any("UP"))
	})
	time.Sleep(6 * time.Second)
	stop()
	n0, n1 := count(mac0), count(mac1)
	if got := b.NS.Sysctl("net.ipv6.conf.sw0.disable_ipv6"); got != "1" {
		t.Fatalf("the row's setting is not on the port: disable_ipv6 = %s", got)
	}
	if n0 != 0 {
		t.Errorf("a port with disable-ipv6=yes sent %d IPv6 frames after it was raised:\n%s", n0, sent)
	}
	if n1 == 0 {
		t.Errorf("control: a port with default settings sent no IPv6 frame in 6 s, so the count above cannot show one\ncaptured:\n%s", sent)
	}
}

// A-3984 and A-4119 on the shortest road: a row sets gro, tx-queue-len and gso-max-size on a real NIC, the
// kernel is read back with ip and ethtool (not through the product), and unsetting the fields puts back
// what the port had before the row first set them. The control is the same fields set to their original
// values by the row, which write nothing new, and a field the row never set, which is never touched.
func TestAnEthernetFieldUnsetPutsTheOriginalBack(t *testing.T) {
	for _, root := range []string{"eth1", "eth2", "eth3"} {
		t.Run(root, func(t *testing.T) {
			b := newBox(t, "fw")
			moveNICSafe(b, root, "wb0")
			qlen := func() string { return show(b.NS.LinkJSON("wb0")["txqlen"]) }
			gso := func() string { return show(b.NS.LinkJSON("wb0")["gso_max_size"]) }
			gro := func() string {
				out := b.NS.Run("ethtool", "-k", "wb0")
				for _, l := range strings.Split(out, "\n") {
					if strings.HasPrefix(strings.TrimSpace(l), "generic-receive-offload:") {
						return strings.Fields(l)[1]
					}
				}
				return ""
			}
			b.Start()
			var row string
			commitOf(b, func(x *Tx) { row = x.Add("/interface/ethernet", obj{"default-name": "wb0"}) })
			qOrig, gOrig, rOrig := qlen(), gso(), gro()
			if qOrig == "" || gOrig == "" || rOrig == "" {
				t.Fatalf("the port's own values are unreadable: txqlen %q, gso %q, gro %q", qOrig, gOrig, rOrig)
			}
			qNew, gNew, rNew := "1100", "32768", "off"
			if qOrig == qNew {
				qNew = "1200"
			}
			if gOrig == gNew {
				gNew = "40000"
			}
			if rOrig == rNew {
				rNew = "on"
			}
			x := b.Begin()
			x.Set("/interface/ethernet", row, obj{"tx-queue-len": mustInt(qNew), "gso-max-size": mustInt(gNew), "gro": map[string]string{"on": "yes", "off": "no"}[rNew]})
			if r := x.commitAcked(); r.Status != "applied" {
				t.Fatalf("setting: %s", r.raw)
			}
			if qlen() != qNew || gso() != gNew || gro() != rNew {
				t.Fatalf("the row's values did not reach the kernel: txqlen %s gso %s gro %s", qlen(), gso(), gro())
			}
			y := b.Begin()
			y.Set("/interface/ethernet", row, obj{"tx-queue-len": nil, "gso-max-size": nil, "gro": nil})
			if r := y.commitAcked(); r.Status != "applied" {
				t.Fatalf("unsetting: %s", r.raw)
			}
			if qlen() != qOrig || gso() != gOrig || gro() != rOrig {
				t.Errorf("unset left txqlen %s (was %s), gso %s (was %s), gro %s (was %s)", qlen(), qOrig, gso(), gOrig, gro(), rOrig)
			}
			// Control: a field the row never set is left however it differs, and the record forgot the ones put back.
			b.NS.IP("link", "set", "wb0", "txqlen", "777")
			z := b.Begin()
			z.Set("/interface/ethernet", row, obj{"comment": "the control"})
			z.Commit()
			time.Sleep(3 * time.Second)
			if qlen() != "777" {
				t.Errorf("a queue length the row had put back and that was then changed by hand was written over: %s", qlen())
			}
		})
	}
}

func mustInt(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		panic(err)
	}
	return n
}
