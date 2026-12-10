//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/ti-mo/conntrack"
)

// alarmsOf reads the alarms whose kind starts with a prefix, as kind and detail.
func alarmsOf(b *Box, prefix string) map[string]string {
	b.t.Helper()
	code, data := b.do("GET", "/rest/alarm", "", nil)
	if code != 200 {
		b.t.Fatalf("alarm: %d %s", code, data)
	}
	var list []struct {
		Kind   string `json:"kind"`
		Detail string `json:"detail"`
	}
	var wrapped struct {
		Alarms []struct {
			Kind   string `json:"kind"`
			Detail string `json:"detail"`
		} `json:"alarms"`
	}
	out := map[string]string{}
	if json.Unmarshal(data, &wrapped) == nil && wrapped.Alarms != nil {
		for _, a := range wrapped.Alarms {
			if strings.HasPrefix(a.Kind, prefix) {
				out[a.Kind] = a.Detail
			}
		}
		return out
	}
	if err := json.Unmarshal(data, &list); err != nil {
		b.t.Fatalf("alarm: %v: %s", err, data)
	}
	for _, a := range list {
		if strings.HasPrefix(a.Kind, prefix) {
			out[a.Kind] = a.Detail
		}
	}
	return out
}

// addrFlags reads one IPv6 address's flags from the kernel with ip, or nil when it is not there.
func addrFlags(n *NS, dev, addr string) []string {
	var out []struct {
		AddrInfo []struct {
			Local      string `json:"local"`
			DadFailed  bool   `json:"dadfailed"`
			Tentative  bool   `json:"tentative"`
			Deprecated bool   `json:"deprecated"`
		} `json:"addr_info"`
	}
	text, err := n.Try("ip", "-6", "-j", "addr", "show", "dev", dev)
	if err != nil || json.Unmarshal([]byte(text), &out) != nil {
		return nil
	}
	for _, l := range out {
		for _, a := range l.AddrInfo {
			if a.Local == addr {
				out := []string{"present"}
				if a.DadFailed {
					out = append(out, "dadfailed")
				}
				if a.Tentative {
					out = append(out, "tentative")
				}
				return out
			}
		}
	}
	return nil
}

func addrHas(flags []string, f string) bool {
	for _, x := range flags {
		if x == f {
			return true
		}
	}
	return false
}

// T-LINK-1: an address another host already has is marked dadfailed by the kernel; the
// daemon says so with an alarm and takes it out and puts it back about once a minute while the config
// still wants it, so it comes up once the other host is gone. This is IPv6 only: IPv4 has no
// duplicate address detection of this kind (ARP probing is the host's own, and the kernel keeps no
// dadfailed state for it), so the IPv4 side is a control that a duplicate IPv4 address raises no
// such alarm. The positive controls: a second address nobody else has passes detection with no
// alarm, and after the other host leaves, the replaced address carries traffic.
func TestDuplicateAddressIsSaidAndRetried(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "d0", peer, "d1")
	const dup, uniq, peerOwn = "2001:db8:dad::5", "2001:db8:dad::6", "2001:db8:dad::9"
	peer.IP("-6", "addr", "add", dup+"/64", "dev", "d1", "nodad")
	peer.IP("-6", "addr", "add", peerOwn+"/64", "dev", "d1", "nodad")
	// The same on IPv4: the peer has the address the box is given.
	peer.IP("addr", "add", "192.0.2.5/24", "dev", "d1")
	b.Start()
	x := b.Begin()
	x.Add("/ipv6/settings/interface", obj{"interface": "d0", "accept-dad": "1"})
	x.Add("/ip/address", obj{"address": dup + "/64", "interface": "d0"})
	x.Add("/ip/address", obj{"address": uniq + "/64", "interface": "d0"})
	x.Add("/ip/address", obj{"address": "192.0.2.5/24", "interface": "d0"})
	x.Commit()
	if got := b.NS.Sysctl("net.ipv6.conf.d0.accept_dad"); got != "1" {
		t.Fatalf("accept_dad is %s: detection is not on, so a duplicate can't be found", got)
	}
	// The kernel finds the duplicate (read from ip, not from the daemon), and not the unique one.
	eventually(t, 15*time.Second, "the kernel to mark the duplicate dadfailed", func() bool { return addrHas(addrFlags(b.NS, "d0", dup), "dadfailed") })
	eventually(t, 15*time.Second, "the unique address to finish detection", func() bool {
		f := addrFlags(b.NS, "d0", uniq)
		return len(f) > 0 && !addrHas(f, "tentative")
	})
	if f := addrFlags(b.NS, "d0", uniq); addrHas(f, "dadfailed") {
		t.Errorf("the control, a unique address, is dadfailed: %v", f)
	}
	// Said: an alarm for the duplicate, naming it, and none for the unique address or the IPv4 one.
	var alarm string
	eventually(t, 30*time.Second, "the dad-failed alarm", func() bool {
		for k, d := range alarmsOf(b, "dad-failed:") {
			if strings.Contains(k, dup) {
				alarm = d
				return true
			}
		}
		return false
	})
	t.Logf("alarm: %s", alarm)
	if !strings.Contains(alarm, dup) || !strings.Contains(alarm, "d0") {
		t.Errorf("the alarm doesn't name the address and the interface: %q", alarm)
	}
	for k := range alarmsOf(b, "dad-failed:") {
		if strings.Contains(k, uniq) || strings.Contains(k, "192.0.2.5") {
			t.Errorf("an alarm for an address that did not fail: %s", k)
		}
	}
	if f := addrFlags(b.NS, "d0", dup); !addrHas(f, "dadfailed") {
		t.Fatalf("the duplicate is not dadfailed any more before the other host left: %v", f)
	}
	// The other host goes. The daemon takes the address out and puts it back, which the kernel
	// reports as a new address that passes detection. It takes up to the retry interval and a pass.
	peer.IP("-6", "addr", "del", dup+"/64", "dev", "d1")
	start := time.Now()
	eventually(t, 150*time.Second, "the duplicate to be replaced and pass detection", func() bool {
		f := addrFlags(b.NS, "d0", dup)
		return len(f) > 0 && !addrHas(f, "dadfailed") && !addrHas(f, "tentative")
	})
	t.Logf("T-LINK-1: replaced %s after the other host left", time.Since(start).Round(time.Second))
	eventually(t, 10*time.Second, "the alarm to clear", func() bool {
		for k := range alarmsOf(b, "dad-failed:") {
			if strings.Contains(k, dup) {
				return false
			}
		}
		return true
	})
	// It works: the box pings the peer from the replaced address.
	if out, err := b.NS.Try("ping", "-6", "-c", "2", "-W", "2", "-I", dup, peerOwn); err != nil {
		t.Errorf("the replaced address can't reach the peer: %v\n%s", err, out)
	}
	// IPv4 has no such state: the duplicate there is not dadfailed, as the control for the family.
	if flags := b.NS.Run("ip", "-4", "-o", "addr", "show", "dev", "d0"); strings.Contains(flags, "dadfailed") {
		t.Errorf("IPv4 shows dadfailed: %s", flags)
	}
}

// T-LINK-2: a global setting the kernel has no file for is skipped by the writer, the commit
// succeeds, and an alarm says which key is missing for as long as it stays true. A namespace other
// than the first has no neighbour table defaults, so asking for them there is the case, on each
// family. The controls: a global setting whose file does exist (tcp-syncookies) is written and not
// named, the alarm is not there before and goes when the settings go back to the kernel's.
func TestMissingGlobalSettingIsSaid(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	if got := alarmsOf(b, "sysctl-missing"); len(got) != 0 {
		t.Fatalf("an alarm before anything was asked for: %v", got)
	}
	for _, p := range []string{"net.ipv4.neigh.default.gc_thresh1", "net.ipv6.neigh.default.gc_thresh1"} {
		if _, err := b.NS.Try("sysctl", "-n", p); err == nil {
			t.Fatalf("%s exists in this namespace, so it can't be the missing key", p)
		}
	}
	if _, err := b.NS.Try("sysctl", "-n", "net.ipv4.tcp_syncookies"); err != nil {
		t.Fatalf("the control key doesn't exist either: %v", err)
	}
	x := b.Begin()
	x.Set("/ip/settings", "", obj{"neighbor-gc-thresh1": 100, "ipv6-neighbor-gc-thresh1": 100, "tcp-syncookies": "force"})
	r := x.Commit()
	t.Logf("commit: %s", r.Status)
	var detail string
	eventually(t, 20*time.Second, "the sysctl-missing alarm", func() bool {
		d, ok := alarmsOf(b, "sysctl-missing")["sysctl-missing"]
		detail = d
		return ok
	})
	t.Logf("alarm: %s", detail)
	for _, want := range []string{"ipv4/neigh/default/gc_thresh1", "ipv6/neigh/default/gc_thresh1"} {
		if !strings.Contains(detail, want) {
			t.Errorf("the alarm doesn't name %s: %q", want, detail)
		}
	}
	if strings.Contains(detail, "tcp_syncookies") {
		t.Errorf("the alarm names a key the kernel has: %q", detail)
	}
	if got := b.NS.Sysctl("net.ipv4.tcp_syncookies"); got != "2" {
		t.Errorf("the control key was not written: tcp_syncookies is %s", got)
	}
	y := b.Begin()
	y.Set("/ip/settings", "", obj{"neighbor-gc-thresh1": nil, "ipv6-neighbor-gc-thresh1": nil})
	y.Commit()
	eventually(t, 20*time.Second, "the alarm to go once the settings are back at the kernel's", func() bool {
		return len(alarmsOf(b, "sysctl-missing")) == 0
	})
}

// T-LINK-3: the flush on withdraw asks the kernel for source-NATed entries only, and the
// kernel really leaves the others out (kernel 5.15 and later; an older one ignores the filter and the
// flush still checks each entry, which hides it). A gateway really translates: pings from a client to
// one server address are source-NATed, to another are destination-NATed, and the gateway's own pings are
// not translated, on each family. Read three ways with the daemon's own library: the filter for source
// NAT returns exactly the source-NATed entries and none of the others, the filter for destination NAT
// returns exactly those (so the filter discriminates), and an unfiltered dump returns all of them (the
// control: the entries it must leave out are there).
func TestKernelFiltersNATStatus(t *testing.T) {
	gw, cl, sv := newNS(t, "gw"), newNS(t, "cl"), newNS(t, "sv")
	veth(t, gw, "g0", cl, "c0")
	veth(t, gw, "g1", sv, "s0")
	gw.Run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
	gw.IP("addr", "add", "10.9.0.1/24", "dev", "g0")
	gw.IP("-6", "addr", "add", "fd00:9::1/64", "dev", "g0", "nodad")
	gw.IP("addr", "add", "203.0.113.1/24", "dev", "g1")
	gw.IP("-6", "addr", "add", "2001:db8:ffff::1/64", "dev", "g1", "nodad")
	cl.IP("addr", "add", "10.9.0.2/24", "dev", "c0")
	cl.IP("-6", "addr", "add", "fd00:9::2/64", "dev", "c0", "nodad")
	cl.IP("route", "add", "default", "via", "10.9.0.1")
	cl.IP("-6", "route", "add", "default", "via", "fd00:9::1")
	for _, last := range []string{"2", "3", "4"} {
		sv.IP("addr", "add", "203.0.113."+last+"/24", "dev", "s0")
		sv.IP("-6", "addr", "add", "2001:db8:ffff::"+last+"/64", "dev", "s0", "nodad")
	}
	sv.IP("route", "add", "default", "via", "203.0.113.1")
	sv.IP("-6", "route", "add", "default", "via", "2001:db8:ffff::1")
	rules := `
table ip nat4 {
  chain pre { type nat hook prerouting priority -100; ip daddr 203.0.113.99 dnat to 203.0.113.3; }
  chain post { type nat hook postrouting priority 100; iifname "g0" ip daddr 203.0.113.2 masquerade; }
}
table ip6 nat6 {
  chain pre { type nat hook prerouting priority -100; ip6 daddr 2001:db8:ffff::99 dnat to 2001:db8:ffff::3; }
  chain post { type nat hook postrouting priority 100; iifname "g0" ip6 daddr 2001:db8:ffff::2 masquerade; }
}
`
	file := filepath.Join(t.TempDir(), "nat.nft")
	os.WriteFile(file, []byte(rules), 0o600)
	gw.Run("nft", "-f", file)
	// The pings that make the entries: three to each address, so three entries each.
	for _, c := range []struct {
		from       *NS
		v6         bool
		addr       string
		wantFromGW bool
	}{
		{cl, false, "203.0.113.2", false}, {cl, true, "2001:db8:ffff::2", false}, // source-NATed
		{cl, false, "203.0.113.99", false}, {cl, true, "2001:db8:ffff::99", false}, // destination-NATed
		{gw, false, "203.0.113.4", true}, {gw, true, "2001:db8:ffff::4", true}, // not translated
	} {
		for i := 0; i < 3; i++ {
			args := []string{"-c", "1", "-W", "2", "-q", c.addr}
			if c.v6 {
				args = append([]string{"-6"}, args...)
			}
			if out, err := c.from.Try("ping", args...); err != nil {
				t.Fatalf("ping %s: %v: %s", c.addr, err, out)
			}
		}
	}
	file2, err := os.Open("/run/netns/" + gw.Name)
	if err != nil {
		t.Fatal(err)
	}
	defer file2.Close()
	c, err := conntrack.Dial(&netlink.Config{NetNS: int(file2.Fd())})
	if err != nil {
		t.Fatalf("conntrack in the namespace: %v", err)
	}
	defer c.Close()
	kind := func(fl conntrack.Flow) string {
		switch {
		case fl.Status.SrcNAT():
			return "snat"
		case fl.Status.DstNAT():
			return "dnat"
		}
		return "plain"
	}
	tally := func(flows []conntrack.Flow) (m map[string]int, v6 map[string]int) {
		m, v6 = map[string]int{}, map[string]int{}
		for _, fl := range flows {
			m[kind(fl)]++
			if fl.TupleOrig.IP.SourceAddress.Is6() {
				v6[kind(fl)]++
			}
		}
		return
	}
	all, err := c.Dump(nil)
	if err != nil {
		t.Fatal(err)
	}
	if m, v6 := tally(all); m["snat"] != 6 || m["dnat"] != 6 || m["plain"] != 6 || v6["snat"] != 3 || v6["dnat"] != 3 || v6["plain"] != 3 {
		t.Fatalf("the unfiltered dump holds %v (IPv6 %v), not 6 of each kind, 3 of them IPv6: the table is not what the test made", m, v6)
	}
	src, err := c.DumpFilter(conntrack.NewFilter().Status(conntrack.StatusSrcNAT), nil)
	if err != nil {
		t.Fatalf("filtered dump: %v", err)
	}
	if m, v6 := tally(src); m["snat"] != 6 || m["dnat"] != 0 || m["plain"] != 0 || v6["snat"] != 3 {
		t.Errorf("the source NAT filter returned %v (IPv6 %v); want 6 source-NATed, 3 of them IPv6, and nothing else: the kernel did not filter", m, v6)
	}
	dst, err := c.DumpFilter(conntrack.NewFilter().Status(conntrack.StatusDstNAT), nil)
	if err != nil {
		t.Fatalf("filtered dump: %v", err)
	}
	if m, v6 := tally(dst); m["dnat"] != 6 || m["snat"] != 0 || m["plain"] != 0 || v6["dnat"] != 3 {
		t.Errorf("the destination NAT filter returned %v (IPv6 %v); want 6 destination-NATed, 3 of them IPv6, and nothing else", m, v6)
	}
}

// portState is what a release of an Ethernet port puts back, read with the tools a person would use
// and not with the daemon's own reading.
type portState struct {
	up, noarp              bool
	txqlen, gsoMax, groMax float64
	tso, gso, gro          string
	pause                  string
	autoneg, speed, duplex string
	mtu                    float64
	mac                    string
}

func readPort(n *NS, name string) portState {
	n.t.Helper()
	j := n.LinkJSON(name)
	flagList, _ := j["flags"].([]any)
	have := func(f string) bool {
		for _, x := range flagList {
			if x == f {
				return true
			}
		}
		return false
	}
	p := portState{
		up:     have("UP"),
		noarp:  have("NOARP"),
		txqlen: j["txqlen"].(float64),
		mtu:    j["mtu"].(float64),
		mac:    fmt.Sprint(j["address"]),
	}
	p.gsoMax, _ = j["gso_max_size"].(float64)
	p.groMax, _ = j["gro_max_size"].(float64)
	feat := n.Run("ethtool", "-k", name)
	get := func(key string) string {
		m := regexp.MustCompile(`(?m)^` + key + `: (\w+)`).FindStringSubmatch(feat)
		if m == nil {
			return "?"
		}
		return m[1]
	}
	p.tso, p.gso, p.gro = get("tcp-segmentation-offload"), get("generic-segmentation-offload"), get("generic-receive-offload")
	// The configured flow control: the "RX negotiated" and "TX negotiated" lines are what the link has
	// agreed with its partner so far, which is empty or "off" for a moment after auto-negotiation
	// restarts, so they are no part of what a release puts back (the netrun of 2026-11-17: 2 failures in
	// 13 on exactly those lines).
	p.pause = regexp.MustCompile(`(?m)^[RT]X negotiated:.*\n?`).ReplaceAllString(n.Run("ethtool", "-a", name), "")
	main := n.Run("ethtool", name)
	grab := func(key string) string {
		m := regexp.MustCompile(`(?m)^\s*` + key + `:\s*(.+)$`).FindStringSubmatch(main)
		if m == nil {
			return ""
		}
		return strings.TrimSpace(m[1])
	}
	p.autoneg, p.speed, p.duplex = grab("Auto-negotiation"), grab("Speed"), grab("Duplex")
	return p
}

// T-LINK-4: removing an Ethernet row puts the port back as the row found it, in what
// the row set that a name, MTU and address don't cover: the ARP flag, queue length, segmentation
// sizes, offloads, flow control, forced speed and duplex, and the admin state. The baseline is read
// before the row exists, every setting is read changed while it does (the positive control: the row
// really changed each one), and after it goes each is read equal to the baseline again. A port has
// no IP family of its own, so this is not repeated per family, and it says so.
func TestReleasedPortGoesBackToItsBaseline(t *testing.T) {
	b := newBox(t, "fw")
	b.moveNIC("eth3", "ep0")
	// The settings belong to the device, not the namespace, so a run that was cut short (or a broken
	// release) leaves them on the VM's NIC: put the driver's usual ones back when this ends.
	ns := b.NS
	t.Cleanup(func() {
		ns.Try("ip", "link", "set", "ep0", "arp", "on", "txqueuelen", "1000", "gso_max_size", "65536", "gro_max_size", "65536")
		ns.Try("ethtool", "-K", "ep0", "tso", "yes", "gso", "yes", "gro", "yes")
		ns.Try("ethtool", "-s", "ep0", "autoneg", "on")
		ns.Try("ethtool", "-A", "ep0", "autoneg", "on", "rx", "on", "tx", "on")
	})
	b.Start()
	if drv := b.NS.Run("ethtool", "-i", "ep0"); !strings.Contains(drv, "e1000") {
		t.Fatalf("this NIC isn't an e1000 family one: %s", drv)
	}
	base := readPort(b.NS, "ep0")
	t.Logf("baseline: up %v noarp %v txqlen %v gso_max %v gro_max %v tso %s gso %s gro %s autoneg %s speed %s duplex %s",
		base.up, base.noarp, base.txqlen, base.gsoMax, base.groMax, base.tso, base.gso, base.gro, base.autoneg, base.speed, base.duplex)
	if base.tso != "on" || base.gso != "on" || base.gro != "on" || base.noarp || base.autoneg != "on" {
		t.Fatalf("the baseline is not the driver's usual one, so the changes below might not change anything: %+v", base)
	}
	x := b.Begin()
	id := x.Add("/interface/ethernet", obj{
		"default-name": "ep0", "arp": "no", "tx-queue-len": 777, "gso-max-size": 32768, "gro-max-size": 32768,
		"tso": "no", "gso": "no", "gro": "no", "rx-flow-control": "no", "tx-flow-control": "no",
		"auto-negotiation": false, "speed": "100M", "duplex": "half"})
	x.Commit()
	var set portState
	eventually(t, 20*time.Second, "the row's settings in the kernel", func() bool {
		set = readPort(b.NS, "ep0")
		return set.speed == "100Mb/s" && set.duplex == "Half"
	})
	// Positive control: each setting differs from the baseline, so a release that did nothing would show.
	diff := map[string]bool{
		"noarp": set.noarp != base.noarp, "admin state": set.up != base.up, "txqueuelen": set.txqlen != base.txqlen, "gso_max_size": set.gsoMax != base.gsoMax,
		"gro_max_size": set.groMax != base.groMax, "tso": set.tso != base.tso, "gso": set.gso != base.gso, "gro": set.gro != base.gro,
		"pause": set.pause != base.pause, "autoneg": set.autoneg != base.autoneg, "speed": set.speed != base.speed, "duplex": set.duplex != base.duplex,
	}
	for k, changed := range diff {
		if !changed {
			t.Errorf("the control: the row did not change %s, so its release can't be shown to put it back (baseline %+v, with the row %+v)", k, base, set)
		}
	}
	y := b.Begin()
	y.Del("/interface/ethernet", id)
	y.Commit()
	var got portState
	eventually(t, 20*time.Second, "the port's speed to be back", func() bool {
		got = readPort(b.NS, "ep0")
		return got.autoneg == base.autoneg
	})
	for _, c := range []struct {
		what      string
		got, want any
	}{
		{"the ARP flag (noarp)", got.noarp, base.noarp}, {"tx queue length", got.txqlen, base.txqlen}, {"gso max size", got.gsoMax, base.gsoMax},
		{"gro max size", got.groMax, base.groMax}, {"tso", got.tso, base.tso}, {"gso", got.gso, base.gso}, {"gro", got.gro, base.gro},
		{"flow control", got.pause, base.pause}, {"auto-negotiation", got.autoneg, base.autoneg},
		{"MTU", got.mtu, base.mtu}, {"address", got.mac, base.mac}, {"admin state (up)", got.up, base.up},
	} {
		if c.got != c.want {
			t.Errorf("after the release, %s is %v, and the baseline had %v", c.what, c.got, c.want)
		}
	}
	// A port with auto-negotiation back negotiates its speed again (a forced 100M would stay).
	// (The speed and duplex themselves are the link's, and read Unknown while the port is down again, as
	// the baseline had it, so what is checked is that the forced values are gone.)
	if got.speed == "100Mb/s" || got.duplex == "Half" {
		t.Errorf("the forced speed or duplex is still there: %s %s", got.speed, got.duplex)
	}
	if !b.NS.Has("ep0") {
		t.Errorf("the port is not back under its own name: %s", b.NS.IP("-br", "link"))
	}
}

// T-LINK-5: a bond change that needs the members released, and that fails part way (the
// kernel refuses a write once the members are out), puts the members back in the bond, leaves the bond
// up, and says what failed. The refusal: an ARP target of 255.255.255.255, which the schema allows
// and the kernel does not, in a commit that also changes the mode (so the members are released). The
// control is the same change with a valid target, which applies. A failed commit is reverted by the
// daemon, so a break check on the rejoin alone can survive here (the revert puts the members back
// too): the unit test of changeEmptied is what pins the rejoin, and this is the live check that the
// whole of it ends with the members in the bond, the bond up and traffic. It is the bond's attributes that change, so
// it has no family of its own; the bond carries IPv4 and IPv6 and both are pinged after.
func TestBondChangeThatFailsPutsTheMembersBack(t *testing.T) {
	r := newBondRig(t, obj{"mode": "active-backup"}, "mode", "active-backup", "miimon", "100")
	b := r.b
	members := func() map[string]any {
		return map[string]any{"m1": b.NS.LinkJSON("m1")["master"], "m2": b.NS.LinkJSON("m2")["master"]}
	}
	for m, master := range members() {
		if master != "bd" {
			t.Fatalf("%s's master is %v before the change", m, master)
		}
	}
	reach := func(what string) {
		t.Helper()
		eventually(t, 15*time.Second, what+": the far end over IPv4 and IPv6", func() bool { return b.NS.Ping("192.0.2.2") && b.NS.Ping("2001:db8:7::2") })
	}
	reach("before the failing change")
	stopLinks := watchLinks(t, b.NS)
	x := b.Begin()
	x.Set("/interface/bond", r.id, obj{"mode": "balance-xor", "link-monitoring": "arp", "miimon": "0s", "arp-interval": "100ms", "arp-ip-targets": []string{"255.255.255.255"}})
	rep := x.commitAcked()
	t.Logf("commit: %s %v", rep.Status, rep.Failed)
	if rep.Status == "applied" || rep.Status == "no-change" {
		t.Fatalf("the kernel took the change, so nothing failed to test: %s", rep.raw)
	}
	if !strings.Contains(rep.raw, "invalid argument") {
		t.Errorf("the commit failed and doesn't say what the kernel refused: %s", rep.raw)
	}
	stopLinks()
	for m, master := range members() {
		if master != "bd" {
			t.Errorf("%s is not back in the bond after the failed change: master %v", m, master)
		}
	}
	if up := fmt.Sprint(b.NS.LinkJSON("bd")["flags"]); !strings.Contains(up, "UP") {
		t.Errorf("the bond is left down after the failed change: %s", up)
	}
	reach("after the failing change")
	// The control: the same mode change, with the monitoring moved to MII in the commit, applies.
	z := b.Begin()
	z.Set("/interface/bond", r.id, obj{"mode": "802.3ad", "link-monitoring": "mii", "miimon": "100ms", "arp-interval": "0s", "arp-ip-targets": nil})
	z.Commit()
	info, _ := b.NS.LinkJSON("bd")["linkinfo"].(map[string]any)
	data, _ := info["info_data"].(map[string]any)
	if data["mode"] != "802.3ad" {
		t.Errorf("the control: the mode is %v after the change that should apply", data["mode"])
	}
	for m, master := range members() {
		if master != "bd" {
			t.Errorf("the control: %s's master is %v", m, master)
		}
	}
}

// blocksOf is the space a file really takes, which a punched hole gives back, and its size.
func blocksOf(path string) (blocks, size int64) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return -1, -1
	}
	return st.Blocks * 512, st.Size
}

// T-LINK-6: pppd's log is given back once more than 1 MiB of it has been read, and only what
// was read. A session is up and negotiates both families (IPCP and IPv6CP opened) and carries IPv4; more than 1 MiB is appended to its log (the
// control first: half a MiB is left alone); the space is given back; and what pppd writes afterwards
// still drives the state, because the far end then stops answering and the session ends with the
// reason the log's last lines give. The trim does not depend on the family; IPv6 is not pinged.
func TestPPPLogPastAMebibyte(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	k := startConcentrator(t, isp, concConf{Iface: "isp0.7", ACName: "test-ac", EchoEvery: 2})
	b.Start()
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/pppoe-client", pppoeClient(nil))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	waitConnected(t, b, "ppp0", 20*time.Second)
	if !b.NS.Ping("198.51.100.1") {
		t.Fatal("the session doesn't carry IPv4 before the log grows")
	}
	log := filepath.Join(b.dir, "wan", "ppp", "ppp0.log")
	appendLog := func(n int) {
		f, err := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		line := "Mon Jan  1 00:00:00 2001 filler filler filler filler filler filler filler filler filler filler 0123456789\n"
		for written := 0; written < n; written += len(line) {
			if _, err := f.WriteString(line); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The control: half a MiB is below the limit and is not given back.
	appendLog(512 << 10)
	time.Sleep(1500 * time.Millisecond)
	if blocks, _ := blocksOf(log); blocks < 512<<10 {
		t.Fatalf("half a MiB of log was given back (%d bytes still in use): the limit is 1 MiB", blocks)
	}
	// Past a MiB in all: the space goes back.
	appendLog(768 << 10)
	var blocks, size int64
	eventually(t, 15*time.Second, "the log's space to be given back", func() bool {
		blocks, size = blocksOf(log)
		return blocks >= 0 && blocks < 256<<10
	})
	t.Logf("log: %d bytes of apparent size, %d in use after the trim", size, blocks)
	// What pppd writes after the trim still drives the state: the far end goes silent.
	if !b.NS.Ping("198.51.100.1") {
		t.Error("the session stopped carrying IPv4 over the trim")
	}
	k.Freeze()
	eventually(t, 40*time.Second, "the dead far end noticed after the trim", func() bool { return statusOf(b, "ppp0")["status"] != "connected" })
	rows := b.Rows("/rest/interface/pppoe-client/session")
	if len(rows) == 0 || !strings.HasPrefix(strOf(rows[len(rows)-1]["end-reason"]), "LCP echo timeout") {
		t.Errorf("the session history after the trim: %v", rows)
	}
	k.Stop()
	k.start()
	waitConnected(t, b, "ppp0", 40*time.Second)
}
