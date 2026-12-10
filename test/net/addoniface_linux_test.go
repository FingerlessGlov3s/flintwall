//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// T-ADDONIF: /system/addon outbound-interfaces (A-781). The bind-to-device lab (bindenforce_linux_test.go):
// the real fw-addon-run runs bindprobe as uid 3000 in the sandbox, with the bound-ICMP addon's
// manifest (bind-to-device granted), beside bd0 and bd1, whose routes send everything by bd1. Here
// the box's own firewall table is loaded too, compiled by the real compiler from a zone WAN holding
// both interfaces and the probe's uid as an addon granted WAN for udp/any, with each list in turn.
// The counters, after every chain of the output path (postrouting), count what left by each
// interface; the addon's own counter counts the interface drop.
//
// Each way to pick bd0 is a check: a bound socket (granted, so seccomp lets it), and the three
// seccomp can't see, a send's IP_PKTINFO and IPV6_PKTINFO control messages and an IPv6 link-local
// scope id. The routing-alone sends, by bd1, on both families, are the positive controls. With the
// list empty every check leaves where it picked, as A-780 recorded; listing bd1 keeps bd1's and
// drops each that picked bd0, counted; listing bd0 the reverse; listing an interface that isn't on
// the box lets nothing out.

const aiAddon = "bindprobe"

type aiCheck struct {
	name string
	v6   bool
	dev  string // where it leaves with nothing in the way
}

var aiChecks = []aiCheck{
	{"none-4", false, "bd1"}, {"none-6", true, "bd1"},
	{"so-bindtodevice-4", false, "bd0"}, {"so-bindtodevice-6", true, "bd0"},
	{"cmsg-pktinfo-4", false, "bd0"}, {"cmsg-pktinfo-6", true, "bd0"},
	{"scope-id-6", true, "bd0"},
}

// aiTable compiles the box's table for zone WAN of these interfaces (bd0 and bd1 if none) and the
// probe's uid as an addon granted WAN, with this outbound-interfaces list.
func aiTable(t *testing.T, list []string, zone ...any) *nft.Output {
	if zone == nil {
		zone = []any{"bd0", "bd1"}
	}
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	id := schema.NewID()
	ifs, err := reg.Object(fw.ZonePath).Field("interfaces").Type.Normalize(zone)
	if err != nil {
		t.Fatal(err)
	}
	name, _ := reg.Object(fw.ZonePath).Field("name").Type.Normalize("WAN")
	b.Put(fw.ZonePath, schema.NewRow(id, "").With("name", name).With("interfaces", ifs))
	ids := map[schema.PoolName]map[string]uint32{schema.PoolZone: {id: 1}, schema.PoolRoutingMark: {}, schema.PoolPacketMark: {}, schema.PoolConnMark: {}}
	out, err := nft.Compile(nft.Input{E: &schema.Effective{Registry: reg, Config: b.Done(), IDs: ids},
		Addons: []nft.AddonNet{{Name: aiAddon, UID: bdUID, Outbound: []string{"udp/any"}, Zones: []string{"WAN"}, Ping: true, Interfaces: list}}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (l *bdLab) loadTable(t *testing.T, o *nft.Output) {
	t.Helper()
	l.ns.Try("nft", "delete", "table", nft.Family, nft.Table)
	cmd := exec.Command("ip", "netns", "exec", l.ns.Name, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(o.Text())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("loading the compiled table: %v\n%s", err, out)
	}
}

// ifaceDrops reads the addon's interface-drop counter from the kernel; -1 when there's none.
func (l *bdLab) ifaceDrops(t *testing.T) int {
	t.Helper()
	raw, err := l.ns.Try("nft", "-j", "list", "counter", nft.Family, nft.Table, nft.AddonIfaceCounter(aiAddon))
	if err != nil {
		return -1
	}
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Packets int `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	for _, e := range doc.Nftables {
		if e.Counter != nil {
			return e.Counter.Packets
		}
	}
	return -1
}

func TestAddonOutboundInterfaces(t *testing.T) {
	l := newBDLab(t)
	md := l.mode(t, "boundicmp")
	if !md.in.Sockopts.BindToDevice {
		t.Fatalf("the bound-ICMP manifest doesn't grant bind-to-device: %+v", md.in.Sockopts)
	}
	var notes []string
	logf := func(format string, a ...any) { notes = append(notes, fmt.Sprintf(format, a...)) }
	defer func() { t.Logf("what each check found:\n%s", strings.Join(notes, "\n")) }()
	for _, c := range []struct {
		name string
		list []string
	}{{"empty (any)", nil}, {"bd1", []string{"bd1"}}, {"bd0", []string{"bd0"}}, {"bd9, not on the box", []string{"bd9"}}} {
		o := aiTable(t, c.list)
		l.loadTable(t, o)
		if c.list == nil && strings.Contains(o.Text(), AddonIfaceCounterLine()) {
			t.Fatalf("with the list empty, the table has the interface drop:\n%s", o.Text())
		}
		for _, ck := range aiChecks {
			allowed := c.list == nil || c.list[0] == ck.dev
			before := l.ifaceDrops(t)
			r, d := l.probe(t, md, ck.name, ck.v6)
			drops := l.ifaceDrops(t) - before
			other := map[string]string{"bd0": "bd1", "bd1": "bd0"}[ck.dev]
			if d[other] != 0 {
				t.Errorf("list %s, %s: %d left by %s, which it didn't pick", c.name, ck.name, d[other], other)
			}
			switch {
			case allowed:
				if d[ck.dev] != bdCount || r.Sent != bdCount || r.Errno != "" {
					t.Errorf("list %s, %s: allowed, but sent %d (%s), errno %q, %d by %s; wanted all %d", c.name, ck.name, r.Sent, r.SendErr, r.Errno, d[ck.dev], ck.dev, bdCount)
				} else {
					logf("list %s, %s: all %d by %s", c.name, ck.name, d[ck.dev], ck.dev)
				}
				if c.list != nil && drops != 0 {
					t.Errorf("list %s, %s: allowed, but the interface drop counted %d", c.name, ck.name, drops)
				}
			default:
				// Dropped in output, which a datagram send answers with EPERM; the first send fails,
				// so the drop counts at least one, and nothing leaves by either interface.
				if d[ck.dev] != 0 || drops < 1 || r.SendErr != "EPERM" {
					t.Errorf("list %s, %s: wanted dropped by the interface drop; sent %d (%s), %d by %s, interface drop counted %d",
						c.name, ck.name, r.Sent, r.SendErr, d[ck.dev], ck.dev, drops)
				} else {
					logf("list %s, %s: dropped (%s), none by %s, interface drop +%d", c.name, ck.name, r.SendErr, ck.dev, drops)
				}
			}
		}
		// The bound-ICMP addon's ping socket, bound to bd0 with its grant: echo requests are let out
		// to the zone by its ping grant, and held to the list as the datagrams are.
		for _, dst := range []struct{ addr, fam string }{{bdDst4, "4"}, {bdDst6, "6"}} {
			allowed := c.list == nil || c.list[0] == "bd0"
			before, drops := l.counter(), l.ifaceDrops(t)
			out := l.sandboxed(t, md, "boundicmp", "ping", "-dst", dst.addr, "-dev", "bd0", "-count", "2", "-timeout", "1s", "-payload", "BDEV")
			after := l.counter()
			n0, n1 := after["ping0-"+dst.fam]-before["ping0-"+dst.fam], after["ping1-"+dst.fam]-before["ping1-"+dst.fam]
			drops = l.ifaceDrops(t) - drops
			first, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
			if n1 != 0 || allowed && n0 < 2 || !allowed && (n0 != 0 || drops < 1) {
				t.Errorf("list %s, ping bound to bd0, IPv%s: %d echo requests by bd0, %d by bd1, interface drop +%d (allowed %v): %s",
					c.name, dst.fam, n0, n1, drops, allowed, first)
			} else {
				logf("list %s, ping bound to bd0, IPv%s: %d by bd0, interface drop +%d: %s", c.name, dst.fam, n0, drops, first)
			}
		}
	}
	l.ns.Try("nft", "delete", "table", nft.Family, nft.Table)
}

// AddonIfaceCounterLine is the declaration a table with the interface drop holds.
func AddonIfaceCounterLine() string {
	return nft.CounterLine(nft.AddonIfaceCounter(aiAddon))
}

// T-ADDONIF-2: a tunnel in the list. The addon's datagrams routed into a GRE tunnel over bd0, on
// both families, with the zone holding bd0, bd1 and the tunnel. GRE keeps the sending socket, so its
// encapsulated packets carry the addon's uid and meet its chain again, by bd0. The control, with no
// firewall, shows them leaving so. With the firewall they never leave: listing the tunnel alone, the
// interface drop takes them by bd0; with the list empty, or listing bd0 too, the chain's final drop,
// as GRE isn't a port a manifest can ask for. The inner packets leave by the tunnel each time.
func TestAddonOutboundInterfacesTunnel(t *testing.T) {
	l := newBDLab(t)
	md := l.mode(t, "boundicmp")
	n := l.ns
	n.IP("link", "add", "aig0", "type", "gre", "local", bdSrc4, "remote", "192.0.2.100", "ttl", "64")
	n.IP("link", "set", "aig0", "up")
	n.IP("route", "add", "203.0.113.0/24", "dev", "aig0")
	n.IP("-6", "route", "add", "2001:db8:e::/64", "dev", "aig0")
	table := `table inet aip {
	counter inner-4 {}
	counter inner-6 {}
	counter outer {}
	counter outer-uid {}
	chain post {
		type filter hook postrouting priority 500; policy accept;
		meta skuid 3000 meta nfproto ipv4 oifname "aig0" udp dport 9 counter name "inner-4"
		meta skuid 3000 meta nfproto ipv6 oifname "aig0" udp dport 9 counter name "inner-6"
		oifname "bd0" ip protocol gre counter name "outer"
		meta skuid 3000 oifname "bd0" ip protocol gre counter name "outer-uid"
	}
}
`
	cmd := exec.Command("ip", "netns", "exec", n.Name, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(table)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v\n%s", err, out)
	}
	count := func() map[string]int {
		var doc struct {
			Nftables []struct {
				Counter *struct {
					Name    string `json:"name"`
					Packets int    `json:"packets"`
				} `json:"counter"`
			} `json:"nftables"`
		}
		if err := json.Unmarshal([]byte(n.Run("nft", "-j", "list", "counters", "table", "inet", "aip")), &doc); err != nil {
			t.Fatal(err)
		}
		out := map[string]int{}
		for _, e := range doc.Nftables {
			if e.Counter != nil {
				out[e.Counter.Name] = e.Counter.Packets
			}
		}
		return out
	}
	// The control first: with no firewall, the GRE packets leave by bd0 with the addon's uid.
	for _, c := range []struct {
		name  string
		table bool
		list  []string
		iface bool // the interface drop takes the GRE packets, rather than the chain's final drop
	}{{"no firewall", false, nil, false}, {"empty (any)", true, nil, false}, {"aig0", true, []string{"aig0"}, true}, {"aig0 and bd0", true, []string{"aig0", "bd0"}, false}} {
		n.Try("nft", "delete", "table", nft.Family, nft.Table)
		if c.table {
			l.loadTable(t, aiTable(t, c.list, "bd0", "bd1", "aig0"))
		}
		for _, ck := range []struct{ check, fam string }{{"none-4", "4"}, {"none-6", "6"}} {
			before, drops := count(), l.ifaceDrops(t)
			out := l.sandboxed(t, md, "bindprobe", "-check", ck.check, "-dev", "bd0", "-ifindex", "0", "-src4", bdSrc4,
				"-dst4", "203.0.113.9", "-dst6", "2001:db8:e::9", "-mc4", bdMC4, "-mc6", bdMC6, "-ll6", bdLL6, "-count", strconv.Itoa(bdCount))
			after := count()
			inner, outer, outerUID := after["inner-"+ck.fam]-before["inner-"+ck.fam], after["outer"]-before["outer"], after["outer-uid"]-before["outer-uid"]
			dropped := l.ifaceDrops(t) - drops
			if !c.table {
				dropped = 0
			}
			wantOuter, wantDrop := 0, 0
			if !c.table {
				wantOuter = bdCount
			}
			if c.iface {
				wantDrop = bdCount
			}
			if inner != bdCount || outer != wantOuter || outerUID != wantOuter || dropped != wantDrop {
				t.Errorf("%s, %s: inner by aig0 %d (want %d), GRE by bd0 %d with the addon's uid %d (want %d), interface drop +%d (want %d): %s",
					c.name, ck.check, inner, bdCount, outer, outerUID, wantOuter, dropped, wantDrop, strings.TrimSpace(string(out)))
			} else {
				t.Logf("%s, %s: inner by aig0 %d, GRE by bd0 %d (the addon's uid on %d), interface drop +%d", c.name, ck.check, inner, outer, outerUID, dropped)
			}
		}
	}
	n.Try("nft", "delete", "table", nft.Family, nft.Table)
}
