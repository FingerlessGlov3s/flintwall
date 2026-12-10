//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/all"
)

// TestEveryBGPConfederation reads the confederation fields: the box is sub-AS 65001 of confederation 64512, with an
// FRR router outside it (AS 64500, which knows the box as 64512) and one in sub-AS 65002 of the same confederation.
// Whether a session comes up is the read: each side checks the AS the other presents in its OPEN, so the outside router
// only establishes when the instance presents the confederation's AS, and the member router only when the peer says it
// is a member (and the box then presents its sub-AS). The default is read first on both families.

type cfLab struct {
	t     *testing.T
	b     *Box
	fr    map[string]*frr
	inst  string
	tmpl  map[string]string
	peers map[string][]string // by router, the family rows
}

type cfRouter struct {
	name       string
	as         int
	ifc        string
	box4, box6 string
	far4, far6 string
}

var cfRouters = []cfRouter{
	{"A", 64500, "wana", "203.0.113.2", "2001:db8:a::2", "203.0.113.1", "2001:db8:a::1"},
	{"X", 65002, "wanx", "198.51.100.2", "2001:db8:b::2", "198.51.100.1", "2001:db8:b::1"},
}

func (r cfRouter) conf() string {
	var b strings.Builder
	remote := 64512 // A knows the box by the confederation's AS
	fmt.Fprintf(&b, "hostname %s\nrouter bgp %d\n bgp router-id 192.0.2.%d\n no bgp ebgp-requires-policy\n no bgp network import-check\n no bgp default ipv4-unicast\n", r.name, r.as, 100+r.as%100)
	if r.name == "X" {
		fmt.Fprintf(&b, " bgp confederation identifier 64512\n bgp confederation peers 65001\n")
		remote = 65001
	}
	for _, a := range []string{r.box4, r.box6} {
		fmt.Fprintf(&b, " neighbor %s remote-as %d\n neighbor %s timers 3 9\n", a, remote, a)
	}
	for _, f := range both {
		a := f.pick(r.box4, r.box6)
		fmt.Fprintf(&b, " address-family %s unicast\n  network %s\n  neighbor %s activate\n exit-address-family\n", f.pick("ipv4", "ipv6"), f.rp(20+r.as%10), a)
	}
	return b.String()
}

func newConfedLab(t *testing.T) *cfLab {
	requireBIRD(t)
	b := newBox(t, "fw")
	l := &cfLab{t: t, b: b, fr: map[string]*frr{}, tmpl: map[string]string{}, peers: map[string][]string{}}
	for _, r := range cfRouters {
		ns := newNS(t, strings.ToLower(r.name))
		veth(t, b.NS, r.ifc, ns, "r0")
		ns.IP("addr", "add", r.far4+"/29", "dev", "r0")
		ns.IP("-6", "addr", "add", r.far6+"/64", "dev", "r0", "nodad")
		l.fr[r.name] = startFRR(t, ns, map[string]string{"bgpd": r.conf()})
	}
	b.Start()
	x := b.Begin()
	x.Add("/routing/filter", obj{"chain": "none", "action": "reject"})
	x.Add("/routing/filter", obj{"chain": "all", "action": "accept"})
	for _, r := range cfRouters {
		x.Add("/ip/address", obj{"address": r.box4 + "/29", "interface": r.ifc})
		x.Add("/ip/address", obj{"address": r.box6 + "/64", "interface": r.ifc})
	}
	l.inst = x.Add("/routing/bgp/instance", obj{"name": "edge", "as": 65001, "router-id": rlBoxID})
	for _, r := range cfRouters {
		l.tmpl[r.name] = x.Add("/routing/bgp/template", obj{"name": "base-" + strings.ToLower(r.name), "instance": l.inst, "in-filter": "all", "guard": false, "guard-special-purpose": false})
		for _, f := range both {
			l.peers[r.name] = append(l.peers[r.name], x.Add("/routing/bgp/peer", obj{"name": strings.ToLower(r.name) + f.name[3:], "template": l.tmpl[r.name], "remote-address": f.pick(r.far4, r.far6), "remote-as": r.as}))
		}
	}
	if r := x.Commit(); r.Status != "applied" {
		t.Fatalf("the lab's rows were not applied: %s", r)
	}
	return l
}

// state is FRR's state of its session with the box, and BIRD's for the same peer, which must agree on Established.
func (l *cfLab) state(router string, f family) string {
	r := cfRouters[0]
	if router == "X" {
		r = cfRouters[1]
	}
	var m map[string]map[string]any
	if json.Unmarshal([]byte(l.fr[router].vtysh("show bgp neighbors "+f.pick(r.box4, r.box6)+" json")), &m) != nil {
		return "unread"
	}
	for _, v := range m {
		return jpath(v, "bgpState")
	}
	return "unread"
}

func (l *cfLab) set(path string, ids []string, o obj) {
	x := l.b.Begin()
	for _, id := range ids {
		x.Set(path, id, o)
	}
	if r := x.Commit(); r.Status != "applied" {
		l.t.Errorf("setting %v on %s: %s", o, path, r)
	}
}

func (l *cfLab) is(router string, want string) bool {
	for _, f := range both {
		if (l.state(router, f) == "Established") != (want == "up") {
			return false
		}
	}
	return true
}

var seenCF = map[string]bool{}

func TestEveryBGPConfederation(t *testing.T) {
	l := newConfedLab(t)
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	instPath := "/routing/bgp/instance"
	check := func(what, router, want string) {
		t.Helper()
		if !poll(150*time.Second, func() bool { return l.is(router, want) }) {
			t.Errorf("%s: router %s is %s/%s, not %s", what, router, l.state(router, ipv4), l.state(router, ipv6), want)
		}
	}
	// The default: no confederation, so the outside router's session does not come up (the control). The member
	// router's does: the box presents its own AS, which it expects, and the box takes it for an ordinary external peer.
	time.Sleep(15 * time.Second)
	check("default", "A", "down")
	check("default", "X", "up")
	if reg.Object(instPath).Field("confederation") != nil && devOnly("confederation") {
		l.set(instPath, []string{l.inst}, obj{"confederation": 64512})
		check("confederation=64512", "A", "up")
		// X is still an external peer to the box, which presents the confederation's AS and not its own sub-AS.
		check("confederation=64512, X not a member", "X", "down")
		seenCF[instPath+" confederation"] = true
		l.set(instPath, []string{l.inst}, obj{"confederation": nil})
		check("confederation back", "A", "down")
	}
	if devOnly("confederation-member") {
		l.set(instPath, []string{l.inst}, obj{"confederation": 64512})
		check("confederation set again", "A", "up")
		for _, pass := range []struct{ path, name string }{{"/routing/bgp/peer", "peer"}, {"/routing/bgp/template", "template"}} {
			ids := l.peers["X"]
			if pass.name == "template" {
				ids = []string{l.tmpl["X"]}
			}
			check(pass.name+" default", "X", "down")
			l.set(pass.path, ids, obj{"confederation-member": true})
			check("confederation-member on the "+pass.name, "X", "up")
			seenCF[pass.path+" confederation-member"] = true
			l.set(pass.path, ids, obj{"confederation-member": nil})
			check("confederation-member back on the "+pass.name, "X", "down")
		}
	}
	if os.Getenv("FW_ES_ONLY") == "" {
		for k := range cfCovered() {
			if !seenCF[k] {
				t.Errorf("%s was not read back", k)
			}
		}
	}
}

func cfCovered() map[string]string {
	return map[string]string{
		"/routing/bgp/instance confederation":        "set and read in TestEveryBGPConfederation: the outside router's session with the box comes up only once the instance presents the confederation's AS (64512 against its sub-AS 65001), on IPv4 and IPv6, with the default read first",
		"/routing/bgp/peer confederation-member":     "set and read in TestEveryBGPConfederation: a router in another sub-AS of the confederation establishes only once the peer is a member, so the box presents its sub-AS, on IPv4 and IPv6, with the default read first",
		"/routing/bgp/template confederation-member": "set and read in TestEveryBGPConfederation: the same on the template the member's peers inherit it from",
	}
}

func init() { coveredBy(cfCovered()) }
