package netattach

import (
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/container/spec"
)

func ctNet(v4, v6 string, follows bool) *spec.Net {
	n := &spec.Net{Network: "apps", Bridge: "ctnet-apps", Isolate: true, HostEnd: "ct3", MAC: "02:00:00:00:00:03", Zone: "APPS"}
	if v4 != "" {
		n.Address, n.Prefix4, n.Gateway4 = netip.MustParseAddr(v4), 24, netip.MustParseAddr("192.0.2.1")
	}
	if v6 != "" {
		n.Address6, n.Follows = netip.MustParseAddr(v6), follows
	}
	return n
}

var br = Bridge{MTU: 1500, LinkLocal: netip.MustParseAddr("fe80::1"), Prefixes6: []netip.Prefix{netip.MustParsePrefix("2001:db8:1::1/64")}}

func plan(t *testing.T, n *spec.Net, b Bridge) string {
	t.Helper()
	s, err := Plan("01J000000000000000000000CT", 0, "web", n, b)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, x := range s {
		out = append(out, x.String())
	}
	return strings.Join(out, "\n")
}

func TestBothFamilies(t *testing.T) {
	got := plan(t, ctNet("192.0.2.10", "2001:db8:1::10", false), br)
	// What a manager that went left is cleared first (found on the lab: a namespace still bound
	// refused every start).
	want := `host delete ct3
host delete-ns  fw-01J000000000000000000000CT
host ns  fw-01J000000000000000000000CT
host veth ct3 ct3p 1500
host alias ct3 container/web
host master ct3 ctnet-apps
host isolated ct3 true
host move ct3p fw-01J000000000000000000000CT
ns rename ct3p eth0
ns mac eth0 02:00:00:00:00:03
ns sysctl  net.ipv6.conf.eth0.accept_ra=0
ns sysctl  net.ipv6.conf.eth0.autoconf=0
ns sysctl  net.ipv6.conf.eth0.addr_gen_mode=0
ns up lo
ns up eth0
ns addr eth0 192.0.2.10/24
ns route eth0 0.0.0.0/0 via 192.0.2.1
ns addr eth0 2001:db8:1::10/64
ns route eth0 ::/0 via fe80::1
host up ct3`
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// With IPv4 only, IPv6 is off inside, so no address appears that no rule names. With IPv6, it
// isn't, which is the control.
func TestIPv4OnlyTurnsIPv6Off(t *testing.T) {
	got := plan(t, ctNet("192.0.2.10", "", false), br)
	if !strings.Contains(got, "disable_ipv6=1") || strings.Contains(got, "::/0") {
		t.Errorf("IPv4 only:\n%s", got)
	}
	if strings.Contains(plan(t, ctNet("192.0.2.10", "2001:db8:1::10", false), br), "disable_ipv6") {
		t.Error("IPv6 turned off with an address6")
	}
	for _, p := range []string{plan(t, ctNet("192.0.2.10", "", false), br), plan(t, ctNet("", "::10", true), br)} {
		if !strings.Contains(p, "accept_ra=0") {
			t.Error("RAs accepted inside")
		}
	}
}

func TestIPv6OnlyFollowsThePrefix(t *testing.T) {
	got := plan(t, ctNet("", "::10", true), br)
	if !strings.Contains(got, "ns addr eth0 2001:db8:1::10/64") || strings.Contains(got, "0.0.0.0/0") {
		t.Errorf("IPv6 only:\n%s", got)
	}
	after := br
	after.Prefixes6 = []netip.Prefix{netip.MustParsePrefix("2001:db8:7::1/64")}
	add, remove := Follow(*ctNet("", "::10", true), br, after)
	if len(add) != 1 || add[0].String() != "2001:db8:7::10/64" || len(remove) != 1 || remove[0].String() != "2001:db8:1::10/64" {
		t.Errorf("follow: +%v -%v", add, remove)
	}
	if a, r := Follow(*ctNet("", "2001:db8:1::10", false), br, after); a != nil || r != nil {
		t.Error("a literal followed the prefix")
	}
}

func TestVLANAndIsolation(t *testing.T) {
	n := ctNet("192.0.2.10", "", false)
	n.VLAN, n.Isolate = 20, false
	if _, err := Plan("id", 0, "web", n, br); err == nil {
		t.Error("a vlan on a bridge that doesn't filter was planned")
	}
	b := br
	b.Filtering = true
	got := plan(t, n, b)
	if !strings.Contains(got, "host vlan ct3 pvid untagged 20") || !strings.Contains(got, "host isolated ct3 false") {
		t.Errorf("%s", got)
	}
}

func TestHostEndIsUpLast(t *testing.T) {
	s, _ := Plan("id", 0, "web", ctNet("192.0.2.10", "2001:db8:1::10", false), br)
	if last := s[len(s)-1]; last.Op != "up" || last.Link != "ct3" || last.In {
		t.Errorf("last step %s", last)
	}
	for _, x := range s {
		if strings.Contains(x.Op, "nft") || strings.Contains(x.Arg, "nft") {
			t.Errorf("a firewall step: %s", x)
		}
	}
}

func TestLoopbackOnlyAndTeardown(t *testing.T) {
	if s, err := Plan("id", 0, "web", nil, br); err != nil || s != nil {
		t.Error("no network planned something")
	}
	s := Teardown("id", ctNet("192.0.2.10", "2001:db8:1::10", false))
	if len(s) < 2 || s[0].Link != "ct3" || s[1].Arg != "fw-id" {
		t.Errorf("%v", s)
	}
	// The bridge's neighbour table forgets the container by its MAC and by both addresses (A-1651).
	var flushed []string
	for _, st := range s {
		if st.Op == "flush-neigh" {
			if st.Link != "ctnet-apps" {
				t.Errorf("flush on %q: %v", st.Link, st)
			}
			flushed = append(flushed, st.Arg+st.Addr.String())
		}
	}
	if len(flushed) != 3 {
		t.Errorf("neighbour flushes: %v from %v", flushed, s)
	}
	if s := Teardown("id", nil); s != nil {
		t.Errorf("a loopback-only container tore something down: %v", s)
	}
	if _, err := Plan("id", 0, "web", &spec.Net{}, br); err == nil {
		t.Error("no host end was planned")
	}
}

// With its own ids, the namespace is made inside a user namespace of the container's range, so
// the container's root owns its network (found on the lab: sysctls refused, CAP_NET_RAW inert).
// The control is TestBothFamilies, with the host's ids, whose namespace step has no range.
func TestOwnIDsOwnTheNamespace(t *testing.T) {
	s, err := Plan("id", 1_065_536, "web", ctNet("192.0.2.10", "", false), br)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range s {
		if x.Op == "ns" {
			if x.N != 1_065_536 {
				t.Errorf("the namespace isn't the range's: %s", x)
			}
			return
		}
	}
	t.Error("no namespace step")
}

// Found in the lab: a bridge with no port up has no link-local address, so the first container on it
// had no IPv6 default route, and nothing said so. Plan can't give the route then; the late route is
// the same step with the bridge's address once it has one, in the namespace already made.
func TestLateDefault6(t *testing.T) {
	n := ctNet("192.0.2.10", "2001:db8:1::10", false)
	bare := br
	bare.LinkLocal = netip.Addr{}
	steps, err := Plan("c1", 0, "t1", n, bare)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range steps {
		if s.Op == "route" && s.Addr.Addr().Is6() {
			t.Fatalf("a plan with no link-local gave an IPv6 route: %s", s)
		}
	}
	late := LateDefault6("c1", netip.MustParseAddr("fe80::1"))
	if len(late) != 2 || late[0].Op != "ns-open" || late[0].Arg != NSName("c1") {
		t.Fatalf("the late route doesn't open the container's namespace: %v", late)
	}
	r := late[1]
	if r.Op != "route" || !r.In || r.Link != "eth0" || r.Addr != netip.MustParsePrefix("::/0") || r.Via != netip.MustParseAddr("fe80::1") {
		t.Errorf("late route: %s", r)
	}
	// The control: with a link-local at plan time the plan has the same route itself.
	full, _ := Plan("c1", 0, "t1", n, br)
	found := false
	for _, s := range full {
		if s.Op == "route" && s.Addr == r.Addr && s.Via == br.LinkLocal {
			found = true
		}
	}
	if !found {
		t.Error("control: a plan with a link-local has no IPv6 default route")
	}
}
