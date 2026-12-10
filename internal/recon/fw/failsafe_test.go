package fw

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// failsafeConfig is zones and an ssh row, with list values given as []any.
func failsafeConfig(t *testing.T, ssh map[string]any, zones ...map[string]any) *schema.Effective {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	put := func(path, id string, fields map[string]any) {
		o := reg.Object(path)
		row := schema.NewRow(id, "")
		for k, v := range fields {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s=%v: %v", path, k, v, err)
			}
			row = row.With(k, val)
		}
		b.Put(path, row)
	}
	for _, z := range zones {
		put(fwschema.ZonePath, schema.NewID(), z)
	}
	if ssh != nil {
		put(sshServicePath, schema.SingletonID, ssh)
	}
	return &schema.Effective{Registry: reg, Config: b.Done()}
}

var mgmtZone = map[string]any{"name": "MGMT", "interfaces": []any{"t0"}, "management": []any{"ssh"}}
var plainZone = map[string]any{"name": "LAN", "interfaces": []any{"t1"}}

// The failsafe lets ssh in as the management row does: on sshd's own ports, to its listen
// addresses, from allowed-from, on both families, and on the management zones' interfaces only.
// Expected rules are written out by hand from system.md's settings, not from this code.
func TestFailsafeFollowsTheSSHService(t *testing.T) {
	ways := func(ssh map[string]any, zones ...map[string]any) []string {
		t.Helper()
		return failsafeWays(failsafeConfig(t, ssh, zones...), nil)
	}
	same := func(name string, got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, want)
		}
	}
	// The control: with nothing set it's port 22 on both families, as before, so a test that
	// only looked for 2222 couldn't pass by the failsafe opening every port.
	same("defaults", ways(nil, mgmtZone, plainZone),
		`iifname { "t0" } meta nfproto ipv4 tcp dport { 22 } accept`,
		`iifname { "t0" } meta nfproto ipv6 tcp dport { 22 } accept`)
	same("another port", ways(map[string]any{"port": []any{2222}}, mgmtZone),
		`iifname { "t0" } meta nfproto ipv4 tcp dport { 2222 } accept`,
		`iifname { "t0" } meta nfproto ipv6 tcp dport { 2222 } accept`)
	same("listen addresses and sources, an IPv4-mapped one as IPv4", ways(map[string]any{
		"port": []any{2222, 2200}, "listen-address": []any{"192.0.2.1", "2001:DB8::1"},
		"allowed-from": []any{"198.51.100.0/24", "::ffff:203.0.113.0/120", "2001:db8:5::/48", "2001:db8:6::7"}}, mgmtZone, plainZone),
		`iifname { "t0" } meta nfproto ipv4 ip daddr { 192.0.2.1 } ip saddr { 198.51.100.0/24, 203.0.113.0/24 } tcp dport { 2200, 2222 } accept`,
		`iifname { "t0" } meta nfproto ipv6 ip6 daddr { 2001:db8::1 } ip6 saddr { 2001:db8:5::/48, 2001:db8:6::7 } tcp dport { 2200, 2222 } accept`)
	// A family that allowed-from, listen-address or address-family leaves out has no way in.
	same("allowed-from of one family", ways(map[string]any{"allowed-from": []any{"192.0.2.0/24"}}, mgmtZone),
		`iifname { "t0" } meta nfproto ipv4 ip saddr { 192.0.2.0/24 } tcp dport { 22 } accept`)
	same("listen-address of one family", ways(map[string]any{"listen-address": []any{"2001:db8::1"}}, mgmtZone),
		`iifname { "t0" } meta nfproto ipv6 ip6 daddr { 2001:db8::1 } tcp dport { 22 } accept`)
	same("address-family inet", ways(map[string]any{"address-family": "inet"}, mgmtZone),
		`iifname { "t0" } meta nfproto ipv4 tcp dport { 22 } accept`)
	same("ssh off", ways(map[string]any{"disabled": true}, mgmtZone))
	// A zone managing only web gets web's way in and no ssh one (the web tests are below).
	same("a zone managing only web", ways(nil, map[string]any{"name": "W", "interfaces": []any{"t2"}, "management": []any{"web"}}),
		`iifname { "t2" } meta nfproto ipv4 tcp dport { 443 } accept`,
		`iifname { "t2" } meta nfproto ipv6 tcp dport { 443 } accept`)
	same("a disabled zone", ways(nil, map[string]any{"name": "M", "interfaces": []any{"t2"}, "management": []any{"ssh"}, "disabled": true}))
}

// The failsafe's table keeps what both the last applied config and the one being applied let
// in, once each, so a revert that failed halfway still has whichever port sshd ended up on.
func TestFailsafeScriptKeepsBoth(t *testing.T) {
	a := &Desired{Failsafe: failsafeWays(failsafeConfig(t, map[string]any{"port": []any{2222}}, mgmtZone), nil)}
	b := &Desired{Failsafe: failsafeWays(failsafeConfig(t, map[string]any{"port": []any{2200}}, mgmtZone), nil)}
	script := failsafeScript(a, b, a, nil)
	for _, want := range []string{"tcp dport { 2222 } accept", "tcp dport { 2200 } accept", "policy drop", `iifname "lo" accept`} {
		if !strings.Contains(script, want) {
			t.Errorf("no %q in\n%s", want, script)
		}
	}
	if n := strings.Count(script, "dport { 2222 }"); n != 2 {
		t.Errorf("2222 should be there once per family, is %d times:\n%s", n, script)
	}
	if strings.Contains(script, "dport { 22 }") {
		t.Errorf("port 22 with neither config naming it:\n%s", script)
	}
}

// The failsafe's ICMPv6. Expected rules are written out by hand from RFC 4443 (errors 1 to 4,
// echo 128), RFC 4861 (neighbour discovery 133 to 137, hop limit 255, link-local sources for RA and
// redirect), and RFC 2710/3810 (listener query 130, report 131, done 132, v2 report 143).
func TestFailsafeICMPv6IsNarrow(t *testing.T) {
	d := &Desired{Failsafe: failsafeWays(failsafeConfig(t, nil, mgmtZone, plainZone), nil), FailsafeIfs: failsafeIfaces(failsafeConfig(t, nil, mgmtZone, plainZone).Config)}
	script := failsafeScript(d)
	if strings.Contains(script, "meta l4proto ipv6-icmp accept") {
		t.Errorf("every ICMPv6 type is accepted from every interface:\n%s", script)
	}
	for _, want := range []string{
		// Anywhere: what the stack needs to resolve neighbours and keep multicast delivered, and the errors.
		`icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept`,
		`icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept`,
		`ip6 saddr fe80::/10 icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } accept`,
		// The management interface only.
		`iifname { "t0" } icmpv6 type echo-request accept`,
		`iifname { "t0" } ip6 saddr fe80::/10 icmpv6 type { nd-router-solicit, nd-router-advert, nd-redirect } ip6 hoplimit 255 accept`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("no %q in\n%s", want, script)
		}
	}
	// The control: the interface list is the management zone's, not the other zone's.
	if strings.Contains(script, `"t1"`) {
		t.Errorf("a non-management interface is named:\n%s", script)
	}
	// Without a management interface, nothing is restricted to one: no echo, no RA, no redirect.
	bare := failsafeScript(&Desired{})
	for _, bad := range []string{"echo-request", "nd-router-advert", "nd-redirect"} {
		if strings.Contains(bare, bad) {
			t.Errorf("%s accepted with no management interface:\n%s", bad, bare)
		}
	}
	if !strings.Contains(bare, "nd-neighbor-solicit") {
		t.Errorf("neighbour discovery gone with no management interface:\n%s", bare)
	}
}

// The management interfaces are the ones the ways in are written for: those of enabled zones that
// manage ssh while ssh is on, or web while web is on.
func TestFailsafeIfaces(t *testing.T) {
	cases := []struct {
		name  string
		ssh   map[string]any
		zones []map[string]any
		want  []string
	}{
		{"one zone", nil, []map[string]any{mgmtZone, plainZone}, []string{`"t0"`}},
		{"two zones, sorted and once", nil, []map[string]any{{"name": "B", "interfaces": []any{"t9", "t0"}, "management": []any{"ssh"}}, mgmtZone}, []string{`"t0"`, `"t9"`}},
		{"ssh off", map[string]any{"disabled": true}, []map[string]any{mgmtZone}, nil},
		// A zone that manages web alone is a management interface too, while web is on.
		{"web only", nil, []map[string]any{{"name": "W", "interfaces": []any{"t2"}, "management": []any{"web"}}}, []string{`"t2"`}},
		{"web only, ssh off", map[string]any{"disabled": true}, []map[string]any{mgmtZone, {"name": "W", "interfaces": []any{"t2"}, "management": []any{"web"}}}, []string{`"t2"`}},
		{"disabled zone", nil, []map[string]any{{"name": "M", "interfaces": []any{"t2"}, "management": []any{"ssh"}, "disabled": true}}, nil},
	}
	for _, c := range cases {
		if got := failsafeIfaces(failsafeConfig(t, c.ssh, c.zones...).Config); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// The failsafe keeps the web service's HTTPS port as it does ssh's (A-1562): from the zones naming
// web, on its own port, to its listen addresses and from its allowed-from, on both families, and
// never the redirect's port. Each narrowing has the wider default beside it as its control.
func TestFailsafeKeepsTheWebPort(t *testing.T) {
	webZone := map[string]any{"name": "W", "interfaces": []any{"t2"}, "management": []any{"web"}}
	ways := func(web map[string]any, zones ...map[string]any) []string {
		t.Helper()
		e := failsafeConfig(t, nil, zones...)
		if web != nil {
			b := e.Config.Edit()
			row := schema.NewRow(schema.SingletonID, "")
			for k, v := range web {
				val, err := e.Registry.Object(fwschema.WebServicePath).Field(k).Type.Normalize(v)
				if err != nil {
					t.Fatal(err)
				}
				row = row.With(k, val)
			}
			b.Put(fwschema.WebServicePath, row)
			e.Config = b.Done()
		}
		return failsafeWays(e, nil)
	}
	same := func(name string, got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, want)
		}
	}
	same("defaults: 443 on both families", ways(nil, webZone),
		`iifname { "t2" } meta nfproto ipv4 tcp dport { 443 } accept`,
		`iifname { "t2" } meta nfproto ipv6 tcp dport { 443 } accept`)
	same("another port", ways(map[string]any{"port": 8443}, webZone),
		`iifname { "t2" } meta nfproto ipv4 tcp dport { 8443 } accept`,
		`iifname { "t2" } meta nfproto ipv6 tcp dport { 8443 } accept`)
	same("never the redirect's port", ways(map[string]any{"http-redirect": true, "http-port": 8080}, webZone),
		`iifname { "t2" } meta nfproto ipv4 tcp dport { 443 } accept`,
		`iifname { "t2" } meta nfproto ipv6 tcp dport { 443 } accept`)
	same("listen address and source of one family", ways(map[string]any{"listen-address": []any{"2001:db8::1"}, "allowed-from": []any{"2001:db8:5::/48"}}, webZone),
		`iifname { "t2" } meta nfproto ipv6 ip6 daddr { 2001:db8::1 } ip6 saddr { 2001:db8:5::/48 } tcp dport { 443 } accept`)
	same("IPv4-mapped source as IPv4", ways(map[string]any{"allowed-from": []any{"::ffff:192.0.2.0/120"}}, webZone),
		`iifname { "t2" } meta nfproto ipv4 ip saddr { 192.0.2.0/24 } tcp dport { 443 } accept`)
	same("address-family inet6", ways(map[string]any{"address-family": "inet6"}, webZone),
		`iifname { "t2" } meta nfproto ipv6 tcp dport { 443 } accept`)
	same("web off", ways(map[string]any{"disabled": true}, webZone))
	same("a zone not naming web", ways(nil, plainZone))
	same("a disabled zone", ways(nil, map[string]any{"name": "W", "interfaces": []any{"t2"}, "management": []any{"web"}, "disabled": true}))
	// Both services: ssh's ways first, then web's.
	both := ways(nil, mgmtZone, webZone)
	if len(both) != 4 || !strings.Contains(both[0], "dport { 22 }") || !strings.Contains(both[2], "dport { 443 }") {
		t.Errorf("both services:\n%q", both)
	}
}

// The failsafe holds back what the core's table holds back in output: the helper users (the
// uids are written out by hand from the image's users), each addon's uid, a virtual-MAC macvlan, and it
// lets in the replies to the box's own DHCP clients on the management interfaces, on both families. The
// controls: root's uid is not dropped, and with no management interface no DHCP reply is let in.
func TestFailsafeHoldsBackWhatTheCoreTableDoes(t *testing.T) {
	d := &Desired{
		Failsafe:      failsafeWays(failsafeConfig(t, nil, mgmtZone, plainZone), nil),
		FailsafeIfs:   failsafeIfaces(failsafeConfig(t, nil, mgmtZone, plainZone).Config),
		FailsafeUIDs:  []int{10001, 10002},
		FailsafeQuiet: []string{`"fwv1-4"`, `"fwv1-6"`},
	}
	script := failsafeScript(d)
	out := script[strings.Index(script, "chain output"):]
	for _, want := range []string{
		"meta skuid 992 drop", "meta skuid 989 drop", "meta skuid 988 drop", "meta skuid 950 drop", "meta skuid 107 drop", // the helper users
		"meta skuid 10001 drop", "meta skuid 10002 drop", // two addons
		`oifname { "fwv1-4", "fwv1-6" } drop`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output chain has no %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "skuid 0 ") {
		t.Errorf("root's uid is dropped:\n%s", out)
	}
	for _, want := range []string{
		`iifname { "t0" } udp sport 67 udp dport 68 accept`,
		`iifname { "t0" } ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("no %q in\n%s", want, script)
		}
	}
	bare := failsafeScript(&Desired{})
	if strings.Contains(bare, "dport 68") || strings.Contains(bare, "dport 546") {
		t.Errorf("a DHCP reply is let in with no management interface:\n%s", bare)
	}
	if !strings.Contains(bare, "meta skuid 950 drop") || strings.Contains(bare, "oifname {") {
		t.Errorf("the helper users are always held back, and no macvlan row without one:\n%s", bare)
	}
}

// The failsafe takes the image's boot table away, in a transaction of its own and after the failsafe table is
// loaded: while it stays, a packet must pass it too, and it lets in port 22 only, so SSH on a moved port is
// dropped (A-3613, lab: OS test 58). Controls: the failsafe's own script never holds the deletion, a failsafe
// that did not load leaves the boot table (it is then the only filter), and a deletion that fails is said.
func TestFailsafeRemovesTheBootTableInItsOwnTransaction(t *testing.T) {
	type call struct{ script string }
	var calls []call
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	// A failsafe that knows a way in (here the last apply's); with none known the boot table stays (A-3949,
	// TestAFailsafeWithNoWayKnownKeepsTheBootTablesWay).
	f.last = &Desired{Failsafe: []string{`iifname { "t0" } meta nfproto ipv4 tcp dport { 22 } accept`}}
	f.fakeNft = func(script string, _ []string) (string, error) { calls = append(calls, call{script}); return "", nil }
	if err := f.Failsafe(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || strings.Contains(calls[0].script, BootstrapTable) || strings.TrimSpace(calls[1].script) != "destroy table inet "+BootstrapTable {
		t.Fatalf("the calls were %q, want the failsafe table and then a destroy of the boot table alone", calls)
	}
	// the failsafe that did not load: the boot table stays, and the error is the failsafe's
	calls = nil
	f.fakeNft = func(script string, _ []string) (string, error) {
		calls = append(calls, call{script})
		return "", errors.New("nft: refused")
	}
	if err := f.Failsafe(context.Background()); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("the failsafe's own error is not returned: %v", err)
	}
	if len(calls) != 1 || strings.Contains(calls[0].script, "destroy") {
		t.Fatalf("with the failsafe not loaded the boot table was touched: %q", calls)
	}
	// the deletion that fails is said, and the failsafe was loaded before it
	calls = nil
	f.fakeNft = func(script string, _ []string) (string, error) {
		calls = append(calls, call{script})
		if strings.Contains(script, "destroy") {
			return "", errors.New("nft: busy")
		}
		return "", nil
	}
	if err := f.Failsafe(context.Background()); err == nil || !strings.Contains(err.Error(), "boot table could not be removed") {
		t.Fatalf("a failed deletion of the boot table is not said: %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("calls: %q", calls)
	}
}
