package dns

import (
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	dnss "flintwall.org/flintwall/internal/schema/dns"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// viewEff is a LAN and a VPN-only zone, vpn0, with a view sending from wg0. pub are rows the addon
// publishes: the tunnel's addresses and its provider's resolvers.
func viewEff(t *testing.T, view map[string]any, more map[string][]map[string]any, pub ...pubRow) *schema.Effective {
	t.Helper()
	rows := map[string][]map[string]any{
		dnss.Path:        {{"servers": []string{"192.0.2.53"}, "listen-address": []string{"lan0", "vpn0", "198.51.100.1", "2001:db8:2::1", "192.0.2.1"}}},
		"/firewall/zone": {{"name": "LAN", "interfaces": []string{"lan0"}}, {"name": "VPN", "interfaces": []string{"vpn0"}}},
		"/ip/address":    {{"address": "192.0.2.1/24", "interface": "lan0"}, {"address": "198.51.100.1/24", "interface": "vpn0"}},
		"/ipv6/address":  {{"address": "2001:db8:2::1/64", "interface": "vpn0"}},
		dnss.AccessPath:  {{"src-type": "zone", "zone": "LAN", "action": "allow"}, {"src-type": "prefix", "prefix": "198.51.100.0/24", "action": "allow"}},
		dnss.ViewPath:    {view},
		dnss.StaticPath:  {{"name": "nas.example.com", "address": "192.0.2.9"}},
	}
	for k, v := range more {
		if k == dnss.Path {
			// The singleton: more settings for the one row.
			for _, r := range v {
				for f, x := range r {
					rows[k][0][f] = x
				}
			}
			continue
		}
		rows[k] = append(rows[k], v...)
	}
	e := effOf(t, rows)
	reg, _ := all.Registry()
	e.Managed = schema.Layer{Rows: map[schema.RowKey]schema.Row{}, RowOwners: map[schema.RowKey]string{}}
	for i, p := range pub {
		o := reg.Object(p.path)
		r := schema.NewRow("01JPUB0000000000000000000"+string(rune('A'+i)), "")
		for k, v := range p.fields {
			if k == "view" {
				v = e.Config.Rows(dnss.ViewPath)[0].ID
			}
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", p.path, k, err)
			}
			r = r.With(k, val)
		}
		key := schema.RowKey{Path: p.path, ID: r.ID}
		e.Managed.Rows[key] = r
		e.Managed.RowOwners[key] = "addon:vpn-manager"
	}
	return e
}

type pubRow struct {
	path   string
	fields map[string]any
}

func tunnelAddr(a string) pubRow {
	return pubRow{ipfam.AddressPathFor(a), map[string]any{"address": a, "interface": "wg0"}}
}
func provResolver(a string) pubRow {
	return pubRow{dnss.ViewServerPath, map[string]any{"view": "", "address": a, "description": "vpn1"}}
}

func testPaths(name string) Paths { return Paths{Dir: "/run/dns-view/" + name, User: "unbound"} }

func renderOne(t *testing.T, e *schema.Effective) ViewRendered {
	t.Helper()
	vs := RenderViews(e, testPaths, tNow)
	if len(vs) != 1 {
		t.Fatalf("%d views rendered", len(vs))
	}
	return vs[0]
}

func lines(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		out = append(out, strings.TrimSpace(l))
	}
	return out
}

// A view answers on its zone's addresses alone, on both families, sends only from the tunnel's
// published addresses, and forwards only to its own and the published servers: the one forward-zone
// in its file, and the root's servers of the main resolver nowhere in it.
func TestViewRendersItsOwnResolver(t *testing.T) {
	e := viewEff(t, map[string]any{"name": "vpn", "zone": "VPN", "outgoing-interface": "wg0", "servers": []string{"198.51.100.53"}},
		nil, tunnelAddr("203.0.113.7/32"), tunnelAddr("2001:db8:9::7/128"), provResolver("203.0.113.53"), provResolver("2001:db8:9::53"))
	v := renderOne(t, e)
	if !v.Run {
		t.Fatalf("not run: %s", v.Waiting)
	}
	got := lines(v.Text)
	for _, want := range []string{
		"interface: 198.51.100.1", "interface: 2001:db8:2::1",
		"outgoing-interface: 203.0.113.7", "outgoing-interface: 2001:db8:9::7",
		"access-control: 198.51.100.0/24 allow", "access-control: 2001:db8:2::/64 allow",
		"forward-addr: 198.51.100.53", "forward-addr: 203.0.113.53", "forward-addr: 2001:db8:9::53",
		`chroot: "/run/dns-view/vpn"`, `control-interface: "/run/dns-view/vpn/control.sock"`,
		`local-data: "nas.example.com. 86400 IN A 192.0.2.9"`,
	} {
		if !slices.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, v.Text)
		}
	}
	// Never the LAN, the main resolver's servers, or a second forward.
	for _, bad := range []string{"192.0.2.1", "192.0.2.53", "192.0.2.0/24"} {
		for _, l := range got {
			if strings.HasPrefix(l, "interface:") || strings.HasPrefix(l, "forward-addr:") || strings.HasPrefix(l, "access-control:") || strings.HasPrefix(l, "outgoing-interface:") {
				if strings.Contains(l, bad) {
					t.Errorf("%q has %s", l, bad)
				}
			}
		}
	}
	if n := strings.Count(v.Text, "forward-zone:"); n != 1 {
		t.Errorf("%d forward-zones", n)
	}
	// The forward-zone is last: anything after a top-level clause would be in it, or global.
	if i := strings.Index(v.Text, "forward-zone:"); strings.Contains(v.Text[i:], "server:") || strings.Contains(v.Text[i:], "view:") {
		t.Errorf("something follows the forward-zone:\n%s", v.Text[i:])
	}
	if slices.Contains(got, "do-ip4: no") || slices.Contains(got, "do-ip6: no") {
		t.Errorf("a family turned off with both on the tunnel:\n%s", v.Text)
	}
	if v.Servers[0].From != "servers" || !strings.Contains(v.Servers[1].From, "addon:vpn-manager") {
		t.Errorf("servers %+v", v.Servers)
	}
}

// With no address on the tunnel, no server, or the resolver off, the view doesn't run, and says
// why. Each beside a control that runs.
func TestViewWaitsRatherThanAskingElsewhere(t *testing.T) {
	base := map[string]any{"name": "vpn", "zone": "VPN", "outgoing-interface": "wg0"}
	if v := renderOne(t, viewEff(t, base, nil, tunnelAddr("203.0.113.7/32"), provResolver("203.0.113.53"))); !v.Run {
		t.Fatalf("control: not run: %s", v.Waiting)
	}
	if v := renderOne(t, viewEff(t, base, nil, provResolver("203.0.113.53"))); v.Run || !strings.Contains(v.Waiting, "wg0 has no address") {
		t.Errorf("no tunnel address: run=%v %q", v.Run, v.Waiting)
	}
	if v := renderOne(t, viewEff(t, base, nil, tunnelAddr("203.0.113.7/32"))); v.Run || !strings.Contains(v.Waiting, "no servers") {
		t.Errorf("no server: run=%v %q", v.Run, v.Waiting)
	}
	off := map[string]any{"name": "vpn", "zone": "VPN", "outgoing-interface": "wg0", "use-published": false}
	if v := renderOne(t, viewEff(t, off, nil, tunnelAddr("203.0.113.7/32"), provResolver("203.0.113.53"))); v.Run {
		t.Errorf("use-published=no used a published server: %+v", v.Servers)
	}
}

// A tunnel with IPv4 alone asks no IPv6 server and turns IPv6 off for sending, and the zone's IPv6
// is called out (A-332). The control: with IPv6 on the tunnel, the IPv6 server is asked.
func TestViewFamilyWithNoWayOutIsNotAsked(t *testing.T) {
	base := map[string]any{"name": "vpn", "zone": "VPN", "outgoing-interface": "wg0"}
	v := renderOne(t, viewEff(t, base, nil, tunnelAddr("203.0.113.7/32"), provResolver("203.0.113.53"), provResolver("2001:db8:9::53")))
	got := lines(v.Text)
	if slices.Contains(got, "forward-addr: 2001:db8:9::53") || !slices.Contains(got, "do-ip6: no") || len(v.Refused) != 1 {
		t.Errorf("IPv6 server with an IPv4-only tunnel: refused %v\n%s", v.Refused, v.Text)
	}
	if !strings.Contains(v.IPv6, "no way out but the blackhole") {
		t.Errorf("ipv6 status %q", v.IPv6)
	}
	v = renderOne(t, viewEff(t, base, nil, tunnelAddr("203.0.113.7/32"), tunnelAddr("2001:db8:9::7/128"), provResolver("2001:db8:9::53")))
	if !slices.Contains(lines(v.Text), "forward-addr: 2001:db8:9::53") || !strings.HasPrefix(v.IPv6, "ok") {
		t.Errorf("control: %q\n%s", v.IPv6, v.Text)
	}
	// IPv6 alone on the tunnel: the IPv4 server isn't asked.
	v = renderOne(t, viewEff(t, base, nil, tunnelAddr("2001:db8:9::7/128"), provResolver("203.0.113.53"), provResolver("2001:db8:9::53")))
	if slices.Contains(lines(v.Text), "forward-addr: 203.0.113.53") || !slices.Contains(lines(v.Text), "do-ip4: no") {
		t.Errorf("IPv4 server with an IPv6-only tunnel:\n%s", v.Text)
	}
}

// With use-tls, a published server, which has no TLS name, isn't used; one of its own with a name is.
func TestViewTLSLeavesOutNamelessServers(t *testing.T) {
	v := renderOne(t, viewEff(t, map[string]any{"name": "vpn", "zone": "VPN", "outgoing-interface": "wg0", "use-tls": true, "servers": []string{"203.0.113.54#dns.example.net"}},
		nil, tunnelAddr("203.0.113.7/32"), provResolver("203.0.113.53")))
	got := lines(v.Text)
	if !slices.Contains(got, "forward-addr: 203.0.113.54@853#dns.example.net") || slices.Contains(got, "forward-addr: 203.0.113.53") {
		t.Errorf("%s", v.Text)
	}
}

// The main resolver leaves a view's zone: its interface and addresses aren't listened on, on both
// families, and its prefixes are refused, the access entry naming one left out. The control: with
// the view disabled, the main resolver has them again.
func TestMainResolverLeavesAViewsZone(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		e := viewEff(t, map[string]any{"name": "vpn", "zone": "VPN", "outgoing-interface": "wg0", "disabled": disabled}, nil)
		r := Render(e.Config, Paths{Dir: "/run/dns"}, tNow, Inputs{})
		got := lines(r.Text)
		for _, l := range []string{"interface: vpn0", "interface: 198.51.100.1", "interface: 2001:db8:2::1", "access-control: 198.51.100.0/24 allow"} {
			if slices.Contains(got, l) == !disabled {
				t.Errorf("disabled=%v: %q there=%v", disabled, l, !disabled)
			}
		}
		for _, l := range []string{"access-control: 198.51.100.0/24 refuse", "access-control: 2001:db8:2::/64 refuse"} {
			if slices.Contains(got, l) == disabled {
				t.Errorf("disabled=%v: %q there=%v", disabled, l, disabled)
			}
		}
		// The LAN stays the main resolver's.
		for _, l := range []string{"interface: lan0", "interface: 192.0.2.1", "access-control: 192.0.2.0/24 allow"} {
			if !slices.Contains(got, l) {
				t.Errorf("disabled=%v: no %q", disabled, l)
			}
		}
	}
}

func kinds(ops []recon.Op) []string {
	var out []string
	for _, o := range ops {
		out = append(out, o.Kind+" "+o.Object)
	}
	return out
}

// A view that goes stops before the main unbound's ops, so it lets go of its addresses first, and
// one that comes starts after. A changed listen address is a stop before and a start after; a
// changed server a reload.
func TestViewOpsOrderAroundTheMainResolver(t *testing.T) {
	v := ViewRendered{Name: "vpn", Run: true, Text: "t", StartKey: "k"}
	before, after := planViews([]ViewRendered{v}, map[string]ViewActual{"old": {Name: "old", Running: true}})
	if got := kinds(before); !slices.Equal(got, []string{"view-stop view old"}) {
		t.Errorf("before %v", got)
	}
	if got := kinds(after); !slices.Equal(got, []string{"view-start view vpn"}) {
		t.Errorf("after %v", got)
	}
	if !before[0].Data.(viewOp).Remove {
		t.Error("a gone view's directory is kept")
	}
	before, after = planViews([]ViewRendered{v}, map[string]ViewActual{"vpn": {Name: "vpn", Running: true, Config: "t", StartKey: "other"}})
	if len(before) != 1 || len(after) != 1 || before[0].Kind != "view-stop" || after[0].Kind != "view-start" {
		t.Errorf("restart: %v %v", kinds(before), kinds(after))
	}
	before, after = planViews([]ViewRendered{v}, map[string]ViewActual{"vpn": {Name: "vpn", Running: true, Config: "old", StartKey: "k"}})
	if len(before) != 0 || len(after) != 1 || after[0].Kind != "view-reload" {
		t.Errorf("reload: %v %v", kinds(before), kinds(after))
	}
	before, after = planViews([]ViewRendered{v}, map[string]ViewActual{"vpn": {Name: "vpn", Running: true, Config: "t", StartKey: "k"}})
	if len(before)+len(after) != 0 {
		t.Errorf("nothing changed: %v %v", kinds(before), kinds(after))
	}
	w := ViewRendered{Name: "vpn", Waiting: "no servers"}
	before, _ = planViews([]ViewRendered{w}, map[string]ViewActual{"vpn": {Name: "vpn", Running: true}})
	if len(before) != 1 || before[0].Kind != "view-stop" || before[0].Data.(viewOp).Remove {
		t.Errorf("waiting: %v", kinds(before))
	}
}

// The subsystem's plan puts them around the main unbound's own ops.
func TestPlanPutsViewsAroundTheMain(t *testing.T) {
	s := New(Options{Paths: Paths{Dir: t.TempDir()}})
	d := Desired{Rendered: Rendered{Enabled: true, Text: "new", StartKey: "k"}, Views: []ViewRendered{{Name: "vpn", Run: true, Text: "t", StartKey: "k"}}}
	a := Actual{Running: true, Config: "old", StartKey: "k", Views: map[string]ViewActual{"gone": {Name: "gone", Running: true}}}
	got := kinds(s.Plan(d, a))
	if !slices.Equal(got, []string{"view-stop view gone", "reload unbound", "view-start view vpn"}) {
		t.Errorf("%v", got)
	}
}

// A literal listen-address that is on a view's interface only in the effective config (one an addon
// published) is the view's, not the main resolver's. The control is the address a config
// row gives the same interface, and the LAN's address, which stays with the main resolver.
func TestMainResolverLeavesAPublishedViewAddressToTheView(t *testing.T) {
	more := map[string][]map[string]any{dnss.Path: {{"listen-address": []string{"lan0", "vpn0", "198.51.100.1", "203.0.113.77", "192.0.2.1"}}}}
	e := viewEff(t, map[string]any{"name": "vpn", "zone": "VPN", "outgoing-interface": "wg0"}, more,
		pubRow{"/ip/address", map[string]any{"address": "203.0.113.77/24", "interface": "vpn0"}})
	r := Render(e.Config, testPaths("main"), tNow, Inputs{Eff: e})
	got := lines(r.StartKey)
	if !slices.Contains(got, "interface: 192.0.2.1") {
		t.Errorf("control: the LAN's address is not the main resolver's:\n%s", r.StartKey)
	}
	for _, bad := range []string{"interface: 203.0.113.77", "interface: 198.51.100.1"} {
		if slices.Contains(got, bad) {
			t.Errorf("the main resolver keeps the view's address (%s):\n%s", bad, r.StartKey)
		}
	}
}
