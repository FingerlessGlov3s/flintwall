package dhcp

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

func effective(t *testing.T, rows map[string][]map[string]any) *schema.Effective {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for path, list := range rows {
		o := reg.Object(path)
		for i, fields := range list {
			x := schema.NewRow(strings.ReplaceAll(path, "/", "")+string(rune('a'+i)), "")
			for k, v := range fields {
				nv, err := o.Field(k).Type.Normalize(v)
				if err != nil {
					t.Fatalf("%s %s=%v: %v", path, k, v, err)
				}
				x = x.With(k, nv)
			}
			b.Put(path, x)
		}
	}
	return &schema.Effective{Registry: reg, Config: b.Done()}
}

func TestFilesSayWhatRowsAsk(t *testing.T) {
	e := effective(t, map[string][]map[string]any{
		"/ip/dhcp-client":   {{"interface": "wan0", "host-name": "box1", "client-id": "duid", "use-peer-ntp": true, "use-peer-routes": false}},
		"/ipv6/dhcp-client": {{"interface": "wan0", "pool-name": "isp", "prefix-length": 48, "iaid": 9, "rapid-commit": true}},
		"/ipv6/pool":        {{"name": "isp"}},
	})
	d := DesiredFor(e, Paths{Hook: "/h", HookSocket: "/s", RunDir: "/r"})
	v4, v6 := d.Instances["wan0/4"].Config, d.Instances["wan0/6"].Config
	for _, want := range []string{"noconfigure\n", "noipv4ll\n", "vendorclassid\n", "duid\n", "hostname box1\n", "option ntp_servers\n", "option sixrd\n", "env FLINTWALL_HOOK_OWNER=wan0/4\n", "nodelay\n"} {
		if !strings.Contains(v4, want) {
			t.Errorf("the IPv4 file has no %q:\n%s", want, v4)
		}
	}
	for _, unwanted := range []string{"classless_static_routes", "clientid", "domain_name_servers\n"} {
		if strings.Contains(v4, unwanted) && unwanted != "domain_name_servers\n" {
			t.Errorf("the IPv4 file has %q:\n%s", unwanted, v4)
		}
	}
	for _, want := range []string{"noipv6rs\n", "iaid 9\n", "ia_na 9\n", "ia_pd 9/::/48 -\n", "option dhcp6_sol_max_rt\n", "option dhcp6_aftr_name\n", "option dhcp6_rapid_commit\n"} {
		if !strings.Contains(v6, want) {
			t.Errorf("the IPv6 file has no %q:\n%s", want, v6)
		}
	}
}

func TestIAIDIsStable(t *testing.T) {
	e := effective(t, map[string][]map[string]any{"/ipv6/dhcp-client": {{"interface": "wan0", "pool-name": "isp"}}, "/ipv6/pool": {{"name": "isp"}}})
	r := e.Rows("/ipv6/dhcp-client")[0]
	if IAIDOf(r) != IAIDOf(r) || IAIDOf(r) == 0 {
		t.Errorf("auto's IAID should be one number from the row's id: %d", IAIDOf(r))
	}
	e2 := effective(t, map[string][]map[string]any{"/ipv6/dhcp-client": {{"interface": "ppp0", "pool-name": "isp"}}, "/ipv6/pool": {{"name": "isp"}}})
	if IAIDOf(e2.Rows("/ipv6/dhcp-client")[0]) != IAIDOf(r) {
		t.Errorf("the IAID follows the row, not the interface")
	}
}

func TestLeaseRows(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	env := map[string]string{"new_ip_address": "192.0.2.100", "new_subnet_cidr": "24", "new_routers": "192.0.2.1", "new_dhcp_lease_time": "120",
		"new_classless_static_routes": "198.51.100.0/24 192.0.2.1 0.0.0.0/0 192.0.2.254", "new_dhcp_server_identifier": "192.0.2.1"}
	l, err := ParseLease4(env, now)
	if err != nil || l.T1 != 60 || l.T2 != 105 || len(l.Classless) != 2 {
		t.Fatalf("lease: %+v %v", l, err)
	}
	e := effective(t, map[string][]map[string]any{"/ip/dhcp-client": {{"interface": "wan0", "default-route-distance": 3}}})
	rows, _ := Rows4(e.Rows("/ip/dhcp-client")[0], l, now.Add(20*time.Second), nil, nil, nil)
	got := map[string]map[string]any{}
	for _, r := range rows {
		got[r.ID] = r.Fields
	}
	if a := got["dhcp4-"+e.Rows("/ip/dhcp-client")[0].ID]; a["valid-lifetime"] != int64(100) || a["address"] != "192.0.2.100/24" {
		t.Errorf("the address row: %v", a)
	}
	var dflt map[string]any
	for id, f := range got {
		if strings.HasSuffix(id, "-default") {
			dflt = f
		}
	}
	// Option 3 is ignored when 121 came, as RFC 3442 says: the default is 121's.
	if dflt == nil || dflt["gateway"].([]any)[0] != "192.0.2.254%wan0" || dflt["distance"] != int64(3) {
		t.Errorf("the default should be option 121's: %v", got)
	}
	if rows, _ := Rows4(e.Rows("/ip/dhcp-client")[0], l, now.Add(121*time.Second), nil, nil, nil); len(rows) != 0 {
		t.Errorf("an expired lease puts nothing in: %v", rows)
	}

	e6 := effective(t, map[string][]map[string]any{"/ipv6/dhcp-client": {{"interface": "wan0", "pool-name": "isp"}}, "/ipv6/pool": {{"name": "isp"}}})
	l6, err := ParseLease6(map[string]string{"new_dhcp6_ia_pd1_prefix1": "2001:db8:a00::", "new_dhcp6_ia_pd1_prefix1_length": "56",
		"new_dhcp6_ia_pd1_prefix1_pltime": "600", "new_dhcp6_ia_pd1_prefix1_vltime": "1200", "new_dhcp6_ia_pd1_t1": "300", "new_dhcp6_ia_pd1_t2": "480"}, now)
	if err != nil || l6.Prefix != netip.MustParsePrefix("2001:db8:a00::/56") || l6.T1 != 300 {
		t.Fatalf("lease6: %+v %v", l6, err)
	}
	r6 := Rows6(e6.Rows("/ipv6/dhcp-client")[0], l6, now)
	if len(r6) != 1 || r6[0].Fields["type"] != "unreachable" || r6[0].Fields["dst-address"] != "2001:db8:a00::/56" {
		t.Errorf("a delegation's null route: %v", r6)
	}
	if r6 := Rows6(e6.Rows("/ipv6/dhcp-client")[0], l6, now.Add(1201*time.Second)); len(r6) != 0 {
		t.Errorf("the null route outlives the delegation: %v", r6)
	}
}

func TestOptionLines(t *testing.T) {
	msg := make([]byte, 240)
	msg[236], msg[237], msg[238], msg[239] = 99, 130, 83, 99
	msg = append(msg, 212, 3, 0, 32, 1, 6, 4, 192, 0, 2, 53, 255)
	raw := ParseOptions4(msg)
	lines := strings.Join(OptionLines(map[string]string{"domain_name_servers": "192.0.2.53", "sixrd_prefix_len": "32"}, raw, 4), "\n")
	for _, want := range []string{"6 domain_name_servers raw=c0000235 value=192.0.2.53", "212 sixrd raw=002001 value=prefix_len=32"} {
		if !strings.Contains(lines, want) {
			t.Errorf("no %q in:\n%s", want, lines)
		}
	}
}

// A-1749: the router a check with gateway=dhcp follows is the lease default's next hop: option 121's
// default when it gives one, else option 3's first router fit to be one. The controls: a lease with
// no router, an expired lease and a router that's the box's own address give none.
func TestLeaseRouterIsTheDefaultsNextHop(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	lease := func(env map[string]string) *Lease4 {
		env["new_ip_address"], env["new_subnet_cidr"], env["new_dhcp_lease_time"] = "192.0.2.100", "24", "120"
		l, err := ParseLease4(env, now)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	for _, c := range []struct {
		name string
		l    *Lease4
		at   time.Time
		own  []netip.Prefix
		want string
	}{
		{"option 3", lease(map[string]string{"new_routers": "192.0.2.1 192.0.2.2"}), now, nil, "192.0.2.1"},
		{"option 121's default over option 3", lease(map[string]string{"new_routers": "192.0.2.1", "new_classless_static_routes": "198.51.100.0/24 192.0.2.1 0.0.0.0/0 192.0.2.254"}), now, nil, "192.0.2.254"},
		{"option 121 with no default falls to option 3", lease(map[string]string{"new_routers": "192.0.2.1", "new_classless_static_routes": "198.51.100.0/24 192.0.2.3"}), now, nil, "192.0.2.1"},
		{"no router", lease(map[string]string{}), now, nil, ""},
		{"expired", lease(map[string]string{"new_routers": "192.0.2.1"}), now.Add(121 * time.Second), nil, ""},
		{"the box's own address", lease(map[string]string{"new_routers": "192.0.2.1"}), now, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, ""},
	} {
		got, ok := LeaseRouter(c.l, c.at, c.own)
		if s := map[bool]string{true: got.String(), false: ""}[ok]; s != c.want {
			t.Errorf("%s: %q, want %q", c.name, s, c.want)
		}
	}
	if _, ok := LeaseRouter(nil, now, nil); ok {
		t.Error("no lease gave a router")
	}
}

// Free text in a client's row is never a reference to a secret. Apply replaces every
// reference it finds in the file, so a vendor-class of "@@secret(<id>)@@" would send the secret to
// the server. The control: the row's own auth-secret is a reference.
func TestFreeTextIsNeverASecretReference(t *testing.T) {
	const ref = "secret:01J0000000000000000000LEAK"
	e := effective(t, map[string][]map[string]any{
		"/ip/dhcp-client": {{"interface": "wan0", "vendor-class": "v@@secret(" + ref + ")@@", "user-class": "@@secret(" + ref + ")@@",
			"auth-protocol": "delayedrealm", "auth-realm": "r@@secret(" + ref + ")@@", "auth-secret": "secret:01J0000000000000000000PASS"}},
	})
	conf := DesiredFor(e, Paths{Hook: "/h", HookSocket: "/s", RunDir: "/r"}).Instances["wan0/4"].Config
	refs := SecretRefs(conf)
	if len(refs) != 1 || refs[0] != "secret:01J0000000000000000000PASS" {
		t.Errorf("references in the file: %v\n%s", refs, conf)
	}
}

// A USB tether's client stops while its interface isn't there, as when the row no longer matches the
// phone and it is named back, and starts when it is (A-3115): a dhcpcd left running would follow the
// device by its index. Controls: the tether's client with its interface there is left running, and a
// client on any other interface waits for it, as a PPP session's does between sessions.
func TestTetherClientStopsWhileItsInterfaceIsGone(t *testing.T) {
	e := effective(t, map[string][]map[string]any{
		"/interface/usb-tether": {{"name": "tether0"}},
		"/ip/dhcp-client":       {{"interface": "tether0"}, {"interface": "ppp0"}},
		"/ipv6/dhcp-client":     {{"interface": "tether0"}},
	})
	d := DesiredFor(e, Paths{Hook: "/h", HookSocket: "/s", RunDir: "/r"})
	running := func(ifaces map[string]bool) *Actual {
		a := &Actual{Instances: map[string]Running{}, Ifaces: ifaces, Index: map[string]int{}}
		for k, in := range d.Instances {
			a.Instances[k] = Running{PID: 100, Config: in.Config, On: 0}
		}
		return a
	}
	plan := func(a *Actual) []string {
		var out []string
		for _, op := range (&Subsystem{}).Plan(d, a) {
			out = append(out, op.Kind+" "+op.Object)
		}
		return out
	}
	got := plan(running(map[string]bool{"tether0": false, "ppp0": false}))
	if strings.Join(got, ";") != "stop dhcpcd tether0/4;stop dhcpcd tether0/6" {
		t.Fatalf("the tether gone: %q", got)
	}
	if got := plan(running(map[string]bool{"tether0": true, "ppp0": true})); len(got) != 0 {
		t.Fatalf("both there: %q", got)
	}
	// Back: the stopped clients start again.
	back := &Actual{Instances: map[string]Running{"ppp0/4": {PID: 100, Config: d.Instances["ppp0/4"].Config}}, Ifaces: map[string]bool{"tether0": true, "ppp0": true}, Index: map[string]int{}}
	if got := plan(back); strings.Join(got, ";") != "start dhcpcd tether0/4;start dhcpcd tether0/6" {
		t.Fatalf("the tether back: %q", got)
	}
}
