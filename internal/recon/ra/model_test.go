package ra

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/wan"
	"flintwall.org/flintwall/internal/wan/pool"
)

var t0 = time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)

type feeder struct{ p pool.Pool }

func (f feeder) Feeds(*schema.Config, time.Time, bool) []pool.Pool { return []pool.Pool{f.p} }

type row struct {
	path, id string
	fields   map[string]any
}

// world builds an effective config with a runtime over it, as compile sees it.
func world(t *testing.T, now time.Time, fed *pool.Pool, rows ...row) (*schema.Effective, Snapshot) {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for _, r := range rows {
		o := reg.Object(r.path)
		x := schema.NewRow(r.id, "")
		for k, v := range r.fields {
			nv, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s=%v: %v", r.path, k, v, err)
			}
			x = x.With(k, nv)
		}
		b.Put(r.path, x)
	}
	cfg := b.Done()
	if probs := schema.ValidateRows(reg, cfg); len(probs) > 0 {
		for _, p := range probs {
			if p.Severity == schema.SevError {
				t.Fatalf("config refused: %+v", p)
			}
		}
	}
	rt := wan.New(reg, nil, func() time.Time { return now })
	rt.Add(wan.PiecesContributor{})
	if fed != nil {
		rt.AddFeeder(feeder{*fed})
	}
	eff := &schema.Effective{Registry: reg, Config: cfg, Dynamic: rt.Layer(cfg, nil, true)}
	pools := rt.Pools(cfg)
	return eff, Snapshot{Pools: pools, Pieces: wan.Pieces(cfg, nil, pools), Now: now,
		Defaults: map[string]DefaultRoute{"lan0": {Table: "main", Has: true, Detail: "via fe80::1 dev wan0"}}}
}

func ndRow(extra map[string]any) row {
	f := map[string]any{"interface": "lan0", "ra-interval": "30-100", "dns": []any{"fd00:db8:5::1"}}
	for k, v := range extra {
		f[k] = v
	}
	return row{"/ipv6/nd", "nd1", f}
}

func lanAddrs() []row {
	return []row{
		{"/ipv6/pool", "p1", map[string]any{"name": "isp"}},
		{"/ipv6/address", "a1", map[string]any{"address": "::1/64", "interface": "lan0", "from-pool": "isp", "subnet-id": "10"}},
		{"/ipv6/address", "a2", map[string]any{"address": "2001:db8:99:1::1/64", "interface": "lan0"}},
	}
}

func prefixOf(t *testing.T, s IfaceSpec, p string) PrefixSpec {
	t.Helper()
	for _, x := range s.Prefixes {
		if x.Prefix.String() == p {
			return x
		}
	}
	t.Fatalf("%s isn't advertised: %+v", p, s.Prefixes)
	return PrefixSpec{}
}

// T-RA-3's unit half: lifetimes from a delegation never outlast it, and keep to RFC 9096's
// caps, while a literal prefix beside it keeps its own.
func TestLifetimesFromADelegation(t *testing.T) {
	long := pool.Pool{Name: "isp", Prefix: netip.MustParsePrefix("2001:db8:12::/48"), Usable: true,
		Valid: t0.Add(10000 * time.Second), Preferred: t0.Add(8000 * time.Second)}
	e, s := world(t, t0, &long, append(lanAddrs(), ndRow(nil))...)
	d := Build(e, s)
	if len(d.Ifaces) != 1 {
		t.Fatalf("%d interfaces", len(d.Ifaces))
	}
	p := prefixOf(t, d.Ifaces[0], "2001:db8:12:10::/64")
	if v, pr := p.Rendered(t0); v != 5400 || pr != 2700 || p.Decrement {
		t.Errorf("with 10000 s left, the caps: got %d/%d decrement %v", v, pr, p.Decrement)
	}
	lit := prefixOf(t, d.Ifaces[0], "2001:db8:99:1::/64")
	if v, pr := lit.Rendered(t0); v != 86400 || pr != 14400 {
		t.Errorf("a literal prefix keeps its own lifetimes, the control: %d/%d", v, pr)
	}
	// Below the caps, it counts down to the delegation's end.
	short := long
	short.Valid, short.Preferred = t0.Add(3000*time.Second), t0.Add(1000*time.Second)
	e, s = world(t, t0, &short, append(lanAddrs(), ndRow(nil))...)
	p = prefixOf(t, Build(e, s).Ifaces[0], "2001:db8:12:10::/64")
	if v, pr := p.Rendered(t0); v != 3000 || pr != 1000 || !p.Decrement {
		t.Errorf("with 3000 s left: %d/%d decrement %v", v, pr, p.Decrement)
	}
	if v, pr := p.Rendered(t0.Add(600 * time.Second)); v != 2400 || pr != 400 {
		t.Errorf("written 600 s later: %d/%d", v, pr)
	}
	if v, pr := p.Rendered(t0.Add(4000 * time.Second)); v != 0 || pr != 0 {
		t.Errorf("past the end: %d/%d", v, pr)
	}
	// Unusable: nothing preferred.
	off := long
	off.Usable = false
	e, s = world(t, t0, &off, append(lanAddrs(), ndRow(nil))...)
	p = prefixOf(t, Build(e, s).Ifaces[0], "2001:db8:12:10::/64")
	if v, pr := p.Rendered(t0); v != 5400 || pr != 0 {
		t.Errorf("an unusable delegation: %d/%d", v, pr)
	}
	// Its route and DNS server are capped too, rounded down to 5 minutes.
	e, s = world(t, t0, &short, append(lanAddrs(), ndRow(map[string]any{"dns": []any{"lan0@isp"}, "route-lifetime": 4000, "dns-lifetime": 4000}))...)
	spec := Build(e, s).Ifaces[0]
	if len(spec.Routes) != 1 || spec.Routes[0].Addr != "2001:db8:12::/48" || spec.Routes[0].Lifetime != 3000 {
		t.Errorf("the pool's route: %+v", spec.Routes)
	}
	if len(spec.DNS) != 1 || spec.DNS[0].Addr != "2001:db8:12:10::1" || spec.DNS[0].Lifetime != 3000 {
		t.Errorf("lan0@isp: %+v", spec.DNS)
	}
	e, s = world(t, t0, &long, append(lanAddrs(), ndRow(map[string]any{"dns": []any{"lan0@isp"}, "route-lifetime": 9000, "dns-lifetime": 9000}))...)
	spec = Build(e, s).Ifaces[0]
	if spec.Routes[0].Lifetime != 5400 || spec.DNS[0].Lifetime != 5400 {
		t.Errorf("with 10000 s left, the cap: %+v %+v", spec.Routes, spec.DNS)
	}
	// With no route for the pool asked for, none.
	e, s = world(t, t0, &long, append(lanAddrs(), ndRow(map[string]any{"advertise-pool-route": false}))...)
	if r := Build(e, s).Ifaces[0].Routes; len(r) != 0 {
		t.Errorf("advertise-pool-route=no: %+v", r)
	}
}

// A-104: a prefix the pool replaced is advertised beside the new one, deprecated, until the old
// delegation's valid lifetime ends.
func TestReplacedPrefixIsDeprecated(t *testing.T) {
	p := pool.Pool{Name: "isp", Prefix: netip.MustParsePrefix("2001:db8:34::/48"), Usable: true,
		Valid: t0.Add(10000 * time.Second), Preferred: t0.Add(8000 * time.Second),
		Previous: []pool.Old{{Prefix: netip.MustParsePrefix("2001:db8:12::/48"), Until: t0.Add(4000 * time.Second)}}}
	e, s := world(t, t0, &p, append(lanAddrs(), ndRow(nil))...)
	spec := Build(e, s).Ifaces[0]
	if v, pr := prefixOf(t, spec, "2001:db8:34:10::/64").Rendered(t0); v != 5400 || pr != 2700 {
		t.Errorf("the new prefix: %d/%d", v, pr)
	}
	old := prefixOf(t, spec, "2001:db8:12:10::/64")
	if v, pr := old.Rendered(t0); pr != 0 || v != 4000 {
		t.Errorf("the replaced prefix: %d/%d, want 4000/0", v, pr)
	}
	// Once its delegation has run out, it's gone.
	e, s = world(t, t0.Add(5000*time.Second), &p, append(lanAddrs(), ndRow(nil))...)
	for _, x := range Build(e, s).Ifaces[0].Prefixes {
		if x.Prefix.String() == "2001:db8:12:10::/64" {
			t.Error("the replaced prefix outlasted its delegation")
		}
	}
}

func TestRemovedPrefixDeprecatesThenGoes(t *testing.T) {
	e, s := world(t, t0, nil, append(lanAddrs(), ndRow(nil),
		row{"/ipv6/nd/prefix", "x1", map[string]any{"prefix": "2001:db8:77::/64", "interface": "lan0", "deprecate-for": "1h", "deprecate-valid-lifetime": 3600}},
		row{"/ipv6/nd/prefix", "x2", map[string]any{"prefix": "2001:db8:78::/64", "interface": "lan0", "deprecate-on-remove": false}})...)
	final, rec := Final(Build(e, s), Record{}, t0)
	if len(final[0].Prefixes) != 3 {
		t.Fatalf("advertised: %+v", final[0].Prefixes)
	}
	// Both rows go.
	e, s = world(t, t0.Add(time.Minute), nil, append(lanAddrs(), ndRow(nil))...)
	now := t0.Add(time.Minute)
	final, rec2 := Final(Build(e, s), rec, now)
	dep := prefixOf(t, final[0], "2001:db8:77::/64")
	if v, pr := dep.Rendered(now); !dep.Deprecating || pr != 0 || v != 3600 || !dep.DeprecatingUntil.Equal(now.Add(time.Hour)) {
		t.Errorf("deprecating: %+v %d/%d", dep, v, pr)
	}
	for _, x := range final[0].Prefixes {
		if x.Prefix.String() == "2001:db8:78::/64" {
			t.Error("deprecate-on-remove=no is still advertised, the control")
		}
	}
	// A later pass keeps the same end, so a pass doesn't put it off.
	final2, rec3 := Final(Build(e, s), rec2, now.Add(10*time.Minute))
	if !prefixOf(t, final2[0], "2001:db8:77::/64").DeprecatingUntil.Equal(now.Add(time.Hour)) {
		t.Error("the end moved")
	}
	// And after it, it's gone.
	final3, _ := Final(Build(e, s), rec3, now.Add(61*time.Minute))
	for _, x := range final3[0].Prefixes {
		if x.Prefix.String() == "2001:db8:77::/64" {
			t.Error("still advertised after deprecate-for")
		}
	}
	// Back again: advertised as before, not deprecated.
	e, s = world(t, now, nil, append(lanAddrs(), ndRow(nil),
		row{"/ipv6/nd/prefix", "x1", map[string]any{"prefix": "2001:db8:77::/64", "interface": "lan0"}})...)
	final4, _ := Final(Build(e, s), rec2, now.Add(5*time.Minute))
	if p := prefixOf(t, final4[0], "2001:db8:77::/64"); p.Deprecating {
		t.Error("a prefix that's back is still deprecated")
	}
}

func TestRemovedEntryRetires(t *testing.T) {
	e, s := world(t, t0, nil, append(lanAddrs(), ndRow(nil))...)
	final, rec := Final(Build(e, s), Record{}, t0)
	if final[0].RALifetime != 300 {
		t.Fatalf("3 x 100 s: %d", final[0].RALifetime)
	}
	e, s = world(t, t0, nil, lanAddrs()...)
	final, rec = Final(Build(e, s), rec, t0.Add(time.Second))
	if len(final) != 1 || !final[0].Retiring || final[0].RALifetime != 0 || final[0].DNS[0].Lifetime != 0 {
		t.Fatalf("retiring: %+v", final)
	}
	if p := prefixOf(t, final[0], "2001:db8:99:1::/64"); !p.Deprecating {
		t.Error("its prefix isn't deprecated")
	}
	if !final[0].RetireUntil.Equal(t0.Add(time.Second + 2*time.Hour)) {
		t.Errorf("retires until %s", final[0].RetireUntil)
	}
	final, _ = Final(Build(e, s), rec, t0.Add(3*time.Hour))
	if len(final) != 0 {
		t.Errorf("still there after retiring: %+v", final)
	}
}

func TestRenderAndPlan(t *testing.T) {
	e, s := world(t, t0, nil, append(lanAddrs(), ndRow(map[string]any{"pref64": "64:ff9b::/96", "captive-portal-url": "https://portal.example.net/api", "dnssl": []any{"lan.example.net"}, "route": []any{"2001:db8:5::/48"}}))...)
	sub := &Subsystem{o: Options{Proc: fakeProc{}}, mon: newMonitor()}
	w := &want{D: Build(e, s), Now: t0}
	text := Render(w.D.Ifaces, t0)
	for _, want := range []string{"interface lan0 {", "RemoveAdvOnExit off;", "prefix 2001:db8:99:1::/64 {", "AdvValidLifetime 86400;", "RDNSS fd00:db8:5::1 {", "FlushRDNSS off;",
		"DNSSL lan.example.net {", "route 2001:db8:5::/48 {", "RemoveRoute off;", "nat64prefix 64:ff9b::/96 {", `AdvCaptivePortalAPI "https://portal.example.net/api";`, "MaxRtrAdvInterval 100;"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	ops := sub.Plan(w, &Actual{Now: t0})
	if len(ops) != 1 || ops[0].Kind != "start" {
		t.Fatalf("plan: %+v", ops)
	}
	d := ops[0].Data.(applyData)
	if ops := sub.Plan(w, &Actual{Rec: d.Rec, Running: true, Now: t0.Add(time.Minute)}); len(ops) != 0 {
		t.Errorf("nothing changed, and the plan is %+v", ops)
	}
	if ops := sub.Plan(w, &Actual{Rec: d.Rec, Running: false, Now: t0.Add(time.Minute)}); len(ops) != 1 || ops[0].Kind != "start" {
		t.Errorf("radvd down, and the plan is %+v", ops)
	}
}

type fakeProc struct{}

func (fakeProc) Running() (int, bool)               { return 0, false }
func (fakeProc) Start(string) error                 { return nil }
func (fakeProc) Reload() error                      { return nil }
func (fakeProc) Stop() error                        { return nil }
func (fakeProc) Test(context.Context, string) error { return nil }

// A-307: auto follows the LAN's table, a ULA-only LAN needs nptv6 as well, and always and never
// don't look.
func TestDefaultRouter(t *testing.T) {
	gua := row{"/ipv6/address", "g", map[string]any{"address": "2001:db8:5:1::1/64", "interface": "lan0"}}
	ula := row{"/ipv6/address", "u", map[string]any{"address": "fd00:db8:5:1::1/64", "interface": "lan0"}}
	npt := row{"/firewall/nat", "n", map[string]any{"action": "nptv6", "family": "ipv6", "out-interface": "wan0", "inside-prefix": "fd00:db8:5::/48", "outside-prefix": "2001:db8:77::/48"}}
	life := func(mode string, has bool, rows ...row) int64 {
		t.Helper()
		e, s := world(t, t0, nil, append(rows, ndRow(map[string]any{"default-router": mode, "ra-lifetime": 600}))...)
		s.Defaults["lan0"] = DefaultRoute{Table: "main", Has: has, Detail: "via fe80::1 dev wan0"}
		return Build(e, s).Ifaces[0].RALifetime
	}
	for _, c := range []struct {
		what string
		got  int64
		want int64
	}{
		{"auto with a default", life("auto", true, gua), 600},
		{"auto with none", life("auto", false, gua), 0},
		{"auto, ULA only, no nptv6", life("auto", true, ula), 0},
		{"auto, ULA only, behind nptv6", life("auto", true, ula, npt), 600},
		{"auto, ULA and GUA", life("auto", true, ula, gua), 600},
		{"always with none", life("always", false, gua), 600},
		{"never with a default", life("never", true, gua), 0},
	} {
		if c.got != c.want {
			t.Errorf("%s: router lifetime %d, want %d", c.what, c.got, c.want)
		}
	}
	// No snapshot of the LAN's table at all is no default.
	e, s := world(t, t0, nil, gua, ndRow(nil))
	delete(s.Defaults, "lan0")
	if l := Build(e, s).Ifaces[0].RALifetime; l != 0 {
		t.Errorf("with nothing known, %d", l)
	}
}

// The table a LAN's traffic uses: a rule for all of it, by interface or source, and not one
// that takes only some of it.
func TestLANTable(t *testing.T) {
	tid := schema.NewID()
	tbl := row{"/routing/table", tid, map[string]any{"name": "wanb", "table-id": 1100}}
	gua := row{"/ipv6/address", "g", map[string]any{"address": "2001:db8:5:1::1/64", "interface": "lan0"}}
	pfx := []netip.Prefix{netip.MustParsePrefix("2001:db8:5:1::/64")}
	for _, c := range []struct {
		what string
		rule map[string]any
		want string
	}{
		{"by interface", map[string]any{"interface": "lan0", "table": tid}, tid},
		{"by source", map[string]any{"src-address": "2001:db8:5::/48", "table": tid}, tid},
		{"another interface", map[string]any{"interface": "lan1", "table": tid}, "main"},
		{"only port 443", map[string]any{"interface": "lan0", "dst-port": "443", "ip-protocol": "tcp", "table": tid}, "main"},
		{"IPv4 only", map[string]any{"interface": "lan0", "family": "ipv4", "table": tid}, "main"},
	} {
		e, _ := world(t, t0, nil, tbl, gua, row{"/routing/rule", "r", c.rule})
		if got := LANTable(e, "lan0", pfx); got != c.want {
			t.Errorf("%s: %s, want %s", c.what, got, c.want)
		}
	}
	e, _ := world(t, t0, nil, tbl)
	if n, name, ok := TableNumber(e, tid); !ok || n != 1100 || name != "wanb" {
		t.Errorf("table t1: %d %s %v", n, name, ok)
	}
	if n, _, ok := TableNumber(e, "main"); !ok || n != 254 {
		t.Errorf("main: %d", n)
	}
}

// Neither a removed prefix from a delegation nor one a pool replaced is advertised past the
// delegation's end, though deprecate-for is longer.
func TestDeprecationNeverOutlastsTheDelegation(t *testing.T) {
	p := pool.Pool{Name: "isp", Prefix: netip.MustParsePrefix("2001:db8:12::/48"), Usable: true,
		Valid: t0.Add(6000 * time.Second), Preferred: t0.Add(4000 * time.Second)}
	e, s := world(t, t0, &p, append(lanAddrs(), ndRow(nil))...)
	_, rec := Final(Build(e, s), Record{}, t0)
	// The address goes: deprecated, but only until the delegation's end, not for 2 hours, though
	// with 6000 s left the caps were written, so nothing else bounds it.
	e, s = world(t, t0, &p, ndRow(nil), row{"/ipv6/pool", "p1", map[string]any{"name": "isp"}})
	final, _ := Final(Build(e, s), rec, t0.Add(time.Minute))
	dep := prefixOf(t, final[0], "2001:db8:12:10::/64")
	if !dep.Deprecating || dep.DeprecatingUntil.After(p.Valid) {
		t.Errorf("deprecating until %s, past the delegation's end at %s", dep.DeprecatingUntil, p.Valid)
	}
	if v, _ := dep.Rendered(t0.Add(time.Minute)); v > 5940 {
		t.Errorf("valid %d, past what's left", v)
	}
	// The pool replaces its prefix: the old piece is the pool's to deprecate, and once its
	// delegation is over, history doesn't bring it back.
	np := p
	np.Prefix = netip.MustParsePrefix("2001:db8:34::/48")
	np.Previous = []pool.Old{{Prefix: p.Prefix, Until: t0.Add(6000 * time.Second)}}
	e, s = world(t, t0.Add(time.Minute), &np, append(lanAddrs(), ndRow(nil))...)
	_, rec2 := Final(Build(e, s), rec, t0.Add(time.Minute))
	e, s = world(t, t0.Add(6500*time.Second), &np, append(lanAddrs(), ndRow(nil))...)
	final, _ = Final(Build(e, s), rec2, t0.Add(6500*time.Second))
	for _, x := range final[0].Prefixes {
		if x.Prefix.String() == "2001:db8:12:10::/64" {
			t.Errorf("the replaced piece is still advertised after its delegation ended: %+v", x)
		}
	}
}

// radvd leaves a decrementing prefix out of its RAs once its preferred lifetime is 0, so a
// deprecated prefix with a deadline is written as steps, each a quantum under what's left, and a
// new step is a change that reloads. One still preferred keeps counting down in radvd.
func TestDeprecatedPrefixIsWrittenInSteps(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	until := now.Add(7182 * time.Second)
	old := PrefixSpec{Prefix: netip.MustParsePrefix("2001:db8:a10:1::/64"), OnLink: true, Auto: true, Valid: 7200, Preferred: 0,
		ValidUntil: until, Decrement: true, Deprecating: true, DeprecatingUntil: until, Source: "replaced:isp"}
	live := PrefixSpec{Prefix: netip.MustParsePrefix("2001:db8:b20:1::/64"), OnLink: true, Auto: true, Valid: 5400, Preferred: 2700,
		ValidUntil: now.Add(7200 * time.Second), PreferredUntil: now.Add(3600 * time.Second), Decrement: true, Source: "address:x"}
	d := Desired{Ifaces: []IfaceSpec{{Name: "lan0", Advertise: true, Prefixes: []PrefixSpec{old, live}}}}
	out, rec := Final(d, Record{}, now)
	conf := Render(out, now)
	block := func(p string) string {
		i := strings.Index(conf, "prefix "+p+" {")
		if i < 0 {
			t.Fatalf("no block for %s in\n%s", p, conf)
		}
		return conf[i : i+strings.Index(conf[i:], "};")]
	}
	if b := block("2001:db8:a10:1::/64"); !strings.Contains(b, "DecrementLifetimes off") || !strings.Contains(b, "AdvValidLifetime 6600;") || !strings.Contains(b, "AdvPreferredLifetime 0;") {
		t.Errorf("the deprecated prefix:\n%s", b)
	}
	if b := block("2001:db8:b20:1::/64"); !strings.Contains(b, "DecrementLifetimes on") {
		t.Errorf("the preferred prefix stops counting down:\n%s", b)
	}
	// Within the same quantum nothing changes, so nothing reloads; the next one is a change.
	again, _ := Final(d, rec, now.Add(60*time.Second))
	if !sameJSON(again, rec.Applied) {
		t.Error("a minute later, inside the same step, the advertisement changed")
	}
	later, _ := Final(d, rec, now.Add(301*time.Second))
	if sameJSON(later, rec.Applied) {
		t.Error("a quantum later, the step didn't move")
	}
	if v, _ := later[0].Prefixes[0].Rendered(now.Add(301 * time.Second)); v > 7182-301 {
		t.Errorf("valid %d outlasts the %d s left", v, 7182-301)
	}
}

// T-HA-4's unit half: an entry the HA subsystem holds disabled on a standby goes silent, with no
// last RA (a zero router lifetime and deprecated prefixes would drop the hosts' default router, which
// the new active is about to advertise from the same address). The control is the same entry disabled
// by the operator, which does retire.
func TestEntryHeldByHAGoesSilent(t *testing.T) {
	haHeld := func(e *schema.Effective, on bool) {
		v, err := schema.Bool.Normalize(on)
		if err != nil {
			t.Fatal(err)
		}
		e.Managed = schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{
			{Path: "/ipv6/nd", ID: "nd1"}: {"disabled": {Value: v, Owner: "ha"}}}}
	}
	e, s := world(t, t0, nil, append(lanAddrs(), ndRow(nil))...)
	final, rec := Final(Build(e, s), Record{}, t0)
	if len(final) != 1 || final[0].Retiring || final[0].RALifetime == 0 {
		t.Fatalf("the active box advertises: %+v", final)
	}
	// The box becomes the standby: HA holds the row disabled.
	haHeld(e, true)
	d := Build(e, s)
	if !d.Held["lan0"] {
		t.Fatalf("the held row isn't seen as held by HA: %+v", d)
	}
	final, rec = Final(d, rec, t0.Add(time.Second))
	if len(final) != 0 || len(rec.Retiring) != 0 || len(rec.Deprecating) != 0 {
		t.Errorf("a standby sends a last RA: final %+v, record %+v", final, rec)
	}
	// And the box becomes active again: it advertises as before, nothing is left deprecating.
	haHeld(e, false)
	final, rec = Final(Build(e, s), rec, t0.Add(time.Minute))
	if len(final) != 1 || final[0].Retiring || final[0].RALifetime == 0 {
		t.Errorf("back to active: %+v", final)
	}
	for _, p := range final[0].Prefixes {
		if p.Deprecating {
			t.Errorf("prefix %s is deprecating after the hold: %+v", p.Prefix, p)
		}
	}
	// The control: disabled by the operator, the entry is withdrawn as any removed one is.
	e2, s2 := world(t, t0, nil, append(lanAddrs(), ndRow(map[string]any{"disabled": true}))...)
	final, _ = Final(Build(e2, s2), rec, t0.Add(2*time.Minute))
	if len(final) != 1 || !final[0].Retiring || final[0].RALifetime != 0 {
		t.Errorf("an entry the operator disabled must retire: %+v", final)
	}
}
