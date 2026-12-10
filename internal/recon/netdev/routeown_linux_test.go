package netdev

import (
	"fmt"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon/dhcp"
	"flintwall.org/flintwall/internal/schema"
)

// ownRouteCase is one family's rows for TestMergedRouteRowsShowTheirOwnHops: a configured default by gwA on
// fw0, a published default by gwB on fw1 at the same distance (the kernel's one multipath route for both),
// and a configured route to other with both gateways, which is the multipath on its own.
type ownRouteCase struct {
	fam        int
	path       string
	def, other string
	gwA, gwB   string
	pub        func(t *testing.T) (fields map[string]any, owner string)
}

const (
	idOwnCfg   = "01J000000000000000000000O1"
	idOwnPub   = "01J000000000000000000000O2"
	idOwnMulti = "01J000000000000000000000O3"
)

// leaseDefault is the default route row a DHCP lease on fw1 with router 192.0.2.2 publishes, made by the
// DHCP client's own code, so the row is the one the box makes.
func leaseDefault(t *testing.T) (map[string]any, string) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/ip/dhcp-client", row(t, o["/ip/dhcp-client"], "01J000000000000000000000OD", map[string]any{"interface": "fw1", "add-default-route": "yes"}))
	})
	l, err := dhcp.ParseLease4(map[string]string{"new_ip_address": "192.0.2.110", "new_subnet_cidr": "24",
		"new_routers": "192.0.2.2", "new_dhcp_lease_time": "3600"}, now)
	if err != nil {
		t.Fatal(err)
	}
	rows, _ := dhcp.Rows4(e.Rows("/ip/dhcp-client")[0], l, now, nil, nil, nil)
	for _, r := range rows {
		if r.Path == "/ip/route" && r.Fields["dst-address"] == "0.0.0.0/0" {
			return r.Fields, r.Owner
		}
	}
	t.Fatalf("the lease published no default route: %v", rows)
	return nil, ""
}

// ownRouteEffective builds the three rows; the published one is in the dynamic layer with its owner.
func ownRouteEffective(t *testing.T, c ownRouteCase) *schema.Effective {
	pubFields, owner := c.pub(t)
	var e *schema.Effective
	e = effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		cfg := map[string]any{"dst-address": c.def, "gateway": []any{c.gwA + "%fw0"}}
		if d, ok := pubFields["distance"]; ok {
			cfg["distance"] = d // the same distance, so the same kernel key: what the lab saw
		}
		b.Put(c.path, row(t, o[c.path], idOwnCfg, cfg))
		b.Put(c.path, row(t, o[c.path], idOwnMulti, map[string]any{"dst-address": c.other, "gateway": []any{c.gwA + "%fw0", c.gwB + "%fw1"}}))
	})
	pk := schema.RowKey{Path: c.path, ID: idOwnPub}
	e.Dynamic = schema.Layer{Rows: map[schema.RowKey]schema.Row{pk: row(t, e.Registry.Object(c.path), idOwnPub, pubFields)},
		RowOwners: map[schema.RowKey]string{pk: owner}}
	return e
}

// kernelFromDesired is the kernel as the reconcile writes it: one route for each wanted route, a hop for each of
// its hops, in order. drop leaves out the hops by an interface (one row's part withdrawn).
func kernelFromDesired(d *RoutesDesired, drop string) []KernelRoute {
	var out []KernelRoute
	for _, s := range d.Routes {
		r := KernelRoute{Key: s.Key, Table: s.Table, Dst: s.Dst, Metric: s.Metric, Type: "unicast", Proto: s.Proto, Scope: scopeGlobal}
		for _, h := range s.Hops {
			if h.Dev != drop {
				r.Hops = append(r.Hops, KernelHop{Gw: h.Addr, Dev: h.Dev, Weight: h.Weight})
			}
		}
		if len(r.Hops) > 0 {
			out = append(out, r)
		}
	}
	return out
}

// statusByID reads every row's status through the listing, and checks each against the row asked alone.
func statusByID(t *testing.T, rt *Routes, e *schema.Effective, path string) map[string]map[string]any {
	t.Helper()
	rows := e.Rows(path)
	out := map[string]map[string]any{}
	for i, a := range rt.StatusRows(t.Context(), path, rows) {
		if a.Err != nil {
			t.Fatal(a.Err)
		}
		alone, err := rt.Status(t.Context(), rows[i])
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(alone, a.Status) {
			t.Errorf("%s: listing %v, alone %v", rows[i].ID, a.Status, alone)
		}
		out[rows[i].ID] = a.Status
	}
	return out
}

// want is what a row's status must say of its kernel route, from what the test put in the kernel.
type ownWant struct {
	installed bool
	gw, dev   string
	ifaces    []string
	hops      []string
	shared    []string
	ecmp      bool
}

func checkOwn(t *testing.T, name string, st map[string]any, w ownWant) {
	t.Helper()
	got := ownWant{installed: st["installed"] == true, gw: fmt.Sprint(st["immediate-gw"]), dev: fmt.Sprint(st["immediate-interface"]),
		ifaces: st["hop-interfaces"].([]string), hops: st["next-hops"].([]string), shared: st["shared-next-hops"].([]string), ecmp: st["ecmp"] == true}
	if !reflect.DeepEqual(got, w) {
		t.Errorf("%s:\n got  %+v\n want %+v", name, got, w)
	}
}

func hopWord(gw, dev string) string { return "via " + gw + " dev " + dev + " weight 1" }

// The lab (m8 lab 6 finding 4, lab 7 finding 3): a lease's default route and the management default at
// the same distance are one multipath route in the kernel, and the lease's row showed that whole route,
// immediate-interface eth0 and the management gateway, as its own. Each row shows its own next hops, the
// other row's apart in shared-next-hops; the row whose gateways are the whole route (control) shows it
// whole, ecmp. Deny: with the lease's hop out of the kernel, the lease's row is not installed while the
// other still is. IPv4 with the DHCP client's real row, IPv6 with an addon's published default.
func TestMergedRouteRowsShowTheirOwnHops(t *testing.T) {
	links := map[string]LinkInfo{
		"fw0": {Index: 5, Name: "fw0", Kind: "dummy", MTU: 1500, Up: true, Running: true},
		"fw1": {Index: 6, Name: "fw1", Kind: "dummy", MTU: 1500, Up: true, Running: true},
	}
	for _, c := range []ownRouteCase{
		{fam: 4, path: "/ip/route", def: "0.0.0.0/0", other: "198.51.100.0/24", gwA: "203.0.113.1", gwB: "192.0.2.2", pub: leaseDefault},
		{fam: 6, path: "/ipv6/route", def: "::/0", other: "2001:db8:5::/48", gwA: "2001:db8::1", gwB: "fe80::2",
			pub: func(*testing.T) (map[string]any, string) {
				return map[string]any{"dst-address": "::/0", "gateway": []any{"fe80::2%fw1"}}, "addon:demo"
			}},
	} {
		t.Run(fmt.Sprintf("ipv%d", c.fam), func(t *testing.T) {
			e := ownRouteEffective(t, c)
			_, rt, _ := fakeSubsystems(t)
			ds, err := rt.Desired(e)
			if err != nil {
				t.Fatal(err)
			}
			d := ds.(*RoutesDesired)
			merged := 0
			for _, s := range d.Routes {
				if len(s.Rows) == 2 && s.Dst.Bits() == 0 {
					merged++
				}
			}
			if merged != 1 {
				t.Fatalf("the two defaults are not one wanted route (%d merged): the case the lab saw is not built; %+v", merged, d.Routes)
			}
			rt.k.lastRoutes.Store(d)

			fakeKernel(t, links, nil, kernelFromDesired(d, ""), nil)
			st := statusByID(t, rt, e, c.path)
			a, b := hopWord(c.gwA, "fw0"), hopWord(c.gwB, "fw1")
			checkOwn(t, "configured default", st[idOwnCfg], ownWant{true, c.gwA, "fw0", []string{"fw0"}, []string{a}, []string{b}, false})
			checkOwn(t, "published default", st[idOwnPub], ownWant{true, c.gwB, "fw1", []string{"fw1"}, []string{b}, []string{a}, false})
			checkOwn(t, "a row that is the multipath (control)", st[idOwnMulti], ownWant{true, c.gwA, "fw0", []string{"fw0", "fw1"}, []string{a, b}, []string{}, true})
			for _, id := range []string{idOwnCfg, idOwnPub} {
				if st[id]["active"] != true {
					t.Errorf("%s: not active, %v", id, st[id]["inactive-reason"])
				}
			}

			// Deny: the published row's hop is out of the kernel; its row says so, the other row stands alone.
			fakeKernel(t, links, nil, kernelFromDesired(d, "fw1"), nil)
			st = statusByID(t, rt, e, c.path)
			if st[idOwnPub]["installed"] != false || st[idOwnPub]["active"] != false || st[idOwnPub]["immediate-interface"] == "fw0" {
				t.Errorf("published default with its hop out of the kernel: installed %v active %v interface %v", st[idOwnPub]["installed"], st[idOwnPub]["active"], st[idOwnPub]["immediate-interface"])
			}
			checkOwn(t, "configured default, alone in the kernel", st[idOwnCfg], ownWant{true, c.gwA, "fw0", []string{"fw0"}, []string{a}, []string{}, false})
		})
	}
}

// An IPv6 route the kernel keeps as two routes with one key, one for each interface (A-5361): each row
// pairs with the one by its own interface, whichever the index kept first. A single row whose route is
// kept beside another interface's route of the same key pairs with its own too. The configured row
// first, so the published row's route is the one left beside it (and then the other way round).
func TestRowsPairWithTheirOwnRouteBesideAnother(t *testing.T) {
	links := map[string]LinkInfo{
		"fw0": {Index: 5, Name: "fw0", Kind: "dummy", MTU: 1500, Up: true, Running: true},
		"fw1": {Index: 6, Name: "fw1", Kind: "dummy", MTU: 1500, Up: true, Running: true},
	}
	c := ownRouteCase{fam: 6, path: "/ipv6/route", def: "::/0", other: "2001:db8:5::/48", gwA: "2001:db8::1", gwB: "fe80::2",
		pub: func(*testing.T) (map[string]any, string) {
			return map[string]any{"dst-address": "::/0", "gateway": []any{"fe80::2%fw1"}}, "addon:demo"
		}}
	e := ownRouteEffective(t, c)
	_, rt, _ := fakeSubsystems(t)
	ds, err := rt.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	d := ds.(*RoutesDesired)
	rt.k.lastRoutes.Store(d)
	// Split each wanted route into one route for each hop, the way the kernel keeps routes it can't merge.
	var split []KernelRoute
	for _, r := range kernelFromDesired(d, "") {
		for _, h := range r.Hops {
			one := r
			one.Hops = []KernelHop{h}
			split = append(split, one)
		}
	}
	for _, order := range []string{"fw0 first", "fw1 first"} {
		list := append([]KernelRoute(nil), split...)
		if order == "fw1 first" {
			for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
				list[i], list[j] = list[j], list[i]
			}
		}
		fakeKernel(t, links, nil, list, nil)
		st := statusByID(t, rt, e, c.path)
		a, b := hopWord(c.gwA, "fw0"), hopWord(c.gwB, "fw1")
		checkOwn(t, order+": configured default", st[idOwnCfg], ownWant{true, c.gwA, "fw0", []string{"fw0"}, []string{a}, []string{}, false})
		checkOwn(t, order+": published default", st[idOwnPub], ownWant{true, c.gwB, "fw1", []string{"fw1"}, []string{b}, []string{}, false})
		// The row with both gateways, kept as two routes: it pairs with whichever has a hop of its own, as before.
		if st[idOwnMulti]["installed"] != true {
			t.Errorf("%s: the two-gateway row is not installed", order)
		}
	}

	// A single row (no merging): the kernel holds its key on fw0 from elsewhere, and the row's own route on
	// fw1 beside it. Control: with no route on fw1, it reads the one under the key, as it did.
	e1 := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put(c.path, row(t, o[c.path], idOwnCfg, map[string]any{"dst-address": "2001:db8:7::/48", "gateway": []any{"fe80::2%fw1"}}))
	})
	ds1, err := rt.Desired(e1)
	if err != nil {
		t.Fatal(err)
	}
	d1 := ds1.(*RoutesDesired)
	rt.k.lastRoutes.Store(d1)
	s := d1.Routes[0]
	other := KernelRoute{Key: s.Key, Table: s.Table, Dst: s.Dst, Metric: s.Metric, Type: "unicast", Proto: s.Proto, Hops: []KernelHop{{Gw: netip.MustParseAddr("fe80::9"), Dev: "fw0", Weight: 1}}}
	mine := other
	mine.Hops = []KernelHop{{Gw: netip.MustParseAddr("fe80::2"), Dev: "fw1", Weight: 1}}
	fakeKernel(t, links, nil, []KernelRoute{other, mine}, nil)
	checkOwn(t, "single row beside another interface's route", statusByID(t, rt, e1, c.path)[idOwnCfg],
		ownWant{true, "fe80::2", "fw1", []string{"fw1"}, []string{hopWord("fe80::2", "fw1")}, []string{}, false})
	fakeKernel(t, links, nil, []KernelRoute{other}, nil)
	checkOwn(t, "single row, only another's route under the key (control: as before)", statusByID(t, rt, e1, c.path)[idOwnCfg],
		ownWant{true, "fe80::9", "fw0", []string{"fw0"}, []string{hopWord("fe80::9", "fw0")}, []string{}, false})
}
