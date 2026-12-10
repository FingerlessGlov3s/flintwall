package netdev

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// T-MGMT-3 (A-5133): the boot's management address and defaults, kept as the boot set them with
// management-from=boot and taken away with config. The expected ops are written here from the decision:
// boot mode never replaces, conflicts over or fails a commit for them, and puts them back when they are
// gone; config mode removes them once nothing wants them, after the config's own default is in. Each case
// runs on IPv4 and IPv6.

func TestParseBootRecord(t *testing.T) {
	conf := "MGMT_PORT=name:eth0\nMGMT_IPV4=192.0.2.10/24\nMGMT_GATEWAY4=192.0.2.1\nMGMT_IPV6=2001:db8::10/64\nMGMT_GATEWAY6=2001:db8::1\nDNS=192.0.2.53\n"
	r := ParseBootRecord(conf, "eth0\n")
	if r.Port != "eth0" || len(r.Addrs) != 2 || len(r.Gateways) != 2 {
		t.Fatalf("%+v", r)
	}
	// A family from DHCP or SLAAC: no address, and its gateway goes with it, as net-apply sets none then.
	r = ParseBootRecord("MGMT_IPV4=dhcp\nMGMT_GATEWAY4=192.0.2.1\nMGMT_IPV6=2001:db8::10/64\nMGMT_GATEWAY6=2001:db8::1\n", "eth0")
	if len(r.Addrs) != 1 || !r.Addrs[0].Addr().Is6() || len(r.Gateways) != 1 || !r.Gateways[0].Is6() {
		t.Errorf("dhcp IPv4: %+v", r)
	}
	r = ParseBootRecord("MGMT_IPV4=192.0.2.10/24\nMGMT_GATEWAY4=192.0.2.1\nMGMT_IPV6=auto\nMGMT_GATEWAY6=2001:db8::1\n", "eth0")
	if len(r.Addrs) != 1 || !r.Addrs[0].Addr().Is4() || len(r.Gateways) != 1 || !r.Gateways[0].Is4() {
		t.Errorf("SLAAC IPv6: %+v", r)
	}
	// A gateway of the wrong family, or with a zone, is not a gateway.
	r = ParseBootRecord("MGMT_IPV4=192.0.2.10/24\nMGMT_GATEWAY4=2001:db8::1\nMGMT_IPV6=2001:db8::10/64\nMGMT_GATEWAY6=fe80::1%eth0\n", "eth0")
	if len(r.Gateways) != 0 {
		t.Errorf("wrong family or zone taken: %+v", r)
	}
	// No port found: no record.
	if r := ParseBootRecord(conf, " "); r.Port != "" || len(r.Addrs) != 0 {
		t.Errorf("no port: %+v", r)
	}
}

var testRecord = BootRecord{Port: "wan", Addrs: []netip.Prefix{p("198.51.100.10/24"), p("2001:db8:1::10/64")}, Gateways: []netip.Addr{a("198.51.100.1"), a("2001:db8:1::1")}}

func bootRecordKernel(rec BootRecord) *Kernel {
	return &Kernel{terminalLost: map[string]time.Time{}, terminalSeen: map[string]bool{},
		BootRecord: func() (BootRecord, bool) { return rec, true }}
}

func mgmtEffective(t *testing.T, mode string, addrRows ...string) *schema.Effective {
	return effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		if mode != "" {
			b.Put("/ip/settings", row(t, o["/ip/settings"], schema.SingletonID, map[string]any{"management-from": mode}))
		}
		for i, ad := range addrRows {
			b.Put("/ip/address", row(t, o["/ip/address"], "01J0000000000000000000010"+string(rune('0'+i)), map[string]any{"address": ad, "interface": "wan"}))
		}
	})
}

func TestBootAddressesDesired(t *testing.T) {
	s := &Addresses{k: bootRecordKernel(testRecord)}
	// boot, the default: the record's addresses, as the boot set them.
	for _, mode := range []string{"", "boot"} {
		got, err := s.Desired(mgmtEffective(t, mode))
		if err != nil {
			t.Fatal(err)
		}
		d := got.(AddrsDesired)
		var keys []string
		for _, x := range d.Addrs {
			if !x.Boot {
				t.Errorf("%q: a spec that isn't the boot's: %+v", mode, x)
			}
			if x.V6() != x.NoDAD || (!x.V6() && x.Broadcast != "auto") {
				t.Errorf("%q: not as net-apply sets it: %+v", mode, x)
			}
			keys = append(keys, x.Key())
		}
		if !slices.Equal(keys, []string{"198.51.100.10/24 on wan", "2001:db8:1::10/64 on wan"}) || len(d.Drop) != 0 {
			t.Errorf("%q: addrs %v drop %v", mode, keys, d.Drop)
		}
	}
	// A row for the same address wins: one spec, the row's.
	got, _ := s.Desired(mgmtEffective(t, "boot", "198.51.100.10/24"))
	d := got.(AddrsDesired)
	n := 0
	for _, x := range d.Addrs {
		if x.Key() == "198.51.100.10/24 on wan" {
			n++
			if x.Boot {
				t.Error("the boot's spec, not the row's")
			}
		}
	}
	if n != 1 {
		t.Errorf("%d specs for the address", n)
	}
	// config: nothing of the record's wanted, and both in Drop.
	got, _ = s.Desired(mgmtEffective(t, "config", "198.51.100.10/24"))
	d = got.(AddrsDesired)
	for _, x := range d.Addrs {
		if x.Boot {
			t.Errorf("config mode has a boot spec: %+v", x)
		}
	}
	if !slices.Equal(d.Drop, []string{"198.51.100.10/24 on wan", "2001:db8:1::10/64 on wan"}) {
		t.Errorf("drop: %v", d.Drop)
	}
	// No record: nothing at all, either mode (the control for the two above).
	none := &Addresses{k: &Kernel{}}
	for _, mode := range []string{"boot", "config"} {
		got, _ := none.Desired(mgmtEffective(t, mode))
		if d := got.(AddrsDesired); len(d.Addrs) != 0 || len(d.Drop) != 0 {
			t.Errorf("%s with no record: %+v", mode, d)
		}
	}
}

func TestBootAddressesPlan(t *testing.T) {
	s := &Addresses{}
	specs := bootAddrSpecs(testRecord)
	for _, x := range specs {
		x := x
		key := x.Key()
		info := AddrInfo{Addr: x.Addr, Iface: "wan", Scope: scopeGlobal, Flags: ifaPermanent, Preferred: -1, Valid: -1}
		if x.V6() {
			info.Flags |= ifaNoDAD
		} else {
			info.Broadcast = autoBroadcast(&x)
		}
		actual := func(i AddrInfo, owned bool) *AddrsActual {
			a := &AddrsActual{Addrs: map[string]AddrInfo{key: i}, Ifaces: map[string]IfState{"wan": {MTU: 1500, Up: true}}, Owned: map[string]OwnedAddr{}, Now: baseTime, Boot: "b1"}
			if owned {
				a.Owned[key] = OwnedAddr{Preferred: -1, Valid: -1, At: baseTime, Boot: "b1"}
			}
			return a
		}
		boot := AddrsDesired{Addrs: []AddrSpec{x}}
		// As the boot set it: nothing.
		if ops := s.Plan(boot, actual(info, false)); len(ops) != 0 {
			t.Errorf("%s as set: %v", key, kinds(ops))
		}
		// Different from what the record says (no broadcast, DAD on): still nothing, never a replace.
		odd := info
		odd.Broadcast, odd.Flags = "", ifaPermanent
		if ops := s.Plan(boot, actual(odd, false)); len(ops) != 0 {
			t.Errorf("%s differing: %v", key, kinds(ops))
		}
		// The control: a row's spec with the same difference is replaced.
		rowSpec := x
		rowSpec.Boot = false
		if ops := s.Plan(AddrsDesired{Addrs: []AddrSpec{rowSpec}}, actual(odd, true)); len(ops) != 1 || ops[0].Data.(addrAction).Do != "replace" {
			t.Errorf("%s control: %v", key, kinds(ops))
		}
		// Gone: put back.
		gone := actual(info, false)
		delete(gone.Addrs, key)
		if ops := s.Plan(boot, gone); len(ops) != 1 || ops[0].Kind != "create" {
			t.Errorf("%s gone: %v", key, kinds(ops))
		}
		// Verify: gone is said, and never fails a commit; differing is not drift at all.
		if dr := verifyAddrs(boot, gone); len(dr) != 1 || dr[0].MustHold {
			t.Errorf("%s verify gone: %+v", key, dr)
		}
		if dr := verifyAddrs(boot, actual(odd, false)); len(dr) != 0 {
			t.Errorf("%s verify differing: %+v", key, dr)
		}

		// config: the address no row wants is removed, owned or not.
		cfg := AddrsDesired{Drop: []string{key}}
		for _, owned := range []bool{false, true} {
			ops := s.Plan(cfg, actual(info, owned))
			if len(ops) != 1 || ops[0].Kind != "remove" || !ops[0].Remove || ops[0].Object != key {
				t.Errorf("%s config, owned %v: %v", key, owned, kinds(ops))
			}
		}
		// A row that wants it keeps it (the near miss).
		cfg.Addrs = []AddrSpec{rowSpec}
		for _, op := range s.Plan(cfg, actual(info, true)) {
			if op.Remove {
				t.Errorf("%s: removed although a row wants it", key)
			}
		}
		// Without Drop, an address that isn't owned is never touched: the control for the removal.
		if ops := s.Plan(AddrsDesired{}, actual(info, false)); len(ops) != 0 {
			t.Errorf("%s with no Drop: %v", key, kinds(ops))
		}
	}
}

func TestBootRoutesDesired(t *testing.T) {
	keys := func(d *RoutesDesired) (out []string) {
		for _, r := range d.Routes {
			if r.Kind == kindBoot {
				out = append(out, r.Key)
			}
		}
		return
	}
	s := &Routes{k: bootRecordKernel(testRecord)}
	got, err := s.Desired(mgmtEffective(t, "boot"))
	if err != nil {
		t.Fatal(err)
	}
	d := got.(*RoutesDesired)
	want := []string{routeKey(254, p("0.0.0.0/0"), 0), routeKey(254, p("::/0"), 1024)}
	if !slices.Equal(keys(d), want) || d.DropBoot {
		t.Errorf("boot: %v drop %v, want %v", keys(d), d.DropBoot, want)
	}
	for _, r := range d.Routes {
		if r.Kind == kindBoot && (r.Proto != protoBootMgmt || !r.Dynamic || r.Hops[0].Dev != "wan") {
			t.Errorf("boot route %+v", r)
		}
	}
	got, _ = s.Desired(mgmtEffective(t, "config"))
	d = got.(*RoutesDesired)
	if len(keys(d)) != 0 || !d.DropBoot {
		t.Errorf("config: %v drop %v", keys(d), d.DropBoot)
	}
	// No record, boot mode: no boot routes and nothing dropped.
	got, _ = (&Routes{k: &Kernel{}}).Desired(mgmtEffective(t, "boot"))
	if d := got.(*RoutesDesired); len(keys(d)) != 0 || d.DropBoot {
		t.Errorf("no record: %v %v", keys(d), d.DropBoot)
	}
}

func bootKernelRoute(gw string, metric uint32) KernelRoute {
	dst := "0.0.0.0/0"
	if a(gw).Is6() {
		dst = "::/0"
	}
	r := kernelOf(dst, gw, "wan")
	r.Metric, r.Proto = metric, protoBootMgmt
	return r
}

func notOwned(a *RoutesActual) *RoutesActual { a.Owned = map[string]bool{}; return a }

func TestBootRoutesPlan(t *testing.T) {
	s := &Routes{k: &Kernel{terminalLost: map[string]time.Time{}, terminalSeen: map[string]bool{}}}
	for _, fam := range []struct {
		name, gw, other, cfgDst string
		metric                  uint32
	}{{"IPv4", "198.51.100.1", "198.51.100.2", "0.0.0.0/0", 0}, {"IPv6", "2001:db8:1::1", "2001:db8:1::2", "::/0", 1024}} {
		t.Run(fam.name, func(t *testing.T) {
			var bs RouteSpec
			for _, r := range bootRouteSpecs(testRecord) {
				if r.Dst.Addr().Is6() == a(fam.gw).Is6() {
					bs = r
				}
			}
			boot := &RoutesDesired{Routes: []RouteSpec{bs}}
			// As the boot wrote it: no write, nothing removed.
			for _, op := range s.Plan(boot, notOwned(actualWith(bootKernelRoute(fam.gw, fam.metric)))) {
				if op.Kind != "adopt" {
					t.Errorf("as written: %v", kinds(s.Plan(boot, notOwned(actualWith(bootKernelRoute(fam.gw, fam.metric))))))
				}
			}
			// Someone changed it (another gateway, our key): no conflict, no update.
			if ops := s.Plan(boot, notOwned(actualWith(bootKernelRoute(fam.other, fam.metric)))); len(ops) != 0 {
				t.Errorf("changed: %v", kinds(ops))
			}
			// The control: a static spec on the same key is a conflict.
			st := bs
			st.Kind, st.Proto, st.Dynamic = "static", protoStatic, false
			theirs := bootKernelRoute(fam.other, fam.metric)
			theirs.Proto = protoStatic
			if ops := s.Plan(&RoutesDesired{Routes: []RouteSpec{st}}, notOwned(actualWith(theirs))); len(ops) != 1 || ops[0].Kind != "conflict" {
				t.Errorf("control: %v", kinds(ops))
			}
			// Gone: put back.
			if ops := s.Plan(boot, actualWith()); len(ops) != 1 || ops[0].Kind != "create" {
				t.Errorf("gone: %v", kinds(ops))
			}
			// Verify: differing is no drift; gone is drift that doesn't fail a commit.
			if dr := verifyRoutes(boot, notOwned(actualWith(bootKernelRoute(fam.other, fam.metric)))); len(dr) != 0 {
				t.Errorf("verify differing: %+v", dr)
			}
			for _, dr := range verifyRoutes(boot, actualWith()) {
				if dr.MustHold {
					t.Errorf("verify gone holds a commit: %+v", dr)
				}
			}

			// config: the config's own default (distance 1, metric 1000) goes in, then the boot's goes.
			cfg := spec(fam.cfgDst, 1000, 30, 10, hop(fam.gw, "wan"))
			drop := &RoutesDesired{Routes: []RouteSpec{cfg}, DropBoot: true}
			ops := s.Plan(drop, notOwned(actualWith(bootKernelRoute(fam.gw, fam.metric))))
			bootKey := routeKey(254, p(fam.cfgDst), fam.metric)
			ci, ri := -1, -1
			for i, op := range ops {
				if op.Object == cfg.Key && !op.Remove {
					ci = i
				}
				if op.Object == bootKey && op.Remove {
					ri = i
				}
			}
			if ci < 0 || ri < 0 {
				t.Fatalf("config mode: %v", kinds(ops))
			}
			// Forward ops run before reverse ones, so the order of the list doesn't matter, but the removal
			// must be a reverse op and the add a forward one.
			if ops[ci].Remove || !ops[ri].Remove {
				t.Errorf("directions: %+v / %+v", ops[ci], ops[ri])
			}
			// The near misses: without DropBoot, and a route of protocol boot (3) with DropBoot, stay.
			for _, op := range s.Plan(&RoutesDesired{Routes: []RouteSpec{cfg}}, notOwned(actualWith(bootKernelRoute(fam.gw, fam.metric)))) {
				if op.Remove {
					t.Errorf("removed with no DropBoot: %+v", op)
				}
			}
			plain := bootKernelRoute(fam.gw, fam.metric)
			plain.Proto = protoBoot
			for _, op := range s.Plan(drop, notOwned(actualWith(plain))) {
				if op.Remove {
					t.Errorf("an operator's proto boot route removed: %+v", op)
				}
			}
		})
	}
}
