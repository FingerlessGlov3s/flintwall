# Break checks for the WAN check (A-5582, A-5583): the DHCP client's default-route-check, the PPPoE client's
# add-default-route default and schema version 9's migration, hold-down measured from going down, and the flush
# running for a check's withdrawal alone.
#   MUTATIONS=wancheck perl test/lab/mutate.pl
my $net = "internal/recon/netdev";
my $sch = "internal/schema";
[
 { name => "version 9 leaves a DHCP client's check-gateway where it was", file => "$sch/migrate_v9.go", unit => "./$sch",
   from => 'if err := migrateTable(objects, renamesV9); err != nil {', to => 'if err := migrateTable(objects, nil); err != nil {',
   test => 'TestMigrateV9RenamesAndPins' },
 { name => "version 9 pins nothing on a PPPoE row that never said", file => "$sch/migrate_v9.go", unit => "./$sch",
   from => 'if _, set := f["add-default-route"]; !set {', to => 'if _, set := f["add-default-route"]; set {',
   test => 'TestMigrateV9RenamesAndPins' },
 { name => "version 9 pins every PPPoE row, over a stored yes", file => "$sch/migrate_v9.go", unit => "./$sch",
   from => 'if _, set := f["add-default-route"]; !set {', to => 'if _, set := f["add-default-route"]; true || set {',
   test => 'TestMigrateV9RenamesAndPins' },
 { name => "the text import pins nothing on a PPPoE row", file => "$sch/migrate_v9.go", unit => "./$sch",
   from => 'path == v9PPPoE && !set {', to => 'path == v9PPPoE && set {',
   test => 'TestMigrateTextRowV9' },
 { name => "a staged edit of an existing PPPoE row is pinned", file => "$sch/migrate_v9.go", unit => "./$sch",
   from => 'c.Set != nil && locate(c.ID) == "" {', to => 'c.Set != nil {',
   test => 'TestStagedV9' },
 { name => "a staged change keeps the old name", file => "$sch/migrate_v9.go", unit => "./$sch",
   from => 'if c.Path == "/ip/dhcp-client" {', to => 'if false {',
   test => 'TestStagedV9' },
 { name => "a PPPoE client defaults to no default route", file => "$sch/ppp/ppp.go", unit => "./$sch/ppp",
   from => 'routeFields4(true),', to => 'routeFields4(false),',
   test => 'TestWANClientsDefaultRouteDefaults' },
 { name => "an L2TP client defaults to a default route", file => "$sch/ppp/l2tp.go", unit => "./$sch/ppp",
   from => 'routeFields4(false),', to => 'routeFields4(true),',
   test => 'TestWANClientsDefaultRouteDefaults' },
 { name => "a check's drives list ignores a DHCP client's default-route-check", file => "$sch/routing/validate.go", unit => "./$sch/routing",
   from => 'if r.Get("default-route-check").Str() == id && !r.Get("disabled").Bool() {', to => 'if r.Get("check-gateway").Str() == id && !r.Get("disabled").Bool() {',
   test => 'TestCheckAgainstItsRoute' },
 { name => "hold-down runs from the last failure, not from going down", file => "$net/checks.go", unit => "./$net",
   from => "		if r.state != \"down\" {
			r.downAt = res.At
		}
", to => "		r.downAt = res.At
",
   test => 'TestHoldDownRunsFromGoingDown' },
 { name => "hold-down is ignored", file => "$net/checks.go", unit => "./$net",
   from => 'if r.state != "down" || r.spec.HoldDown == 0 || res.At.Sub(r.downAt) >= r.spec.HoldDown {', to => 'if true {',
   test => 'TestHoldDownRunsFromGoingDown|TestCheckThresholds' },
 { name => "a DHCP default's check is ignored by the lab-held hold-down", file => "internal/recon/dhcp/model.go",
   from => 'if c := r.Get("default-route-check").Str(); c != "" {', to => 'if c := ""; c != "" {',
   test => 'TestDHCPDefaultHoldDownFlap' },
 { name => "a lost link flushes nothing", file => "$net/routes.go", unit => "./$net",
   from => 'if r.FlushOnWithdraw && owned && !a.LinkFlushed[r.Key] && res.Reason != "check-failed" {', to => 'if false && r.FlushOnWithdraw && owned && !a.LinkFlushed[r.Key] && res.Reason != "check-failed" {',
   test => 'TestLinkLossFlushIsPlannedOnce' },
 { name => "a lost link is flushed on every pass", file => "$net/routes.go", unit => "./$net",
   from => 'if r.FlushOnWithdraw && owned && !a.LinkFlushed[r.Key] && res.Reason != "check-failed" {', to => 'if r.FlushOnWithdraw && owned && res.Reason != "check-failed" {',
   test => 'TestLinkLossFlushIsPlannedOnce' },
 { name => "an interface taken down is not a lost link", file => "$net/routes.go", unit => "./$net",
   from => 'if up, ok := rs.w.Links[dev]; ok && !up {', to => 'if up, ok := rs.w.Links[dev]; ok && up {',
   test => 'TestLinkLossFlushIsPlannedOnce' },
 { name => "a lost carrier is not a lost link", file => "$net/routes.go", unit => "./$net",
   from => 'if h.Flags&(flagLinkdown|flagDead) == 0 {
				return nil', to => 'if true {
				return nil',
   test => 'TestLinkLossFlushIsPlannedOnce' },
 { name => "the link-loss flush is never run", file => "$net/routes_linux.go",
   from => 'job := flushJobFor(x.Flush, x.FlushFamily, x.D.NATKeep, only, !x.FlushAll, links)
		job.Sels = x.Sels
		flush(key, job)
		s.k.markLinkFlushed(key, true)', to => '_, _ = only, links
		s.k.markLinkFlushed(key, true)',
   test => 'TestWANLinkDownFlush' },
]
