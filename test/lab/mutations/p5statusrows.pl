# Break checks for the status listing hooks.
# Run with MUTATIONS=p5statusrows perl test/lab/mutate.pl. The netdev ones run on a net VM (VM=root@<address>)
# with a row count in /root/.fw-status-lab, which the lab test reads; the rest are unit tests.
[
 # Routing.
 { name => "a routing listing dumps BIRD's protocols for each row", file => "internal/recon/bird/status.go", unit => "./internal/recon/bird",
   from => "\tif !l.psRead {", to => "\tif true {",
   test => 'TestStatusRowsAnswersWhatRowStatusDoes' },
 { name => "a routing listing counts a table's routes for each instance", file => "internal/recon/bird/status.go", unit => "./internal/recon/bird",
   from => "\tif _, done := l.countOK[table]; !done {", to => "\tif true {",
   test => 'TestStatusRowsAnswersWhatRowStatusDoes' },
 { name => "a routing listing answers every row from the first", file => "internal/recon/bird/status.go", unit => "./internal/recon/bird",
   from => "\t\tout[i].Status, out[i].Err = s.rowStatus(ctx, r, l)", to => "\t\tout[i].Status, out[i].Err = s.rowStatus(ctx, rows[0], l)\n\t\t_ = r",
   test => 'TestStatusRowsAnswersWhatRowStatusDoes' },

 # Firewall.
 { name => "a firewall listing reads the counters for each row", file => "internal/recon/fw/views.go", unit => "./internal/recon/fw",
   from => "\tif !l.read {", to => "\tif true {",
   test => 'TestStatusRowsAnswersWhatRowStatusDoes' },
 { name => "a firewall listing answers a row from another's counters", file => "internal/recon/fw/views.go", unit => "./internal/recon/fw",
   from => "\t\tout[i].Status, out[i].Err = s.rowStatusIn(ctx, r, l)", to => "\t\tout[i].Status, out[i].Err = s.rowStatusIn(ctx, rows[0], l)\n\t\t_ = r",
   test => 'TestStatusRowsAnswersWhatRowStatusDoes' },

 # Router advertisements.
 { name => "an ND listing validates the config for each row", file => "internal/recon/ra/ra.go", unit => "./internal/recon/ra",
   from => "if w.byRow == nil || w.e != e {", to => "if true {",
   test => 'TestStatusRowsWarningsOfEachRow' },
 { name => "an ND row takes another row's warnings", file => "internal/recon/ra/ra.go", unit => "./internal/recon/ra",
   from => "w.byRow[schema.RowKey{Path: row.Path(), ID: row.ID}]", to => "w.byRow[schema.RowKey{Path: row.Path(), ID: \"nd0000\"}]",
   test => 'TestStatusRowsWarningsOfEachRow' },

 # NTP.
 { name => "an NTP listing runs chronyc's source lists for each row", file => "internal/recon/chrony/chrony.go", unit => "./internal/recon/chrony",
   from => "\tif r.read {\n\t\treturn\n\t}", to => "",
   test => 'TestStatusRowsReadsTheSourceListsOnce' },
 { name => "an NTP listing answers a row from another's selection data", file => "internal/recon/chrony/chrony.go", unit => "./internal/recon/chrony",
   from => "\tsel := index(reads.sel, 1)", to => "\tsel := index(reads.sel, 0)",
   test => 'TestStatusRowsReadsTheSourceListsOnce' },

 # Netdev, on a VM.
 { name => "a link listing reads the links for each row", file => "internal/recon/netdev/status_linux.go", unit => "./internal/recon/netdev", on_vm => 1,
   from => "\tif !l.read {", to => "\tif true {",
   test => 'TestStatusRowsLab' },
 { name => "a link listing reads the address table for each row", file => "internal/recon/netdev/status_linux.go", unit => "./internal/recon/netdev", on_vm => 1,
   from => "\tif !l.addrsOK {", to => "\tif true {",
   test => 'TestStatusRowsLab' },
 { name => "a link listing reads the neighbour table for each row", file => "internal/recon/netdev/status_linux.go", unit => "./internal/recon/netdev", on_vm => 1,
   from => "\tif !l.neighsOK {", to => "\tif true {",
   test => 'TestStatusRowsLab' },
 { name => "a rule listing lists the kernel's rules for each row", file => "internal/recon/netdev/routes_linux.go", unit => "./internal/recon/netdev", on_vm => 1,
   from => "\t\tout[i].Status, out[i].Err = s.ruleStatus(r, sh)", to => "\t\tsh, _ = s.readRules()\n\t\tout[i].Status, out[i].Err = s.ruleStatus(r, sh)",
   test => 'TestStatusRowsLab' },
 { name => "a route listing counts a table's routes as zero", file => "internal/recon/netdev/routes_linux.go", unit => "./internal/recon/netdev", on_vm => 1,
   from => "\tout[r.Table] = c\n", to => "",
   test => 'TestStatusRowsLab' },
]
