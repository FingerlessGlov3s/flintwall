# Break checks for the routing fixes. Each
# breaks the fix one way and runs the test that has to notice. The first ones are unit tests, which run
# anywhere: MUTATIONS=routingfixes perl test/lab/mutate.pl. The ones marked lab need VM=root@<address>
# and the field list FW_ES_ONLY (named in the entry), with the VM's SSH and SCP set as run-net-tests.sh
# takes them.
my $c = "internal/bird/conf";
[
 # OSPF-FILTER-1: a filter opened before its chain's function is written puts the function inside it.
 { name => "an OSPF filter is opened before its chain is compiled", file => "$c/ospf.go", unit => "./$c",
   from => "\tinFn, outFn := \"\", \"\"\n", to => "\tinFn, outFn := \"\", \"\"\n" . q|	fmt.Fprintf(&g.filters, "filter %s {\n", inF)| . "\n",
   test => 'TestOSPFChainFilters' },
 { name => "an OSPF instance's filters are never written", file => "$c/ospf.go", unit => "./$c",
   from => "\tg.filters.WriteString(buf.String())\n}", to => "\t_ = buf\n}",
   test => 'TestOSPFChainFilters|TestOSPF' },
 # BGP-REQROUTE-1 and BGP-GUARD-1: a peer's value equal to the default is stored, so it beats its template's.
 { name => "a value equal to the default is dropped from a changed row", file => "internal/commit/candidate.go", unit => "./internal/commit",
   from => "if row.Get(name) == v || (v == f.DefaultValue() && !f.KeepDefault && row.Get(name).IsZero()) {", to => "if row.Get(name) == v || (v == f.DefaultValue() && row.Get(name).IsZero()) {",
   test => 'TestKeepDefaultFieldStaysSet' },
 { name => "a value equal to the default is dropped from an added row", file => "internal/commit/candidate.go", unit => "./internal/commit",
   from => "(v != o.Field(name).DefaultValue() || o.Field(name).KeepDefault) {", to => "(v != o.Field(name).DefaultValue()) {",
   test => 'TestKeepDefaultFieldStaysSetOnAnAddedRow' },
 { name => "a peer's settings are not marked to keep their defaults", file => "internal/schema/routing/bgp.go", unit => "./internal/schema/routing",
   from => "}, keepDefaults(peerSettings())...),", to => "}, peerSettings()...),",
   test => 'TestPeerSettingsKeepTheirDefaults' },
 # lab, FW_ES_ONLY=network-require-route,guard-special-purpose: the peer pass fails with the commit's rule broken.
 { name => "lab: a peer's own network-require-route and guard-special-purpose are dropped as defaults", file => "internal/schema/routing/bgp.go",
   from => "}, keepDefaults(peerSettings())...),", to => "}, peerSettings()...),",
   test => 'TestEveryBGPSetting$' },
 # BGP-GUARD-1: turning the guard on reloads the import, so held routes go.
 { name => "lab: a filter change does not reload the filters", file => "internal/recon/bird/bird.go",
   from => "rrep, err := s.o.Ctl.Do(ctx, \"reload filters all\")", to => "rrep, err := s.o.Ctl.Do(ctx, \"show status\")",
   test => 'TestEveryBGPSetting$' },
 # RPKI-APPLY-1: lab with FW_ES_ONLY=local-address.
 { name => "a cache whose source address changed is not restarted", file => "internal/recon/bird/bird.go", unit => "./internal/recon/bird",
   from => "if rpkiLines(old) != rpkiLines(blk) {", to => "if false {",
   test => 'TestRPKIRestartsOnlyForWhatBIRDDoesNotApply' },
 { name => "lab: the restart of a changed cache is never asked for", file => "internal/recon/bird/bird.go",
   from => "for _, name := range rpkiRestarts(prev, d.Model) {", to => "for _, name := range []string(nil) {",
   test => 'TestEveryRPKISetting$' },
 # BGP-TABLE-1: a table BIRD leaves has its routes removed; lab with FW_ES_ONLY=routing-table.
 { name => "a table BIRD no longer uses keeps its routes", file => "internal/recon/bird/bird.go", unit => "./internal/recon/bird",
   from => "if o.Path != routing.Table.Path || !strings.HasPrefix(name, \"kernel\") || still[o.Name] {", to => "if o.Path != routing.Table.Path || !strings.HasPrefix(name, \"kernel\") {",
   test => 'TestRemovedKernelTables' },
 { name => "lab: the routes of a table BIRD leaves are not flushed", file => "internal/recon/bird/bird.go",
   from => "	if len(gone) == 0 || s.o.FlushTables == nil {", to => "	if true {",
   test => 'TestEveryBGPSetting$' },
 { name => "the flush does not wait for the removed protocols to leave (BIRD 3.2.4 answers configure while they shut down)", file => "internal/recon/bird/bird.go", unit => "./internal/recon/bird",
   from => "	for i := 0; i < 80; i++ {", to => "	for i := 0; i < 0; i++ {",
   test => 'TestWaitProtocolsGone' },
 { name => "lab: the routes of a table a restart leaves are not flushed (BIRD 3.2.4: a BGP routing-table change is a restart)", file => "internal/recon/bird/bird.go",
   from => "				if err := s.flushRemovedTables(ctx, prev, d.Model); err != nil {
					return err
				}
			}
			s.mu.Lock()", to => "			}
			s.mu.Lock()",
   test => 'TestEveryBGPSetting$' },
 # PREFIX-ALIAS-LENGTHS-1
 { name => "alias-lengths isn't held to a network alias's entries at commit", file => "internal/schema/routing/validate_bird.go", unit => "./internal/schema/routing",
   from => "if _, err := ParseMatchPrefix(pp.Masked().String() + l); err != nil {", to => "if _, err := ParseMatchPrefix(pp.Masked().String() + l); err != nil \&\& false {",
   test => 'TestBirdRules' },
 { name => "alias-lengths isn't held to a fetched alias's entries", file => "$c/filter.go", unit => "./$c",
   from => "if _, err := routing.ParseMatchPrefix(s); err != nil {", to => "if false {",
   test => 'TestPrefixListAliasLengths' },
 # BGP-LOCALPORT-1: lab with FW_ES_ONLY=local-port.
 { name => "lab: local-port isn't written", file => "$c/bgp.go",
   from => "local += fmt.Sprintf(\" port %d\", lp)", to => "local += \"\"",
   test => 'TestEveryBGPSetting$' },
 # AUDIT-CODE-1: the refusals of what is not built stay.
 { name => "an http-tls-ca no check reads is accepted", file => "internal/schema/routing/validate.go", unit => "./internal/schema/routing",
   from => "if !c.Row.Get(\"http-tls-ca\").IsZero() {", to => "if false {",
   test => 'TestCheckRules' },
 # AUDIT-CODE-7: D-80 gives the number of BIRD patches.
 { name => "D-80 gives the wrong number of BIRD patches", file => "docs/spec/14-decisions.md", unit => "./test/repo",
   from => "BIRD's nine bugs", to => "BIRD's eight bugs",
   test => 'TestBirdPatchCountMatchesDecision' },
];
