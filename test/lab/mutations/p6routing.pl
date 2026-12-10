# Break checks for the routing fixes. Run with MUTATIONS=p6routing perl test/lab/mutate.pl
# All of them run as unit tests, so no VM is needed.
[
 { name => "a placeholder forgets the prefixes a second protocol asked for", file => "internal/bird/conf/bgp.go", unit => "./internal/bird/conf",
   from => "g.ph[k][p] = true", to => "_ = p",
   test => 'TestPlaceholdersAreSharedByTable' },
 { name => "iBGP's ROV line tests the empty path's last AS", file => "internal/bird/conf/bgp.go", unit => "./internal/bird/conf",
   from => "		if ext {
			w(\"if roa_check(fw_roa%d, net, bgp_path.last) = ROA_INVALID then reject;\", fam)", to => "		if true {
			w(\"if roa_check(fw_roa%d, net, bgp_path.last) = ROA_INVALID then reject;\", fam)",
   test => 'TestROVOnIBGPChecksEmptyPathAgainstLocalAS' },
 { name => "static ROAs alone do not turn rov on", file => "internal/bird/conf/bgp.go", unit => "./internal/bird/conf",
   from => "len(g.rows(routing.RPKIPath)) == 0 && len(g.rows(routing.ROAPath)) == 0", to => "len(g.rows(routing.RPKIPath)) == 0 && true",
   test => 'TestROVWithStaticROAsAlone' },
 { name => "OSPFv3 carrying IPv4 gets IPv4 firewall rows", file => "internal/compile/nft/routingproto.go", unit => "./internal/compile/nft",
   from => 'inst.Get("version").Str() == "3" || routing.OSPFFamily(inst) == "ipv6"', to => 'routing.OSPFFamily(inst) == "ipv6"',
   test => 'TestOSPFv3CarryingIPv4UsesIPv6Rows' },
 { name => "a BFD block of * with an exclusion counts as covering everything", file => "internal/bird/conf/ospf.go", unit => "./internal/bird/conf",
   from => 'strings.HasPrefix(s, "-") }) {', to => 'strings.HasPrefix(s, "-") }) || true {',
   test => 'TestBFDDefaultsCoverWhatNoBlockMatches' },
 { name => "the enable after a failed configure uses the failed context", file => "internal/recon/bird/bird.go", unit => "./internal/recon/bird",
   from => 'ectx, cancel := context.WithTimeout(context.Background(), 10*time.Second)', to => 'ectx, cancel := context.WithTimeout(ctx, 10*time.Second)',
   test => 'TestFailedConfigureEnablesTheInstanceItShutDown' },
 { name => "a failed enable after a failed configure is not said", file => "internal/recon/bird/bird.go", unit => "./internal/recon/bird",
   from => 'fmt.Sprintf("enable %q", name)); eerr != nil {', to => 'fmt.Sprintf("enable %q", name)); eerr != nil && false {',
   test => 'TestFailedConfigureEnablesTheInstanceItShutDown' },
 { name => "only the first list that left entries out is named", file => "internal/recon/bird/run.go", unit => "./internal/recon/bird",
   from => 'Detail: strings.Join(s.skipped, "; ")', to => 'Detail: s.skipped[0]',
   test => 'TestTwoListsLeavingEntriesOutAreBothNamed' },
 { name => "the send queue of the wrong neighbour is read", file => "internal/recon/bird/sendq.go", unit => "./internal/recon/bird",
   from => 'totals[remote] += n', to => 'totals[remote.Next()] += n',
   test => 'TestTxQueueWarningFromTheSocketTable' },
 { name => "the migration pins scrubbing under a template that said no", file => "internal/schema/migrate_v2.go", unit => "./internal/schema/all",
   from => '&& !templateNo[t] {', to => '&& !templateNo[t+t] {',
   test => 'TestMigrationV2' },
 { name => "rov=yes with nothing to check against is not said", file => "internal/schema/routing/validate_bird.go", unit => "./internal/schema/routing",
   from => 'get("rov").Str() == "yes" && !anyEnabled(c.Config, RPKIPath, ROAPath)', to => 'get("rov").Str() == "yes" && false',
   test => 'TestBirdRules' },
 { name => "a ? pattern is not said to be wider in the firewall", file => "internal/schema/routing/validate_bird.go", unit => "./internal/schema/routing",
   from => 'case i > 0:
			c.Warn("W-OSPF-IFACE-PATTERN"', to => 'case i > 1000:
			c.Warn("W-OSPF-IFACE-PATTERN"',
   test => 'TestBirdRules' },
]
