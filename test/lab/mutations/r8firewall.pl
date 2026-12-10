# Break checks for the fixes (A-4060 to A-4069): the failsafe state as one piece of work (the web
# side's answers, the web zones' interfaces, the ways in with no apply, HA and BIRD in the state), the feed's
# line bound, a spare helper module at Verify, the copy ahead of a track= row, quota and log on track= and
# raw rows, the NDP proxy's record, the box's own addresses, the connection view's filters, a hostname's
# alarm, a dynamic entry's alias row, the interrupted mark of a table walk and the connection log's step test.
#   VM=root@<address> MUTATIONS=r8firewall perl test/lab/mutate.pl
# The proxy and walk ones run Linux-only tests, so they run on the lab VM; the rest run with go test anywhere.
my $nft = "internal/compile/nft";
my $fwr = "internal/recon/fw";
my $fws = "internal/schema/firewall";
[
 { name => "the failsafe drops the web side's answers", file => "$fwr/fw.go", unit => "./$fwr",
   from => '		if h.Replies {
			held += fmt.Sprintf("\t\tmeta skuid %d ct state established,related accept\n", h.UID)', to => '		if false {
			held += fmt.Sprintf("\t\tmeta skuid %d ct state established,related accept\n", h.UID)',
   test => 'TestFailsafeLetsTheWebSideAnswer' },
 { name => "a web zone is no management interface in the failsafe", file => "$fwr/failsafe.go", unit => "./$fwr",
   from => '|| on["web"] && fwschema.ZoneManages(z, "web")', to => '|| false && fwschema.ZoneManages(z, "web")',
   test => 'TestFailsafeTakesTheWebZonesAsManagementInterfaces' },
 { name => "a failsafe with no way known destroys the boot table", file => "$fwr/fw.go", unit => "./$fwr",
   from => '	if last == nil && wanted == nil && compiled == nil {
		return s.failsafeFromBootTable(ctx)', to => '	if false {
		return s.failsafeFromBootTable(ctx)',
   test => 'TestAFailsafeWithNoWayKnownKeepsTheBootTablesWay' },
 { name => "the failsafe forgets the running compile's ways", file => "$fwr/fw.go", unit => "./$fwr",
   from => 'failsafeScript(last, wanted, compiled)', to => 'failsafeScript(last, wanted)',
   test => 'TestAFailsafeWithNoWayKnownKeepsTheBootTablesWay' },
 { name => "a candidate's compile gives the failsafe its ways", file => "$fwr/fw.go", unit => "./$fwr",
   from => '	if e.Running {
		// running-state: the failsafe\'s ways in of the running build alone', to => '	if true {
		// running-state: the failsafe\'s ways in of the running build alone',
   test => 'TestOnlyARunningBuildGivesTheFailsafeItsWays' },
 { name => "the boot table's ways read any line", file => "$fwr/fw.go", unit => "./$fwr",
   from => 'if !ok || !strings.Contains(l, " tcp dport ") || !strings.HasSuffix(l, " accept") {', to => 'if !ok {',
   test => 'TestBootTableWaysReadsOnlyTheTCPLinesOnAnInterface' },
 { name => "the failsafe faults no VRRP instance", file => "internal/ha/role/role.go", unit => "./internal/recon/ha",
   from => '	if m.failsafe {
		v |= 32', to => '	if false {
		v |= 32',
   test => 'TestTheFailsafeStateFaultsEveryInstance' },
 { name => "a restarted core forgets the failsafe alarm", file => "internal/recon/ha/runtime.go", unit => "./internal/recon/ha",
   from => 's.machine.SetFailsafe(s.failsafe || inFailsafe, now)', to => 's.machine.SetFailsafe(s.failsafe || inFailsafe && false, now)',
   test => 'TestTheFailsafeAlarmFaultsAfterARestart' },
 { name => "the give-up changes the config in the failsafe state", file => "internal/recon/ha/runtime.go", unit => "./internal/recon/ha",
   from => '	if failsafe {
		switch st {', to => '	if failsafe && false {
		switch st {',
   test => 'TestTheFailsafeStateFaultsEveryInstance' },
 { name => "the fault outlives the failsafe state", file => "internal/recon/ha/runtime.go", unit => "./internal/recon/ha",
   from => '	s.failsafe = false
	s.mu.Unlock()', to => '	s.mu.Unlock()',
   test => 'TestTheFailsafeStateFaultsEveryInstance' },
 { name => "BIRD's failsafe stop reads as a crash", file => "internal/recon/bird/bird.go", unit => "./internal/recon/bird",
   from => '	if err := os.WriteFile(s.stopPath(), nil, 0o600); err != nil {
		return fmt.Errorf("BIRD\'s stop can\'t be marked', to => '	if err := error(nil); err != nil {
		return fmt.Errorf("BIRD\'s stop can\'t be marked',
   test => 'TestTheFailsafeStateShutsTheRoutingSessions' },
 { name => "BIRD runs on in the failsafe state", file => "internal/recon/bird/bird.go", unit => "./internal/recon/bird",
   from => '	if err := s.o.Proc.Stop(); err != nil {
		return fmt.Errorf("BIRD can\'t be stopped, so its sessions stay up: %w", err)', to => '	if err := error(nil); err != nil {
		return fmt.Errorf("BIRD can\'t be stopped, so its sessions stay up: %w", err)',
   test => 'TestTheFailsafeStateShutsTheRoutingSessions' },
 { name => "the engine never says the box left the failsafe state", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => '	e.clearAlarm("failsafe")
	e.graph.LeaveFailsafe(ctx)', to => '	e.clearAlarm("failsafe")
	_ = ctx',
   test => 'TestTheEngineSaysWhenTheBoxLeavesTheFailsafeState' },
 { name => "a feed line has no bound", file => "$fwr/aliases.go", unit => "./$fwr",
   from => '		if len(l) > feedLineMax {
			bad++', to => '		if false {
			bad++',
   test => 'TestAFeedLineWithNoEndIsNotSplitWhole' },
 { name => "a spare module fails the commit at Verify", file => "$fwr/helpers.go", unit => "./$fwr",
   from => '		if !used && sealed {', to => '		if !used && sealed && false {',
   test => 'TestMissingHelperModuleRefusesOnlyWhoNeedsIt' },
 { name => "every missing module must hold", file => "$fwr/helpers.go", unit => "./$fwr",
   from => 'Got: "not loaded", MustHold: used})', to => 'Got: "not loaded", MustHold: true})',
   test => 'TestMissingHelperModuleRefusesOnlyWhoNeedsIt' },
 { name => "the copy ahead of a track= row says the count twice", file => "$nft/compile.go", unit => "./$nft",
   from => '	if !both {
		return ch, aheadLine{expansion: e, lead: state + " "}', to => '	if !both || true {
		return ch, aheadLine{expansion: e, lead: state + " "}',
   test => 'TestNoLineSaysTheCountWithTheRate' },
 { name => "a track= or raw row's quota does nothing", file => "$nft/compile.go", unit => "./$nft",
   from => '		return c.quota(r.ID, q.Int()) + " "
	}
	return ""', to => '		return ""
	}
	return ""',
   test => 'TestTrackAndRawRowsCarryOutQuotaAndLog' },
 { name => "a track= or raw row logs nothing", file => "$nft/compile.go", unit => "./$nft",
   from => '	if !fw.Get(&fw.Rule, r, "log").Bool() {
		return ""', to => '	if true {
		return ""',
   test => 'TestTrackAndRawRowsCarryOutQuotaAndLog' },
 { name => "a track= row takes an alias add", file => "$fws/validate.go", unit => "./$fws",
   from => 'c.Error("E-FW-09", f, "raw-alias", "a track= rule', to => 'c.Warn("W-FW-99", f, "raw-alias", "a track= rule',
   test => 'TestEachCodeFiresAndHasANearMiss' },
 # (Linux-only tests)
 { name => "a burst's entries are made before the record names them", file => "$fwr/nptproxy_linux.go", unit => "./$fwr",
   from => '	n.recordAll(keys)
	var errs []error', to => '	var errs []error',
   test => 'TestAProxyBurstIsOneWriteOfTheRecord' },
 { name => "each new address writes the whole record", file => "$fwr/nptproxy_linux.go", unit => "./$fwr",
   from => '		n.pending[k] = true
	}', to => '		n.pending[k] = true
		n.mine[k] = true
		n.saveMineLocked()
	}',
   test => 'TestAProxyBurstIsOneWriteOfTheRecord' },
 { name => "an unreadable record is written over", file => "$fwr/nptproxy_linux.go", unit => "./$fwr",
   from => '			n.setAside = nptRecordFile + ".unreadable"', to => '			n.setAside = nptRecordFile',
   test => 'TestAnUnreadableProxyRecordIsSetAsideAndSaid' },
 { name => "an unreadable record's alarm clears with a pass", file => "$fwr/nptproxy_linux.go", unit => "./$fwr",
   from => '	if n.readErr != "" && n.dir != nil {', to => '	if false {',
   test => 'TestAnUnreadableProxyRecordIsSetAsideAndSaid' },
 { name => "a guard takes a failed read of the box's addresses as none", file => "internal/netguard/netguard.go", unit => "./internal/netguard",
   from => '	own, err := addrs()
	if err != nil {', to => '	own, err := addrs()
	if false {',
   test => 'TestCheckFailsClosedWhenTheOwnAddressesCantBeRead' },
 { name => "an IPv4 address of the box is read as /0", file => "internal/netguard/netguard.go", unit => "./internal/netguard",
   from => '			if bits == 128 {', to => '			if bits != 0 {',
   test => 'TestCheckFailsClosedWhenTheOwnAddressesCantBeRead' },
 { name => "the lookup tool takes a failed read as no addresses", file => "internal/recon/tool/lookupurl.go", unit => "./internal/recon/tool",
   from => '	if oerr != nil {
		// Fail closed', to => '	if false {
		// Fail closed',
   test => 'TestLookupURLFailsClosedWhenTheOwnAddressesCantBeRead' },
 { name => "a registry redirect takes a failed read as no networks", file => "internal/container/fetch/fetch.go", unit => "./internal/container/fetch",
   from => '					if oerr != nil {', to => '					if false {',
   test => 'TestARedirectIsRefusedWhileTheBoxsOwnNetworksCantBeRead' },
 { name => "a yes/no filter's typo reads as no", file => "$fwr/views.go", unit => "./$fwr",
   from => '			return recon.BadArg(k, "", "%s is yes or no, not %q", k, q[k])', to => '			_ = k',
   test => 'TestConnectionFilterWordsAndUnknownAges' },
 { name => "an unknown age is hidden by min-age=0", file => "$fwr/views.go", unit => "./$fwr",
   from => 'n > 0 && x.Age < n {', to => 'x.Age < n {',
   test => 'TestConnectionFilterWordsAndUnknownAges' },
 { name => "min-age with no start times answers nothing", file => "$fwr/views.go", unit => "./$fwr",
   from => 'n > 0 && !connTimestamps() {', to => 'n > 0 && false && !connTimestamps() {',
   test => 'TestConnectionFilterWordsAndUnknownAges' },
 { name => "a disabled row's hostname keeps its alarm", file => "$fwr/aliases.go", unit => "./$fwr",
   from => '	a.liveHosts = live', to => '	for _, ar := range c.Rows(fwschema.AliasPath) {
		for _, it := range ar.Get("entries").Items() {
			live[it.Str()] = true
		}
	}
	for _, e := range c.Rows(fwschema.EntryPath) {
		live[e.Get("address").Str()] = true
	}
	a.liveHosts = live',
   test => 'TestAHostnameAlarmGoesWhenItsRowIsDisabled' },
 { name => "an alias made again holds the old one's entries", file => "$fwr/aliases.go", unit => "./$fwr",
   from => '(d.AliasID == "" || d.AliasID == r.ID) && ', to => '',
   test => 'TestADynamicEntryBelongsToItsAliasRowNotItsName' },
 { name => "the old alias's entries outlive the final commit", file => "$fwr/aliases.go", unit => "./$fwr",
   from => ' || d.AliasID != "" && d.AliasID != ar.ID {', to => ' {',
   test => 'TestADynamicEntryBelongsToItsAliasRowNotItsName' },
 # (Linux-only tests)
 { name => "a purge takes an interrupted walk as whole", file => "$fwr/connlog_linux.go", unit => "./$fwr",
   from => '		if !errors.Is(err, errCTDumpInterrupted) || try == walkTries {
			break
		}', to => '		break',
   test => 'TestAnInterruptedConnectionWalkIsNotTakenAsWhole' },
 { name => "a count sums interrupted walks", file => "$fwr/connlog_linux.go", unit => "./$fwr",
   from => '	for try := 0; try < walkTries; try++ {
		n := 0', to => '	n := 0
	for try := 0; try < walkTries; try++ {',
   test => 'TestAnInterruptedConnectionWalkIsNotTakenAsWhole' },
 { name => "a forward step moves the connection log on", file => "$fwr/connlog.go", unit => "./$fwr",
   from => '	if !g.AllowFrom("the connection log", due, 1, 1<<30) {
		return
	}', to => '	if !g.AllowFrom("the connection log", due, 1, 1<<30) {
		if rotate && c.file != nil {
			c.rotateLocked()
		}
		return
	}',
   test => 'TestConnLogRetentionIsHeldAfterAForwardClockStep' },
 # R8-RUNNING-IPDB-1
 { name => "another database file with the same time keeps the old one", file => "$fwr/ipdb.go", unit => "./$fwr",
   from => 'fi.ModTime().Equal(*at) && d.loadedFrom[what] == path {', to => 'fi.ModTime().Equal(*at) {',
   test => 'TestAnotherDatabaseFileWithTheSameTimeIsLoaded' },
 # The same breaks against the lab tests, on a VM: the kernel, keepalived, BIRD and FRR.
 { name => "lab: the failsafe drops the web side's answers", file => "$fwr/fw.go",
   from => '		if h.Replies {', to => '		if h.Replies && false {',
   test => 'TestR8FailsafeKeepsTheWebUIWorking' },
 { name => "lab: a failsafe with no way known destroys the boot table", file => "$fwr/fw.go",
   from => 'if last == nil && wanted == nil && compiled == nil {', to => 'if last == nil && wanted == nil && compiled == nil && false {',
   test => 'TestR8AFailsafeWithNoWayKnownKeepsTheBootTablesWay' },
 { name => "lab: the failsafe faults no VRRP instance", file => "internal/ha/role/role.go",
   from => '	if m.failsafe {
		v |= 32', to => '	if m.failsafe && false {
		v |= 32',
   test => 'TestR8HAFailsafeFaultsEveryInstance' },
 { name => "lab: BIRD runs on in the failsafe state", file => "internal/recon/bird/bird.go",
   from => 'return fmt.Errorf("BIRD\'s stop can\'t be marked, so it is left running and its sessions stay up: %w", err)
	}
	if err := s.o.Proc.Stop(); err != nil {', to => 'return fmt.Errorf("BIRD\'s stop can\'t be marked, so it is left running and its sessions stay up: %w", err)
	}
	if err := error(nil); err != nil {',
   test => 'TestR8FailsafeShutsTheBGPSessions' },
]
