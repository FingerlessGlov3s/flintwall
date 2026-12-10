# Break checks for the fixes: the clock guard for retention cuts, what follows
# a user's row waiting for the confirm, live addresses for SNMP, BIRD and the sync ignore list, listing
# hooks and failed reads in status, ends counted on the clock that does not step, the neighbour bound.
# Run with MUTATIONS=p7clockstatus perl test/lab/mutate.pl. All run as unit tests, so no VM is needed.
[
 { name => "a forward step of the clock holds nothing", file => "internal/clockguard/clockguard.go", unit => "./internal/clockguard",
   from => "if step > g.Bound {", to => "if false {",
   test => 'TestForwardStepHoldsCuts|TestStepHeldForHoldThenAccepted' },
 { name => "a put-back clock leaves the cut held", file => "internal/clockguard/clockguard.go", unit => "./internal/clockguard",
   from => "case g.ahead <= g.Bound || m-g.heldSince >= g.Hold:", to => "case m-g.heldSince >= g.Hold:",
   test => 'TestForwardStepHoldsCuts' },
 { name => "the audit log is not asked about the clock", file => "internal/commit/engine.go", unit => "./internal/commit",
   from => "e.audit.AgeGate = func(", to => "_ = func(",
   test => 'TestSmallForwardStepIsHeldWhereTimePassingIsNot' },
 { name => "the history is not asked about the clock", file => "internal/commit/settings.go", unit => "./internal/commit",
   from => "if !e.clk.AllowFrom(\"the history\", ", to => "if false && !e.clk.AllowFrom(\"the history\", ",
   test => 'TestAgeRetentionIsNotDecidedByAWrongClock' },
 { name => "the retention alarm is never raised", file => "internal/commit/settings.go", unit => "./internal/commit",
   from => "e.raiseAlarm(\"retention-held\", ", to => "e.clearAlarm(\"retention-held\"); _ = (",
   test => 'TestForwardClockStepHoldsTheAuditCut' },
 { name => "forensic files go whatever the clock did", file => "internal/recon/dhcpd/forensic.go", unit => "./internal/recon/dhcpd",
   from => "if !g.AllowFrom(forensicKind, len(expired), total, 8) {", to => "if false {",
   test => 'TestForensicFilesAreHeldAfterAForwardClockStep' },
 { name => "the connection log is cut whatever the clock did", file => "internal/recon/fw/connlog.go", unit => "./internal/recon/fw",
   from => "if !g.AllowFrom(\"the connection log\", due, 1, 1<<30) {", to => "if false {",
   test => 'TestConnLogRetentionIsHeldAfterAForwardClockStep' },
 { name => "snapshots are cut whatever the clock did", file => "internal/recon/snapshot/snapshot.go", unit => "./internal/recon/snapshot",
   from => "if !g.AllowFrom(\"the snapshots\", len(gone), len(snaps), 1<<30) {", to => "if false {",
   test => 'TestRetentionIsHeldAfterAForwardClockStep' },
 { name => "an enrolment goes inside the confirm window", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => "	if e.confirmPending() || e.safeModeHeld() {
		return
	}
	e.afterUsersSettled(prev, target, c)", to => "	e.afterUsersSettled(prev, target, c)",
   test => 'TestUsersEnrolmentWaitsForTheConfirm' },
 { name => "a confirm leaves the enrolment where it was", file => "internal/commit/settle.go", unit => "./internal/commit",
   from => "	default:
		e.afterUsersSettled(prev, cfg, nil)
", to => "	default:
		_ = prev
",
   test => 'TestUsersEnrolmentWaitsForTheConfirm' },
 { name => "snmp listens on the placeholder", file => "internal/recon/snmpd/snmpd.go", unit => "./internal/recon/snmpd",
   from => "for _, p := range liveaddr.Prefixes(e, l) {
				addrs = append(addrs, p.Addr().Unmap())
			}", to => "addrs = services.InterfaceAddrs(e.Config, l)
			_ = liveaddr.Prefixes",
   test => 'TestListenByInterfaceUsesTheLiveAddresses|TestListenOnAWaitingPoolRowSaysSo' },
 { name => "bird prefers a waiting pool row", file => "internal/bird/conf/conf.go", unit => "./internal/bird/conf",
   from => "|| r.Get(\"disabled\").Bool() || liveaddr.Waiting(r) {", to => "|| r.Get(\"disabled\").Bool() || (liveaddr.Waiting(r) && false) {",
   test => 'TestHAPreferredSkipsAWaitingPoolRow' },
 { name => "the sync ignore list holds a waiting pool row", file => "internal/ha/conntrackd/conf.go", unit => "./internal/ha/conntrackd",
   from => "if !r.Enabled() || delegated(r) {", to => "if !r.Enabled() || (delegated(r) && false) {",
   test => 'TestIgnoreListSkipsAWaitingPoolRow' },
 { name => "a failed manager call is starting", file => "internal/recon/container/container.go", unit => "./internal/recon/container",
   from => "		return nil, fmt.Errorf(\"the container manager did not answer: %w\", err)", to => "		return map[string]any{\"state\": \"starting\"}, nil",
   test => 'TestContainerStatusOfAFailedCallAndOfAListing' },
 { name => "a listing asks the manager for each row", file => "internal/recon/container/container.go", unit => "./internal/recon/container",
   from => "	resp, err := s.o.Manager.Call(ctl.Request{Op: \"status\"})
	for i, r := range rows {", to => "	for i, r := range rows {
		resp, err := s.o.Manager.Call(ctl.Request{Op: \"status\"})",
   test => 'TestContainerStatusOfAFailedCallAndOfAListing' },
 { name => "failed statistics read as zero", file => "internal/recon/dhcpd/status.go", unit => "./internal/recon/dhcpd",
   from => "	if !s.statsFailed(family) {
		return
	}", to => "	if true {
		return
	}",
   test => 'TestFailedStatisticsLeaveTheCountersOut' },
 { name => "a replicated end is counted on the sender's clock", file => "internal/ha/replica/runtime.go", unit => "./internal/ha/replica",
   from => "if e.Timed {", to => "if false && e.Timed {",
   test => 'TestEntryEndIsCountedOnTheReceiversClock' },
 { name => "a queued deadline is read on the wall clock", file => "internal/trigger/webhook.go", unit => "./internal/trigger",
   from => "q.q[i].Deadline, q.q[i].Next = store.OnClock(now, q.q[i].Deadline), store.OnClock(now, q.q[i].Next)", to => "_, _ = now, i",
   test => 'TestQueuedDeliveryDeadlineIgnoresAWallClockStep' },
 { name => "the neighbour table grows for ever", file => "internal/recon/dns/neigh.go", unit => "./internal/recon/dns",
   from => "	t.capLocked()
	t.save()", to => "	t.save()",
   test => 'TestNeighTrackerIsBoundedPerMAC' },
]
