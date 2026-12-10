# Break checks for the HA fixes made before M8: HA-SPLIT-1 (a healed
# split lifts the fault-lower hold), HA-SCHED-1, SECUSER-12 (TOTP enrolments replicate),
# HA-CT-2 (the manager runs on a standby) and HA-CT-3 (a registry's CA by content). The unit ones run here
# with go test; the ones without unit run the lab test on the HA VM (9101, the patched conntrack library).
# TestCommitEndsShellsOfUsersWhoLoseShell (SECUSER-10) needs Linux, so its break check is done by hand and
# written in the results file. Run with MUTATIONS=hafixes VM=... perl test/lab/mutate.pl
my $r = "internal/ha/role";
[
 # HA-SPLIT-1.
 { name => "the hold lifts the moment the peer is the one active box", file => "$r/role.go", unit => "./$r",
   from => 'if now.Sub(m.splitAgreeSince) >= m.splitSettle() {', to => 'if now.Sub(m.splitAgreeSince) >= 0 {',
   test => 'TestSplitBrainHealsItself' },
 { name => "the hold never lifts by itself", file => "$r/role.go", unit => "./$r",
   from => 'if m.splitFault && m.cfg.SplitBrainSettle > 0 && m.peer.Reachable', to => 'if false && m.splitFault && m.cfg.SplitBrainSettle > 0 && m.peer.Reachable',
   test => 'TestSplitBrainHealsItself' },
 { name => "a split that returns is waited for as long as the first", file => "$r/role.go", unit => "./$r",
   from => 'm.splitSettleMult = min(max(m.splitSettleMult, 1)*2, 64)', to => 'm.splitSettleMult = 1',
   test => 'TestSplitBrainHealsItself' },
 { name => "the lower box is never held back at the lab", file => "$r/role.go",
   from => 'if now.Sub(m.splitAgreeSince) >= m.splitSettle() {', to => 'if now.Sub(m.splitAgreeSince) >= 0 {',
   test => 'TestHASplitHealsItself' },
 { name => "the lower box stays out at the lab", file => "$r/role.go",
   from => 'if m.splitFault && m.cfg.SplitBrainSettle > 0 && m.peer.Reachable', to => 'if false && m.splitFault && m.cfg.SplitBrainSettle > 0 && m.peer.Reachable',
   test => 'TestHASplitHealsItself' },
 # HA-SCHED-1.
 { name => "conntrackd's threads get the other policy", file => "internal/recon/ha/sched_linux.go",
   from => 'if policy == "fifo" {', to => 'if policy != "fifo" {',
   test => 'TestHAConntrackdScheduler' },
 { name => "the policy is never set", file => "internal/recon/ha/conntrackd.go",
   from => 'got, err := setSched(pid, w.policy, w.prio)', to => 'got, err := "rr 99 on 1 thread, read back", error(nil)',
   test => 'TestHAConntrackdScheduler' },
 { name => "conntrackd gets the Scheduler block again", file => "internal/ha/conntrackd/conf.go", unit => "./internal/ha/conntrackd",
   from => 'w(1, "# scheduler %s %d, applied by the core"', to => 'w(1, "Scheduler { # %s %d, applied by the core"',
   test => 'TestGolden|TestEverySetting' },
 # SECUSER-12.
 { name => "a newer enrolment from the peer never replaces ours", file => "internal/commit/totpsync.go", unit => "./internal/commit",
   from => 'case !cur.syncable() || inc.newer(ours):', to => 'case !cur.syncable():',
   test => 'TestTOTPEnrolmentsReplicate' },
 { name => "an enrolment from the peer is taken even when ours is newer", file => "internal/commit/totpsync.go", unit => "./internal/commit",
   from => 'case !cur.syncable() || inc.newer(ours):', to => 'case true:',
   test => 'TestTOTPEnrolmentsReplicate' },
 { name => "a recovery code used on the peer is still good here", file => "internal/commit/totpsync.go", unit => "./internal/commit",
   from => 'if slices.Contains(inc.Recovery, h) {', to => 'if true {',
   test => 'TestTOTPEnrolmentsReplicate' },
 { name => "a removal is not kept to be sent", file => "internal/commit/totp.go", unit => "./internal/commit",
   from => 'm[user] = &totpRecord{Removed: true, Changed: e.changeStamp(r)}', to => 'delete(m, user)',
   test => 'TestTOTPEnrolmentsReplicate' },
 { name => "the last step taken on the peer is not kept", file => "internal/commit/totpsync.go", unit => "./internal/commit",
   from => 'if inc.LastStep > cur.LastStep {', to => 'if false {',
   test => 'TestTOTPEnrolmentsReplicate' },
 { name => "the heartbeat carries no enrolment hash", file => "internal/ha/replica/replica.go", unit => "./internal/ha/replica",
   from => 'totpHash, _ = r.o.Enrolments.EnrolmentHash()', to => 'totpHash = ""',
   test => 'TestEnrolmentsTravelBothWays' },
 { name => "the enrolments are never received", file => "internal/ha/replica/replica.go", unit => "./internal/ha/replica",
   from => "	case \"totp\":\n		r.receiveTOTP(ctx, m)", to => "	case \"totp\":",
   test => 'TestEnrolmentsTravelBothWays' },
 { name => "only the primary sends enrolments", file => "internal/ha/replica/replica.go", unit => "./internal/ha/replica",
   from => 'if r.o.Enrolments == nil || !r.settings().configSync {
		return Msg{}, false
	}
	// The cheap hash first', to => 'if r.o.Enrolments == nil || !r.settings().configSync || r.settings().configRole != "primary" {
		return Msg{}, false
	}
	// The cheap hash first',
   test => 'TestEnrolmentsTravelBothWays' },
 { name => "a merge that fails is not said", file => "internal/ha/replica/replica.go", unit => "./internal/ha/replica",
   from => 'r.totpErr = "the peer\'s TOTP enrolments didn\'t merge: " + err.Error()', to => 'r.totpErr = ""',
   test => 'TestEnrolmentsTravelBothWays' },
 # HA-CT-2.
 { name => "a standby has no manager", file => "internal/recon/container/container.go", unit => "./internal/recon/container",
   from => "	want := d.Enabled && d.Wanted+d.Held > 0\n	version := \"\"", to => "	want := d.Enabled && d.Wanted > 0\n	version := \"\"",
   test => 'TestTheStandbysHoldStopsAContainer|TestAnActiveOnlyContainerNeverStartsOnTheStandby' },
 { name => "a held container is started on the standby", file => "internal/recon/container/container.go", unit => "./internal/recon/container",
   from => "		if held {\n			m.Held++\n		}\n		if c.Disabled {", to => "		if held {\n			m.Held++\n			c.Disabled = false\n		}\n		if c.Disabled {",
   test => 'TestAnActiveOnlyContainerNeverStartsOnTheStandby' },
 { name => "the standby at the lab has no manager", file => "internal/recon/container/container.go",
   from => "	want := d.Enabled && d.Wanted+d.Held > 0\n	version := \"\"", to => "	want := d.Enabled && d.Wanted > 0\n	version := \"\"",
   test => 'TestContainerFailsOver' },
 { name => "a held container keeps its host end", file => "internal/container/manager/manager.go", unit => "./internal/container/manager",
   from => 'case !c.gone && !(c.s.Disabled && c.attached), c.m.State', to => 'case !c.gone, c.m.State',
   test => 'TestDisabledContainerLosesItsNetwork' },
 { name => "a held container keeps its host end at the lab", file => "internal/container/manager/manager.go",
   from => 'case !c.gone && !(c.s.Disabled && c.attached), c.m.State', to => 'case !c.gone, c.m.State',
   test => 'TestContainerFailsOver' },
 # HA-CT-3.
 { name => "a registry's CA by both ways is allowed", file => "internal/schema/container/validate.go", unit => "./internal/schema/container",
   from => 'if c.Get("ca-certificate").Str() != "" {', to => 'if false {',
   test => 'TestEachRuleFiresAlone' },
 { name => "a CA that is no certificate is allowed", file => "internal/schema/container/validate.go", unit => "./internal/schema/container",
   from => 'if !x509.NewCertPool().AppendCertsFromPEM([]byte(pem)) {', to => 'if false && !x509.NewCertPool().AppendCertsFromPEM([]byte(pem)) {',
   test => 'TestEachRuleFiresAlone' },
 { name => "a registry's ca-pem is not sent to the manager", file => "internal/recon/container/actions.go",
   from => 'if pem := g("ca-pem").Str(); pem != "" {', to => 'if pem := ""; pem != "" {',
   test => 'TestContainerFailsOver' },
];
