# Break checks for the fixes (A-4080 to A-4086): the clock guard's hold kept on disk and
# asked by every age cut (a restart or a reboot does not forget a step, a clock far ahead of the stamp at the start
# is held, the 7 days of a refusal need a checked clock), the marker the shutdown stamp reads taken away with a held
# forward step, saved captures, the webhook queue, an address's lifetime, a volume's newest snapshot, the open
# candidates, and logd's retention (a set of one or two files, the step per pass, the core's hold file). Run with
# MUTATIONS=r8clock perl test/lab/mutate.pl. Unit tests and cargo tests only: each puts the old behaviour back, or
# takes a check out, and the test beside the rule has to fail.
my $g = "internal/clockguard";
my $gu = "./internal/clockguard";
my $hold = 'TestP8RestartKeepsTheHoldOfAForwardStep|TestP8RebootKeepsTheHoldUntilTheClockIsChecked';
[
 # The guard (A-4080).
 { name => "a restart forgets the stored hold", file => "$g/clockguard.go", unit => $gu,
   from => "\tif r == nil {\n\t\treturn\n\t}\n\tw := g.wall()", to => "\tif true {\n\t\treturn\n\t}\n\tw := g.wall()",
   test => $hold },
 { name => "a hold from before a reboot ends with no check of the clock", file => "$g/clockguard.go", unit => $gu,
   from => "case g.carried && g.trustedLocked():", to => "case g.carried:",
   test => 'TestP8RebootKeepsTheHoldUntilTheClockIsChecked|TestP8AClockFarAheadOfTheStampAtStartIsHeld' },
 { name => "a hold from before a reboot never ends by the clock being checked", file => "$g/clockguard.go", unit => $gu,
   from => "case g.carried && g.trustedLocked():", to => "case false && g.carried && g.trustedLocked():",
   test => 'TestP8RebootKeepsTheHoldUntilTheClockIsChecked|TestP8AClockFarAheadOfTheStampAtStartIsHeld' },
 { name => "a new step does not restart a hold from before", file => "$g/clockguard.go", unit => $gu,
   from => "case g.carried && step > g.Bound:", to => "case false && g.carried && step > g.Bound:",
   test => 'TestP8NewStepWhileCarriedIsALiveHold' },
 { name => "a clock far ahead of the stamp at the start is not held", file => "$g/clockguard.go", unit => $gu,
   from => "if ahead := g.lastWall.Sub(st) - up; ahead > g.Bound {", to => "if ahead := g.lastWall.Sub(st) - up; false && ahead > g.Bound {",
   test => 'TestP8AClockFarAheadOfTheStampAtStartIsHeld' },
 { name => "the time the box was up is not taken off the stamp's distance", file => "$g/clockguard.go", unit => $gu,
   from => "ahead := g.lastWall.Sub(st) - up;", to => "ahead := g.lastWall.Sub(st) - 0*up;",
   test => 'TestP8AClockFarAheadOfTheStampAtStartIsHeld' },
 { name => "a cap refusal is accepted at 7 days whether or not the clock was checked", file => "$g/clockguard.go", unit => $gu,
   from => "case g.Accept > 0 && now-since >= g.Accept && g.trustedLocked():", to => "case g.Accept > 0 && now-since >= g.Accept:",
   test => 'TestP8AcceptanceAsksTheClockIsChecked' },
 { name => "the held file is never made", file => "$g/clockguard.go", unit => $gu,
   from => "\tif g.heldPath == \"\" || g.heldWritten == g.held {", to => "\tif true {",
   test => 'TestP8HeldFileFollowsTheHold' },
 { name => "a same-boot hold is counted from the restart, not the step", file => "$g/clockguard.go", unit => $gu,
   from => "g.held, g.heldSince, g.ahead, g.carried, g.why = true, now-elapsed, ahead, r.Carried, r.Why", to => "g.held, g.heldSince, g.ahead, g.carried, g.why = true, now, ahead, r.Carried, r.Why",
   test => 'TestP8RestartKeepsTheHoldOfAForwardStep|TestP8RebootKeepsTheHoldUntilTheClockIsChecked' },
 # The marker (A-4081).
 { name => "a held forward step leaves the checked marker", file => "internal/recon/clock/clock.go", unit => "./internal/recon/clock",
   from => "\t\t\t\t\ts.unmarkTrusted()\n", to => "",
   test => 'TestAForwardHoldTakesTheCheckedMarkerAway' },
 # Captures (A-4082).
 { name => "the capture sweep does not ask the guard", file => "internal/recon/tool/capture.go", unit => "./internal/recon/tool",
   from => 'if !g.AllowFrom("the saved captures", len(due), total, 1<<30) {', to => 'if false {',
   test => 'TestSweepAsksTheClockGuardAndSparesARunningCapture' },
 { name => "the capture sweep expires a capture that is running", file => "internal/recon/tool/capture.go", unit => "./internal/recon/tool",
   from => "\t\tif live[n] {\n\t\t\tcontinue\n\t\t}\n\t\ttotal++\n\t\tc, err := s.readSidecar(n)", to => "\t\ttotal++\n\t\tc, err := s.readSidecar(n)",
   test => 'TestSweepAsksTheClockGuardAndSparesARunningCapture' },
 { name => "a pcap with no record stays for ever", file => "internal/recon/tool/capture.go", unit => "./internal/recon/tool",
   from => 'if info, ierr := en.Info(); ierr == nil && now.Sub(info.ModTime()) >= CaptureKeep {', to => 'if info, ierr := en.Info(); ierr == nil && false && now.Sub(info.ModTime()) >= CaptureKeep {',
   test => 'TestSweepAsksTheClockGuardAndSparesARunningCapture' },
 # The webhook queue (A-4083).
 { name => "the queue saves its deadlines as the wall clock read when they were made", file => "internal/trigger/webhook.go", unit => "./internal/trigger",
   from => 'b, err := json.Marshal(store.AtWall(now(), q.q))', to => 'b, err := json.Marshal(store.AtWall(time.Now(), q.q)); _ = now',
   test => 'TestQueueSavesDeadlinesAsTheClockReadsNow' },
 # An address's lifetime (A-4084).
 { name => "a lifetime after a restart is judged by the wall clock", file => "internal/recon/netdev/addrs.go", unit => "./internal/recon/netdev",
   from => 'if o.Boot != "" && o.Boot == a.Boot && o.BootClock > 0 && a.BootClock >= o.BootClock {', to => 'if false {',
   test => 'TestAddressLifetimeSurvivesARestartOfTheCoreAndAStepOfTheClock|TestRefreshedLifetimeComparesByTheBootClock' },
 # A volume's newest snapshot (A-4085).
 { name => "a volume's newest snapshot is the one stamped latest", file => "internal/backup/dataset/dataset.go", unit => "./internal/backup/dataset",
   from => '"-s", "createtxg", "-o"', to => '"-s", "creation", "-o"',
   test => 'TestPreviewTakesTheSnapshotLastTakenWhateverItsStamp' },
 # The open candidates.
 { name => "a candidate read from disk is aged by the wall clock with no guard", file => "internal/commit/candidate.go", unit => "./internal/commit",
   from => "\t\t\tif !ageOK {\n\t\t\t\tage = 0\n\t\t\t}\n", to => "			_ = ageOK
",
   test => 'TestCandidateFromDiskIsNotExpiredByAStepAndARestart' },
 # The repo test: a cut that stops asking.
 { name => "the capture sweep is listed as asking the guard and does not", file => "internal/recon/tool/capture.go", unit => "./test/repo",
   from => 'if !g.AllowFrom("the saved captures", len(due), total, 1<<30) {', to => 'if !g.Trusted() {',
   test => 'TestEveryAgeCutAsksTheClockGuard' },
 # logd (A-3973, A-4080).
 { name => "logd's half rule holds a set of one or two files", file => "rust/logd/src/sinks.rs", cargo => "rust/logd",
   from => 'let most = total >= 3 && expired.len() * 2 > total;', to => 'let most = expired.len() * 2 > total;',
   test => 'a_set_of_one_or_two_files_is_out_of_the_half_rule' },
 { name => "logd reads the clock's base once and holds every later expiry", file => "rust/logd/src/sinks.rs", cargo => "rust/logd",
   from => '        self.clock_last = Some((now, mono));', to => '        if self.clock_last.is_none() { self.clock_last = Some((now, mono)); }',
   test => 'a_clock_set_right_once_does_not_hold_every_later_expiry' },
 { name => "logd's step is held for ever", file => "rust/logd/src/sinks.rs", cargo => "rust/logd",
   from => 'if self.step_since.is_some_and(|s| mono.duration_since(s) >= Duration::from_secs(24 * 3600)) {', to => 'if false {',
   test => 'a_clock_set_right_once_does_not_hold_every_later_expiry' },
 { name => "logd cuts while the core's hold file is there", file => "rust/logd/src/sinks.rs", cargo => "rust/logd",
   from => '        if core_holds {', to => '        if false && core_holds {',
   test => 'the_core_hold_file_holds_the_cut' },
];
