# Break checks for the update fixes (A-3152, A-2912). Run with
# MUTATIONS=p6update perl test/lab/mutate.pl. Each runs as a unit test, so no VM is needed (the alarm lock's
# runs on a Unix machine only).
my $u = "internal/update/box/updater.go";
my $t = "internal/update/box/trialrun.go";
[
 # TRIAL.EFI goes back to the normal menu at every cancel and failed arm.
 { name => "a cancel leaves TRIAL.EFI arming the trial", file => $u, unit => "./internal/update/box",
   from => 'err := u.resetTrialMenus("", ""); err != nil { // menu at cancel', to => 'err := error(nil); err != nil { // menu at cancel',
   test => 'TestCancelPutsTheTrialMenuBack' },
 { name => "a failed arm leaves TRIAL.EFI arming the trial", file => $u, unit => "./internal/update/box",
   from => 'u.unarmMenus() // menu at failed arm', to => '_ = 0',
   test => 'TestCancelPutsTheTrialMenuBack' },
 # A preparation that outlived its commit.
 { name => "the boot's report leaves a stale preparation", file => $u, unit => "./internal/update/box",
   from => 'if p, _ := u.loadPrepared(); p != nil && bootenv.Dataset(p.BE) == running {', to => 'if p, _ := u.loadPrepared(); p != nil && false {',
   test => 'TestPreparedLeftBehindACommitIsRemoved' },
 { name => "a cancel discards the running version", file => $u, unit => "./internal/update/box",
   from => 'if p != nil && bootenv.Dataset(p.BE) == running {', to => 'if p != nil && false {',
   test => 'TestPreparedLeftBehindACommitIsRemoved' },
 { name => "the report removes any preparation", file => $u, unit => "./internal/update/box",
   from => 'if p, _ := u.loadPrepared(); p != nil && bootenv.Dataset(p.BE) == running {', to => 'if p, _ := u.loadPrepared(); p != nil {',
   test => 'TestPreparedLeftBehindACommitIsRemoved' },
 # A stale ESP mount is released.
 { name => "an ESP left mounted is not released", file => "internal/update/box/kernel.go", unit => "./internal/update/box",
   from => 'strings.HasPrefix(path.Base(f[1]), "esp-")', to => 'false',
   test => 'TestReleaseTargetsTakeInAStaleESP' },
 { name => "every directory under the run directory is released", file => "internal/update/box/kernel.go", unit => "./internal/update/box",
   from => 'strings.HasPrefix(path.Base(f[1]), "esp-")', to => 'true',
   test => 'TestReleaseTargetsTakeInAStaleESP' },
 # A self-test whose BootNext fails leaves nothing behind.
 { name => "a failed BootNext leaves the self-test's phase", file => "internal/update/box/selftestrun.go", unit => "./internal/update/box",
   from => 'return u.failSelfTest(st, err)', to => 'return err',
   test => 'TestSelfTestWhoseBootNextFailsLeavesNoPhase' },
 # A version pending as the default is finished by keep or revert.
 { name => "keep refuses a version pending as the default", file => $t, unit => "./internal/update/box",
   from => 'if rec, ok := u.Unconfirmed(); ok {
		return u.keepUnconfirmed(rec)
	}', to => 'if false {
	}',
   test => 'TestKeepFinishesAVersionPendingAsTheDefault' },
 { name => "revert leaves the default on the new version", file => $t, unit => "./internal/update/box",
   from => 'if err := u.ZFS.SetBootfs(prev); err != nil {', to => 'if err := error(nil); err != nil {',
   test => 'TestRevertFinishesAVersionPendingAsTheDefault' },
 { name => "an unconfirmed version raises no alarm", file => "internal/update/box/status.go", unit => "./internal/update/box",
   from => '_ = u.P.RaiseUnchanged(Alarm{Kind: KindUnconfirmed,', to => '_ = error(nil); _ = (Alarm{Kind: KindUnconfirmed,',
   test => 'TestKeepFinishesAVersionPendingAsTheDefault' },
 { name => "a menu choice with the default unmoved is called unconfirmed", file => $t, unit => "./internal/update/box",
   from => 'if err != nil || def != running {', to => 'if err != nil || (def != running && false) {',
   test => 'TestUnconfirmedIsOnlyTheDefaultWithNoTrial' },
 # Found by the lab's keep case: a retried version's config clone holds a snapshot of its own.
 { name => "a recut cannot destroy a clone with a snapshot of its own", file => "internal/update/bootenv/bootenv.go", unit => "./internal/update/bootenv",
   from => 'if _, err := m.destroyTree(Config(name), &plan); err != nil {', to => 'if _, err := plan, m.ZFS.Destroy(Config(name)); err != nil {',
   test => 'TestRecutDestroysASnapshotTheCloneTookItself' },
 # Found by the lab (test 56): an acknowledged degraded pool must pass its trial, and only that one.
 { name => "an acknowledged degraded pool fails its trial", file => "internal/update/trial/checks.go", unit => "./internal/update/trial",
   from => 'if !poolOK && b.PoolDegraded && r.PoolHealth == "DEGRADED" {', to => 'if !poolOK && false && b.PoolDegraded && r.PoolHealth == "DEGRADED" {',
   test => 'TestPoolCheckAcceptsADegradedPoolAcknowledgedBefore' },
 { name => "any degraded pool passes its trial", file => "internal/update/trial/checks.go", unit => "./internal/update/trial",
   from => 'if !poolOK && b.PoolDegraded && r.PoolHealth == "DEGRADED" {', to => 'if !poolOK && r.PoolHealth == "DEGRADED" {',
   test => 'TestPoolCheckAcceptsADegradedPoolAcknowledgedBefore' },
 { name => "a faulted pool passes after a degraded acknowledgement", file => "internal/update/trial/checks.go", unit => "./internal/update/trial",
   from => 'if !poolOK && b.PoolDegraded && r.PoolHealth == "DEGRADED" {', to => 'if !poolOK && b.PoolDegraded {',
   test => 'TestPoolCheckAcceptsADegradedPoolAcknowledgedBefore' },
 # A recorded socket is not a stand-in.
 { name => "a recorded socket stands in for another", file => "internal/update/trial/checks.go", unit => "./internal/update/trial",
   from => '&& !slices.Contains(recorded, k) {', to => '{',
   test => 'TestARecordedSocketDoesNotStandInForAnother' },
 # Offers need a readable index.
 { name => "offers with no readable index are installed from", file => "internal/recon/update/download.go", unit => "./internal/recon/update",
   from => 'if b.Index == nil {', to => 'if false {',
   test => 'TestKeptOffersWithNoReadableIndexAreNotInstalledFrom' },
 # The alarm file.
 { name => "a status read rewrites an unchanged alarm", file => "internal/update/box/state.go", unit => "./internal/update/box",
   from => 'if x.Kind == a.Kind && x.Severity == a.Severity && x.Detail == a.Detail {', to => 'if x.Kind == a.Kind && false {',
   test => 'TestStatusReadDoesNotRewriteAnUnchangedAlarm' },
 { name => "the alarm file is changed with no lock", file => "internal/update/box/alarmlock_unix.go", unit => "./internal/update/box",
   from => 'if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {', to => 'if err := error(nil); err != nil {',
   test => 'TestAlarmsRaisedTogetherAreAllKept' },
 # The trial's menu never waits for a key.
 { name => "a menu that waits makes the trial's menu wait", file => "internal/update/efi/efi.go", unit => "./internal/update/efi",
   from => 'strings.HasPrefix(v, "-") {
		line = SetArg', to => 'strings.HasPrefix(v, "+") {
		line = SetArg',
   test => 'TestTrialMenuNeverWaitsForAKey' },
 { name => "a countdown is overwritten by the trial's", file => "internal/update/efi/efi.go", unit => "./internal/update/efi",
   from => 'strings.HasPrefix(v, "-") {
		line = SetArg', to => 'v != "" {
		line = SetArg',
   test => 'TestTrialMenuNeverWaitsForAKey' },
 { name => "a waiting menu is not warned about at preflight", file => "internal/update/preflight/preflight.go", unit => "./internal/update/preflight",
   from => 'if f.BootMenuWaits {', to => 'if false {',
   test => 'TestABootMenuThatWaitsIsWarnedAbout' },
 # A-3152: the deep verify is the update permission's.
 { name => "a reader may run the deep verify", file => "internal/schema/system/update.go", unit => "./internal/commit",
   from => 'Also: []schema.Need{{Perm: "update", When: "deep"}}', to => 'Also: []schema.Need{}',
   test => 'TestUpdateActionNeedsPermission' },
 { name => "any verify needs the update permission", file => "internal/schema/system/update.go", unit => "./internal/commit",
   from => '{Name: "verify", Needs: "read"', to => '{Name: "verify", Needs: "update"',
   test => 'TestUpdateActionNeedsPermission' },
 { name => "an unknown form of yes is not deep", file => "internal/commit/updateperm.go", unit => "./internal/commit",
   from => 'case "", "no", "false", "off", "0":
			return false
		}
	}
	return true', to => 'case "yes":
			return true
		}
		return false
	}
	return true',
   test => 'TestUpdateActionNeedsPermission' },
]
