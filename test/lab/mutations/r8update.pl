# Break checks for the fixes (A-4120 to A-4129): keep-auth to a version with no
# known schema, the partition GUID, an activation's pool and acknowledgements, the pair's way back, what
# update-pair says and when, the alarm for two releases, a start with no status, a stray trial menu and the
# listener check's one-for-one rule. Run with MUTATIONS=r8update perl test/lab/mutate.pl. All are unit tests;
# the sgdisk one is a Linux test, so it needs VM=root@<address>.
my $ru = "internal/recon/update";
my $bx = "internal/update/box";
[
 { name => "keep-auth is accepted for a version with no known schema", file => "$ru/be.go", unit => "./$ru",
   from => 'if be.Schema == 0 {', to => 'if false && be.Schema == 0 {',
   test => 'TestBEActivateKeepAuthRefusesAnUnrecordedSchema' },
 { name => "a boot environment's schema is never learned from its manifest", file => "internal/update/bootenv/bootenv.go", unit => "./internal/update/bootenv",
   from => 'if b.Schema == 0 && m.ReadSchema != nil && b.State != Preparing {', to => 'if false && b.Schema == 0 && m.ReadSchema != nil && b.State != Preparing {',
   test => 'TestListLearnsAnUnrecordedSchema' },
 { name => "a learned schema is not kept, so it is asked every time", file => "internal/update/bootenv/bootenv.go", unit => "./internal/update/bootenv",
   from => '_ = m.ZFS.Set(ds, map[string]string{PropSchema: strconv.Itoa(v)})', to => '_ = ds',
   test => 'TestListLearnsAnUnrecordedSchema' },
 { name => "a line that is not a GUID is taken for one", file => "$bx/partuuid.go", unit => "./$bx",
   from => 'if m == nil || !guidRe.MatchString(m[1]) {', to => 'if m == nil {',
   test => 'TestPartUUIDFromSgdisk' },
 { name => "the ESP's GUID is read with blkid again", file => "$bx/linux.go", unit => "./$bx",
   from => 'sg, _ := s.run("sgdisk", "-i", "1", d)', to => 'sg, _ := s.run("blkid", "-s", "PARTUUID", "-o", "value", dev)',
   test => 'TestESPsReadThePartitionGUIDFromSgdisk' },
 { name => "an activation reads no pool", file => "$bx/updater.go", unit => "./$bx",
   from => 'rows := []preflight.Row{preflight.PoolRow(facts.PoolState)}', to => 'rows := []preflight.Row{}; _ = facts',
   test => 'TestActivateThroughATrialReadsThePool' },
 { name => "an activation's trial is not told degraded-pool", file => "$ru/flow.go", unit => "./$ru",
   from => 'if slices.Contains(in.Acks, "degraded-pool") {', to => 'if false && slices.Contains(in.Acks, "degraded-pool") {',
   test => 'TestBEActivateThroughATrialTakesAcknowledgements|TestPairRevertGoesToTheVersionItCameFrom' },
 { name => "an activation's state carries no acknowledgements", file => "$ru/be.go", unit => "./$ru",
   from => 'Force: flag("force", false), Acks: acks,', to => 'Force: flag("force", false),',
   test => 'TestBEActivateThroughATrialTakesAcknowledgements' },
 { name => "the pair's way back goes to the newest, not the one it came from", file => "$ru/pair.go", unit => "./$ru",
   from => 'if ranFrom != "" && e.Name == ranFrom &&', to => 'if false && ranFrom != "" && e.Name == ranFrom &&',
   test => 'TestPairRevertGoesToTheVersionItCameFrom' },
 { name => "the pair's way back carries no acknowledgement of the backup", file => "$ru/pair.go", unit => "./$ru",
   from => '[]any{ackAuth, ackNoBackup, "degraded-pool"}', to => '[]any{ackAuth}',
   test => 'TestPairRevertGoesToTheVersionItCameFrom' },
 { name => "the peer is rolled back as soon as it is asked", file => "internal/ha/update/update.go", unit => "./internal/ha/update",
   from => 'err := r.wait(ctx, r.ReadyWithin, func() (bool, error) { return w.PeerRolledBack(ctx, d.Version()) })', to => 'var err error; _ = w',
   test => 'TestThePeerRolledBackOnlyWhenItsHeartbeatSaysSo' },
 { name => "done is written on the trial's boot", file => "internal/ha/update/update.go", unit => "./internal/ha/update",
   from => 'o.UpdateOutcome(context.Background(), st.Image.Version) != OutcomeCommitted {', to => 'o.UpdateOutcome(context.Background(), st.Image.Version) == "never" {',
   test => 'TestDoneIsWrittenWhenTheTrialCommits' },
 { name => "a waiting result is never finished", file => "internal/ha/update/update.go", unit => "./internal/ha/update",
   from => 'case OutcomeCommitted:', to => 'case "never":',
   test => 'TestDoneIsWrittenWhenTheTrialCommits' },
 { name => "two releases raise no alarm", file => "internal/recon/ha/status.go", unit => "./internal/recon/ha",
   from => 'mine != "" && mine != pv {', to => 'mine != "" && mine == pv {',
   test => 'TestAPairOnTwoReleasesRaisesAnAlarm' },
 { name => "a start with no status decides the flow", file => "$ru/flow.go", unit => "./$ru",
   from => 'if b == nil && in != nil && in.State != StFailed {', to => 'if false && b == nil && in != nil && in.State != StFailed {',
   test => 'TestRestartWithNoStatusKeepsTheFlowUntilItCanBeRead' },
 { name => "a deferred reconcile never runs again", file => "$ru/flow.go", unit => "./$ru",
   from => '	if again {
		s.recoverFlow(ctx, env)', to => '	if false && again {
		s.recoverFlow(ctx, env)',
   test => 'TestRestartWithNoStatusKeepsTheFlowUntilItCanBeRead' },
 { name => "a stray trial menu is reset only while a preparation exists", file => "$bx/updater.go", unit => "./$bx",
   from => '	if !u.trialMenuArmed() {
		return
	}
	if err := u.resetTrialMenus("", ""); err != nil {
		u.logf("couldn\'t put the trial\'s boot menu back: %v", err)
		return
	}', to => '	if p, _ := u.loadPrepared(); p == nil || !u.trialMenuArmed() {
		return
	}
	if err := u.resetTrialMenus("", ""); err != nil {
		u.logf("couldn\'t put the trial\'s boot menu back: %v", err)
		return
	}',
   test => 'TestATrialMenuWithNoRecordAndNoPreparationIsPutBack' },
 { name => "a lost socket stands for every new one", file => "internal/update/trial/checks.go", unit => "./internal/update/trial",
   from => 'lost = slices.Delete(lost, i, i+1)', to => '_ = i',
   test => 'TestListenersFollowAnAddressThatChanged' },
]
