# Break checks for the container fixes. Loaded by test/lab/mutate.pl;
# MUTATIONS=p5container runs only these. The ones on files built for Linux (the host, the manager's daemon)
# need ON_VM=1 and a net VM, as ct1122's do.
my $lc = "internal/container/lifecycle/lifecycle.go";
my $mg = "internal/container/manager/manager.go";
my $h = "internal/container/host/host.go";
my $hl = "internal/container/host/host_linux.go";
my $ct = "internal/schema/container/types.go";
my $sg = "internal/container/sign/sign.go";
my $lr = "internal/container/logrelay/logrelay.go";
my $ds = "internal/backup/dataset/dataset.go";
my $up = "internal/recon/container/updates.go";
my $rc = "internal/recon/container/container.go";
my $sf = "internal/recon/container/statusfields.go";
my $sc = "internal/addon/sandbox/seccomp.go";
my $ctr = "cmd/flintwall-ctr/main_linux.go";
return [
 { name => "a shim that never reports has no limit", file => $lc, unit => "./internal/container/manager",
   from => 'func (m *Machine) Spawned(now time.Time) { m.spawnBy = now.Add(StartTimeout) }', to => 'func (m *Machine) Spawned(now time.Time) {}',
   test => 'TestSpawnedShimThatNeverReportsFailsTheStart' },
 { name => "an adopted container is taken as running the config it is sent", file => $mg, unit => "./internal/container/manager",
   from => 'if mk, ok := marks[s.ID]; ok {', to => 'if mk, ok := marks[s.ID]; ok && false {',
   test => 'TestAdoptedContainerRestartsWhenItsConfigChangedWhileTheManagerWasDown' },
 { name => "a shim whose pid is gone is taken as alive", file => $h, unit => "./internal/container/host",
   from => 'return got == "" ||', to => 'return false ||',
   test => 'TestShimEnded' },
 { name => "a reused pid is taken as the shim", file => $h, unit => "./internal/container/host",
   from => '(r.ShimStart != "" && got != r.ShimStart)', to => 'false',
   test => 'TestShimEnded' },
 { name => "a shim killed before its first record is not recorded", file => $hl, unit => "./internal/container/host",
   from => 'WriteShim(record, ShimGone(r, time.Now(), why))', to => '_ = why',
   test => 'TestRecordShimEnd' },
 { name => "an update check holds the lock across the registry", file => $up, unit => "./internal/recon/container",
   from => 'func (s *Subsystem) unlocked(fn func()) {
	s.up.mu.Unlock()
	defer s.up.mu.Lock()
	fn()', to => 'func (s *Subsystem) unlocked(fn func()) {
	fn()',
   test => 'TestSlowRegistryDoesNotHoldTheStatusReads' },
 { name => "a removed container is not deleted", file => $mg, unit => "./internal/container/manager",
   from => 'if rm, ok := m.host.(Remover); ok {', to => 'if rm, ok := m.host.(Remover); ok && false {',
   test => 'TestRemovedContainerLeavesNothingBehind' },
 { name => "a held volume is taken for an orphan", file => $h, unit => "./internal/container/host",
   from => '(!known || !mounts[parts[2]])', to => '(!known || mounts == nil)',
   test => 'TestOrphanDatasets' },
 { name => "destroy takes any dataset", file => $mg, unit => "./internal/container/manager",
   from => 'if !slices.Contains(list, dataset) {', to => 'if false && !slices.Contains(list, dataset) {',
   test => 'TestDestroyOrphanOnlyDestroysAnOrphan' },
 { name => "require admits an unsigned image", file => $ct, unit => "./internal/container/sign",
   from => 'if state != "verified" {', to => 'if false {',
   test => 'TestAdmit' },
 { name => "require admits a signer no longer trusted", file => $ct, unit => "./internal/container/sign",
   from => 'if f == signedBy {', to => 'if f != "" {',
   test => 'TestAdmit' },
 { name => "a policy change restarts a running container", file => $mg, unit => "./internal/container/manager",
   from => 'r.SigPolicy, r.SigKeys = "", nil', to => '',
   test => 'TestSignaturePolicyChangeRestartsNothing' },
 { name => "recent lines are shown unescaped", file => $lr, unit => "./internal/container/logrelay",
   from => 'out[i].Text = Escape(out[i].Text)', to => 'out[i].Text = out[i].Text',
   test => 'TestRingKeepsRawLinesAndEscapesOnRead' },
 { name => "the swap ends with the request", file => $ds, unit => "./internal/backup/dataset",
   from => 'context.WithTimeout(context.WithoutCancel(ctx), swapLimit)', to => 'context.WithTimeout(ctx, swapLimit)',
   test => 'TestRestoreRunsOnWhenTheRequestEndsBetweenTheRenames' },
 { name => "a cut swap is not put back", file => $ds, unit => "./internal/backup/dataset",
   from => '		if j.create {
			if _, err := h.Zfs(ctx, nil, "list", "-H", "-o", "name", j.prev); err == nil {', to => '		if false {
			if _, err := h.Zfs(ctx, nil, "list", "-H", "-o", "name", j.prev); err == nil {',
   test => 'TestRestoreAfterACutSwapPutsTheVolumeBack' },
 { name => "the fetch child may make a process with clone", file => $sc, unit => "./internal/container/fetch",
   from => 'if pr.ThreadsOnly {', to => 'if false {',
   test => 'TestFetchProfileAllowsWhatItNeedsAndNothingElse' },
 { name => "the fetch child may signal any group with tgkill", file => $sc, unit => "./internal/container/fetch",
   from => 'if pr.OwnTgid == 0 {', to => 'if true {',
   test => 'TestFetchProfileAllowsWhatItNeedsAndNothingElse' },
 { name => "two pulls of one digest both unpack", file => $ctr, unit => "./cmd/flintwall-ctr",
   from => '	if stored() {
		return false, nil
	}', to => '',
   test => 'TestTwoPullsOfOneDigestMakeOneDataset' },
 { name => "the container's own loopback is shown as its address", file => $sf, unit => "./internal/recon/container",
   from => '!a.IsLoopback() &&', to => '!a.IsUnspecified() &&',
   test => 'TestNetworkFileParsers' },
 { name => "another interface's counters are shown", file => $sf, unit => "./internal/recon/container",
   from => 'strings.TrimSpace(n) != name', to => 'strings.TrimSpace(n) == ""',
   test => 'TestNetworkFileParsers' },
 { name => "Flintwall's own tables are foreign", file => $sf, unit => "./internal/recon/container",
   from => '!strings.HasPrefix(f[2], "flintwall")', to => 'true',
   test => 'TestNetworkFileParsers' },
 { name => "the log rings are not counted in the manager's memory", file => $rc, unit => "./internal/recon/container",
   from => '+ m.LogRing
}', to => '
}',
   test => 'TestManagerMemoryGrowsWithContainers' },
];
