# Break checks for a restored container volume is moved to the container's id base on start
# (BACKUP-STREAM-2, A-2744), and later work on it. Loaded by test/lab/mutate.pl;
# MUTATIONS=ct1122 runs only these. The ones on the container host need ZFS and root, so run them with
# ON_VM=1 on a net VM (they are not run on the PC).
my $ds = "internal/backup/dataset/dataset.go";
my $h = "internal/container/host/host.go";
my $hl = "internal/container/host/host_linux.go";
return [
 { name => "the id base is read from the volume, not from the snapshot", file => $ds, unit => "./internal/backup/dataset",
   from => 'IDBaseProp, snap)', to => 'IDBaseProp, strings.SplitN(snap, "@", 2)[0])',
   test => 'TestPlanRecordsTheSnapshotsIDBase' },
 { name => "a base that is not a number in a snapshot is taken as none", file => $ds, unit => "./internal/backup/dataset",
   from => 'if err != nil || n < 0 {
		return nil, fmt.Errorf("the snapshot records', to => 'if err != nil || n < 0 {
		return nil, nil
		return nil, fmt.Errorf("the snapshot records',
   test => 'TestPlanRecordsTheSnapshotsIDBase' },
 { name => "a restore does not put the backup's base on the volume", file => $ds, unit => "./internal/backup/dataset",
   from => 'if idBase != nil {', to => 'if false {',
   test => 'TestRestoreRecordsTheBackupsIDBase' },
 { name => "a backup with no base leaves the replaced volume's", file => $ds, unit => "./internal/backup/dataset",
   from => '"inherit", IDBaseProp', to => '"get", IDBaseProp',
   test => 'TestRestoreRecordsTheBackupsIDBase' },
 { name => "a restore that cannot record the base keeps the new volume", file => $ds, unit => "./internal/backup/dataset",
   from => 'undo(true)
		return "", fmt.Errorf("recording the volume\'s id base: %w", err)', to => 'return "", fmt.Errorf("recording the volume\'s id base: %w", err)',
   test => 'TestRestoreThatCannotRecordTheBaseLeavesTheVolumeAsItWas' },
 { name => "a volume with no record is taken to be in the first range", file => $h, unit => "./internal/container/host",
   from => 'return want, false, nil', to => 'return 0, true, nil',
   test => 'TestVolumeBasePlan' },
 { name => "a volume whose base is the container's is walked", file => $h, unit => "./internal/container/host",
   from => 'return n, n != want, nil', to => 'return n, true, nil',
   test => 'TestVolumeBasePlan' },
 { name => "a base that is not a number is guessed at", file => $h, unit => "./internal/container/host",
   from => 'if err != nil || n < 0 {
		return 0, false, fmt.Errorf', to => 'if false {
		return 0, false, fmt.Errorf',
   test => 'TestVolumeBasePlan' },
 { name => "a start does not move a volume's files", file => $hl, unit => "./internal/container/host",
   from => '	if walk {
		if err := safefs.ChownTree(dir, reownRemap(from, want)); err != nil {', to => '	if false && walk {
		if err := safefs.ChownTree(dir, reownRemap(from, want)); err != nil {',
   test => 'TestVolumeRestoredOntoAnotherIDBase' },
 { name => "a start does not record the new base", file => $hl, unit => "./internal/container/host",
   from => '	if strings.TrimSpace(got) == strconv.FormatInt(want, 10) {
		return nil
	}', to => '	if true {
		return nil
	}',
   test => 'TestVolumeRestoredOntoAnotherIDBase' },
 { name => "a made volume does not record its base", file => $hl, unit => "./internal/container/host",
   from => '		if _, err := zfs("set", IDBaseProp+"="+strconv.FormatInt(WantBase(c), 10), ds); err != nil {
			return "", err
		}
', to => '',
   test => 'TestVolumeRestoredOntoAnotherIDBase' },
 { name => "a volume is moved by the wrong direction", file => $hl, unit => "./internal/container/host",
   from => 'reownRemap(from, want)); err != nil {
			return err
		}
	}
	if strings', to => 'reownRemap(want, from)); err != nil {
			return err
		}
	}
	if strings',
   test => 'TestVolumeRestoredOntoAnotherIDBase' },
 # The container manager clears the namespace files nobody holds (NETRUN-1, A-2745).
 { name => "the manager does not sweep at start", file => "internal/container/manager/manager.go", unit => "./internal/container/manager",
   from => '	m.sweep(specs, alive)
', to => '',
   test => 'TestStartClearsLeftoversOfContainersNobodyHolds' },
 { name => "a container with a shim running is not held", file => "internal/container/manager/manager.go", unit => "./internal/container/manager",
   from => '	for id := range alive {
		held[id] = true
	}
', to => '',
   test => 'TestStartClearsLeftoversOfContainersNobodyHolds' },
 { name => "the sweep removes the held containers' files too", file => "internal/container/netattach/sweep_linux.go", unit => "./internal/container/netattach", on_vm => 1,
   from => 'if !ok || keep(id) || !e.Type().IsRegular() {', to => 'if !ok || (keep(id) && false) || !e.Type().IsRegular() {',
   test => 'TestSweepLeftoverNamespaceFiles' },
 { name => "the sweep removes nothing", file => "internal/container/netattach/sweep_linux.go", unit => "./internal/container/netattach", on_vm => 1,
   from => 'if !ok || keep(id) || !e.Type().IsRegular() {', to => 'if !ok || (keep(id) || true) || !e.Type().IsRegular() {',
   test => 'TestSweepLeftoverNamespaceFiles' },
 { name => "the sweep goes for a name with something bound on it", file => "internal/container/netattach/sweep_linux.go", unit => "./internal/container/netattach", on_vm => 1,
   from => '			if bound[p] {', to => '			if false && bound[p] {',
   test => 'TestSweepLeftoverNamespaceFiles' },
 { name => "the sweep takes any file in the directory", file => "internal/container/netattach/sweep.go", unit => "./internal/container/netattach", on_vm => 1,
   from => 'id, ok := strings.CutPrefix(name, "fw-")
	return id, ok && id != ""', to => 'id, _ := strings.CutPrefix(name, "fw-")
	return id, true',
   test => 'TestSweepLeftoverNamespaceFiles' },
 # The lab checks of the container fetch (CT-AUTHHOSTS-1).
 { name => "a realm host that is not listed is followed", file => "internal/container/registry/registry.go",
   from => 'if realm.Host != c.Host && !slices.Contains(c.AuthHosts, realm.Host)', to => 'if false && realm.Host != c.Host && !slices.Contains(c.AuthHosts, realm.Host)',
   test => 'TestContainerRegistryAuthHosts' },
 { name => "a realm host that is listed is refused", file => "internal/container/registry/registry.go",
   from => '!slices.Contains(c.AuthHosts, realm.Host) && !slices.Contains(c.AuthHosts, realm.Hostname()) {', to => '!slices.Contains(c.AuthHosts, "") && !slices.Contains(c.AuthHosts, "-") {',
   test => 'TestContainerRegistryAuthHosts' },
 # The health command (CT-LAB-CHECKS-1, A-2782): lab ones, TestContainerHealthCommandRuntime; run with FW_CT_CRUN
 # set to a crun 1.31 on the VM. The unit ones are TestTimedOutHealthCheckEndsItsCommand and TestHealthArgs.
 { name => "a timed-out health check leaves its command running", file => "internal/container/host/host_linux.go",
   from => '			killHealth(pidFile, c.ID)', to => '			_ = pidFile',
   test => 'TestContainerHealthCommandRuntime' },
 { name => "a health command is not given no-new-privileges", file => "internal/container/host/host_linux.go",
   from => 'pidFile, c.NoNewPrivs, c.Health.Command)', to => 'pidFile, false, c.Health.Command)',
   test => 'TestContainerHealthCommandRuntime' },
 { name => "a timed-out health command is killed whatever cgroup it is in", file => "internal/container/host/healthkill_linux.go", unit => "./internal/container/host",
   from => 'return err == nil && strings.Contains(string(b), id)', to => 'return err == nil && len(b) >= 0',
   test => 'TestCgroupHas' },
 { name => "a timed-out health command's children are left", file => "internal/container/host/healthkill_linux.go", unit => "./internal/container/host",
   from => 'for _, p := range append(descendants("/proc", pid), pid) {', to => 'for _, p := range []int{pid} {',
   test => 'TestTimedOutHealthCheckEndsItsCommand' },
 { name => "the pid file is not handed to crun", file => "internal/container/host/healthkill_linux.go", unit => "./internal/container/host",
   from => 'a := []string{"--root", root, "exec", "--pid-file", pidFile}', to => 'a := []string{"--root", root, "exec"}',
   test => 'TestHealthArgs' },
 { name => "a health check is run as it was before the fix: no pid file, no kill, no no-new-privileges", file => "internal/container/host/host_linux.go",
   from => 'ok, out := execHealth(ctx, h.P.Crun(), healthArgs(h.P.CrunRoot(), oci.RuntimeID(c.ID), pidFile, c.NoNewPrivs, c.Health.Command)...)',
   to => 'ok, out := execHealth(ctx, h.P.Crun(), append([]string{"--root", h.P.CrunRoot(), "exec", oci.RuntimeID(c.ID)}, c.Health.Command...)...)',
   also => ['			killHealth(pidFile, c.ID)', '			_ = pidFile'],
   test => 'TestContainerHealthCommandRuntime' },
];
