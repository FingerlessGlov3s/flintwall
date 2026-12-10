# Break checks for the updater's control group (A-2068) and `flintwalld preflight` (A-2069): each
# breaks one piece and names the test that must notice. The tests in *_linux_test.go files run as
# root on a Linux VM with cgroup2 and the daemons' programs (a net or shard VM):
# VM=root@<address> SSH=... SCP=... MUTATIONS=updfollowups perl test/lab/mutate.pl
my $r  = "internal/recon/update";
my $bx = "internal/update/box";
my $pf = "internal/update/preflight";
my $d  = "cmd/flintwalld";
[
 # The control group (A-2068).
 { name => "an updater run is born outside its control group", file => "$r/exec_linux.go", unit => "./$r",
   from => 'Setpgid: true, UseCgroupFD: true, CgroupFD: cg.fd,', to => 'Setpgid: true,',
   test => '^TestExecAsUpdaterKillsAProcessThatLeftItsGroup$' },
 { name => "a run's group is not killed when it ends", file => "$r/exec_linux.go", unit => "./$r",
   from => 'if err := os.WriteFile(filepath.Join(dir, "cgroup.kill"), []byte("1"), 0o644); err != nil && !errors.Is(err, os.ErrNotExist) {',
   to => 'if err := error(nil); err != nil {',
   test => '^TestExecAsUpdaterKillsAProcessThatLeftItsGroup$' },
 { name => "a run goes on with a parent that is not a cgroup", file => "$r/exec_linux.go", unit => "./$r",
   from => 'if st.Type != unix.CGROUP2_SUPER_MAGIC {', to => 'if false {',
   also => ['if _, err := os.Stat(filepath.Join(dir, "cgroup.kill")); err != nil {', 'if _, err := os.Stat(filepath.Join(dir, "cgroup.kill")); false && err != nil {'],
   test => '^TestExecAsUpdaterRefusesWithoutItsGroup$' },
 { name => "the sweep leaves what a stopped core's runs left", file => "$r/exec_linux.go", unit => "./$r",
   from => 'if err := endCgroup(filepath.Join(updaterCgroupRoot, e.Name()), 5*time.Second); err != nil {',
   to => 'if err := error(nil); err != nil {',
   test => '^TestUpdaterRunsLeftByACoreAreSwept$' },
 { name => "the start does not sweep", file => "$r/update.go", unit => "./$r",
   from => 'n, err := sweepRuns()', to => 'n, err := 0, error(nil)',
   test => '^TestSweepAtStartRaisesWhenItFails$' },
 { name => "a run refused for its group raises nothing", file => "$r/alerts.go", unit => "./$r",
   from => 'if in.GroupError != "" {', to => 'if false {',
   test => '^TestRunGroupAlarm$' },
 { name => "the group alarm never clears", file => "$r/update.go", unit => "./$r",
   from => "\t} else {\n\t\ts.groupErr = \"\"\n\t}", to => "\t}",
   test => '^TestRunGroupAlarm$' },

 # The preflight command (A-2069).
 { name => "a daemon's own check is not run", file => "$d/preflight.go", unit => "./$d",
   from => 'done <- sub.Check(ctx, ops)', to => 'done <- nil',
   test => '^TestPreflightRunsTheDaemonsOwnCheck$' },
 { name => "a failed check prints ok", file => "$d/preflight.go", unit => "./$d",
   from => "\tverdict, code := \"ok\", 0\n\tif !ok {", to => "\tverdict, code := \"ok\", 0\n\tif false {",
   test => '^TestPreflightRunsTheDaemonsOwnCheck$' },
 { name => "a daemon whose check ran is said to be not in use", file => "$d/preflight.go", unit => "./$d",
   from => 'if !ran.Load() {', to => 'if true {',
   test => '^TestPreflightRunsTheDaemonsOwnCheck$' },
 { name => "a check is not held to its own limit", file => "$d/preflight.go", unit => "./$d",
   from => 'ctx, cancel := context.WithTimeout(context.Background(), limit)', to => 'ctx, cancel := context.WithTimeout(context.Background(), 100*limit)',
   test => '^TestPreflightVerdictIsTheProgramsAndBounded$' },
 { name => "a verdict's output is not cut", file => "$d/preflight.go", unit => "./$d",
   from => 'if len(s) > maxVerdict {', to => 'if false {',
   test => '^TestPreflightVerdictIsTheProgramsAndBounded$' },
 { name => "what a check leaves running is not ended", file => "$d/preflight_linux.go", unit => "./$d",
   from => "\tclose(done)\n\tsyscall.Kill(-pgid, syscall.SIGKILL)", to => "\tclose(done)",
   test => '^TestPreflightLeavesNothingRunning$' },

 # The update's reading of it.
 { name => "an image with the command that prints no verdict is taken as nothing to check", file => "$bx/daemonchecks.go", unit => "./$bx",
   from => 'if runErr != nil && olderImage(out) {', to => 'if runErr == nil || olderImage(out) {',
   test => '^TestDaemonChecksNotRunAreSaid$' },
 { name => "a line that is not a verdict is read as one", file => "$bx/daemonchecks.go", unit => "./$bx",
   from => '(f[2] == "ok" || f[2] == "fail")', to => 'true',
   test => '^TestDaemonChecksNotRunAreSaid$' },
 { name => "a daemon not in use is shown as accepting the config", file => "$pf/preflight.go", unit => "./$pf",
   from => 'if v := strings.TrimSpace(d.Output); d.OK && v != "" {', to => 'if v := strings.TrimSpace(d.Output); false && v != "" {',
   test => '^TestDaemonRowsSayWhatTheCheckSaid$' },
 # keepalived's check makes its run directory, so the new image's preflight of a pair's config is not
 # refused for a track file in a directory nothing made (OS test 47, A-2190).
 { name => "the HA check counts on something else making the run directory", file => "internal/recon/ha/ha.go", unit => "./internal/recon/ha",
   from => '		if err := os.MkdirAll(s.o.RunDir, 0o700); err != nil {
			return err
		}
		tmp := filepath.Join(s.o.Dir, "keepalived.conf.check")', to => '		tmp := filepath.Join(s.o.Dir, "keepalived.conf.check")',
   test => '^TestCheckRunsWhereNothingMadeTheRunDirectory$' },
]
