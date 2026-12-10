# Break checks for the fixes (A-4050 to A-4059): the module map, the boot menu's console line and its
# hook, the default serial port, trim, the retire mark, a sleeping drive, the follower of pool events, the
# integrity walk, smart-test. All unit; no VM. Run with MUTATIONS=r8platform perl test/lab/mutate.pl
my $bc = "internal/recon/platform/bootconf.go";
my $co = "internal/recon/platform/console.go";
my $d  = "internal/recon/disk/disk.go";
my $pl = "internal/recon/disk/pool.go";
[
 { name => "a loopback row asks for no driver", file => $bc, unit => "./internal/recon/platform",
   from => '"/interface/loopback":     {"dummy"},', to => '',
   test => 'TestDriversTheConfigAsksForAreListedAndWarned' },
 { name => "use-vmac asks for no driver", file => $bc, unit => "./internal/recon/platform",
   from => "if v.Bool() {\n\t\t\treturn []string{\"macvlan\"}", to => "if false {\n\t\t\treturn []string{\"macvlan\"}",
   test => 'TestDriversTheConfigAsksForAreListedAndWarned' },
 { name => "a container's network asks for no driver", file => $bc, unit => "./internal/recon/platform",
   from => "if v.Str() != \"\" {\n\t\t\treturn []string{\"veth\"}", to => "if false {\n\t\t\treturn []string{\"veth\"}",
   test => 'TestDriversTheConfigAsksForAreListedAndWarned' },
 { name => "a route's congctl asks for no driver", file => $bc, unit => "./internal/recon/platform",
   from => '{"/ip/route", "congctl", "TCP congestion control", congModule},', to => '',
   test => 'TestDriversTheConfigAsksForAreListedAndWarned' },
 { name => "a filter's set-congctl asks for no driver", file => $bc, unit => "./internal/recon/platform",
   from => '{"/routing/filter", "set-congctl", "TCP congestion control", congModule},', to => '',
   test => 'TestDriversTheConfigAsksForAreListedAndWarned' },
 { name => "a built-in congestion control is a module", file => $bc, unit => "./internal/recon/platform",
   from => ' && n != "cubic" && n != "reno" {', to => ' {',
   test => 'TestDriversTheConfigAsksForAreListedAndWarned' },
 { name => "the commit warning ignores the field-driven drivers", file => $bc, unit => "./internal/recon/platform",
   from => 'for _, n := range needsOf(cfgRows(cfg)) {', to => 'for _, n := range []need(nil) {',
   test => 'TestDriversTheConfigAsksForAreListedAndWarned|TestAnInterfaceWhoseDriverIsNotLoadedIsWarned' },

 { name => "a driver the image carries has no row that asks for it", file => $bc, unit => "./internal/recon/platform",
   from => 'return []string{"macvlan"}', to => 'return nil',
   test => 'TestEveryDriverTheImageCarriesIsMappedOrExempt' },
 { name => "a mapped tunnel driver is dropped from the map", file => $bc, unit => "./internal/recon/platform",
   from => '"/interface/vxlan":        {"vxlan"},', to => '',
   test => 'TestEveryDriverTheImageCarriesIsMappedOrExempt' },

 { name => "the install's menu line names a port the box does not have", file => "image/fwplatform/cmdline.go", unit => "./image/fwplatform",
   from => '(IsUSBSerialPort(port) || !PortPresent(port))', to => '(IsUSBSerialPort(port))',
   test => 'TestBootMenuLineLeavesOutAPortTheBoxDoesNotHave' },
 { name => "every port is taken for one the box has", file => "image/fwplatform/console.go", unit => "./image/fwplatform",
   from => 'return err == nil && strings.TrimSpace(string(b)) != "0"', to => 'return err == nil && len(b) > 0',
   test => 'TestSerialPortPresentReadsSys' },
 { name => "a port with no driver is taken for one the box has", file => "image/fwplatform/console.go", unit => "./image/fwplatform",
   from => 'if _, err := os.Lstat(filepath.Join(t, "device", "driver")); err != nil {
		return false
	}
	b, err := os.ReadFile(filepath.Join(t, "type"))', to => 'b, err := os.ReadFile(filepath.Join(t, "type"))',
   test => 'TestSerialPortPresentReadsSys' },
 { name => "the core's wanted menu line names a port the box does not have", file => $co, unit => "./internal/recon/platform",
   from => ' || !s.portPresent(v.Serial)) {', to => ') {',
   test => 'TestAPortTheBoxDoesNotHaveIsWarnedAndKeptOffTheMenu' },
 { name => "a port the box does not have is not warned", file => $co, unit => "./internal/recon/platform",
   from => 'if port == "" || s.portPresent(port) {', to => 'if true {',
   test => 'TestAPortTheBoxDoesNotHaveIsWarnedAndKeptOffTheMenu' },
 { name => "an empty port is warned", file => $co, unit => "./internal/recon/platform",
   from => 'if port == "" || s.portPresent(port) {', to => 'if s.portPresent(port) {',
   test => 'TestAPortTheBoxDoesNotHaveIsWarnedAndKeptOffTheMenu' },
 { name => "serial off is warned about a port", file => $co, unit => "./internal/recon/platform",
   from => 'if !ok || !r.Flag("serial", true) {', to => 'if !ok {',
   test => 'TestAPortTheBoxDoesNotHaveIsWarnedAndKeptOffTheMenu' },
 { name => "the commit does not ask the console warning", file => "internal/recon/platform/cpu.go", unit => "./internal/recon/platform",
   from => ', s.ConsoleWarnings(cfg)...)', to => ', []schema.Problem(nil)...)',
   test => 'TestAPortTheBoxDoesNotHaveIsWarnedAndKeptOffTheMenu' },

 { name => "a node with no UART is a console that is there", file => $co, unit => "./internal/recon/platform",
   from => 'name, "type"))) == "0" {', to => 'name, "type"))) == "no" {',
   test => 'TestAConsoleOnANodeWithNoUARTIsAnAlarm' },
 { name => "a device plugged in moves the default console", file => $co, unit => "./internal/recon/platform",
   from => 'if serialDevice(name) {
				return name', to => 'if false {
				return name',
   test => 'TestConsoleDefaultPortKeepsWhatTheCommandLineHas' },
 { name => "a named serial-port is overridden by the command line", file => $co, unit => "./internal/recon/platform",
   from => 'if p := s.cmdlineSerialPort(); p != "" {', to => 'if p := s.cmdlineSerialPort(); p != "" || true {',
   test => 'TestConsoleDefaultPortKeepsWhatTheCommandLineHas|TestConsoleDefaultPortIgnoresAUSBDeviceWhileABuiltInPortIsThere' },

 { name => "a suspended trim counts as running", file => $pl, unit => "./internal/recon/disk",
   from => 'case d.Trim == "ACTIVE": //', to => 'case d.Trim == "ACTIVE" || d.Trim == "SUSPENDED": //',
   test => 'TestTrimAlreadyRunningIsLeftAlone|TestTrimVerdictMixedPool' },
 { name => "an old trim is never overdue", file => $pl, unit => "./internal/recon/disk",
   from => 'if age := now.Sub(time.Unix(newest, 0)); age > limit {
		return recon.Alert{Kind: "disk-trim-failed:"', to => 'if age := now.Sub(time.Unix(newest, 0)); age > limit && false {
		return recon.Alert{Kind: "disk-trim-failed:"',
   test => 'TestTrimOverdueIsSaid' },
 { name => "a trim running now is overdue", file => $pl, unit => "./internal/recon/disk",
   from => "if d.Trim == \"ACTIVE\" {\n\t\t\treturn recon.Alert{}, false", to => "if false {\n\t\t\treturn recon.Alert{}, false",
   test => 'TestTrimOverdueIsSaid' },
 { name => "a trim the core started is not counted", file => $pl, unit => "./internal/recon/disk",
   from => 'newest = max(newest, ranAt.Unix())', to => '',
   test => 'TestTrimOverdueIsSaid|TestTrimScheduleStartsOnceAtItsSlot' },
 { name => "the overdue trim is not raised", file => $pl, unit => "./internal/recon/disk",
   from => 'ok && tf == "" {', to => 'ok && false {',
   test => 'TestTrimOverdueAlarmIsRaisedByTheSubsystem|TestTrimOverdueIsSaid' },

 { name => "a second replace overwrites the first's mark", file => "image/fwplatform/retire.go", unit => "./image/fwplatform",
   from => 'kept = append(kept, retireRec{disk, guid})', to => 'kept = []retireRec{{disk, guid}}',
   test => 'TestMarkRetireAddsToTheRecords' },
 { name => "a record for the same disk is doubled", file => "image/fwplatform/retire.go", unit => "./image/fwplatform",
   from => 'if (guid != "" && r.guid == guid) || (guid == "" && r.disk == disk) {', to => 'if false {',
   test => 'TestMarkRetireAddsToTheRecords' },
 { name => "the retire mark is followed by name, not GUID", file => "image/fwplatform/retire.go", unit => "./image/fwplatform",
   from => 'if r.guid != "" {
		d, ok := find(r.guid)', to => 'if false {
		d, ok := find(r.guid)',
   test => 'TestRetireFollowsTheGUIDWhenNamesMove' },
 { name => "a disk that is gone is kept while a replace runs", file => "image/fwplatform/retire.go", unit => "./image/fwplatform",
   from => '			if replacing {
				return retireWait, r.disk
			}', to => '',
   test => 'TestRetireFollowsTheGUIDWhenNamesMove' },

 { name => "a sleeping drive's reading is not found by its device", file => $d, unit => "./internal/recon/disk",
   from => '} else if old, ok := byDevice(s.readings, r.Device); ok {', to => '} else if old, ok := byDevice(s.readings, r.Device); ok && false {',
   test => 'TestASleepingDriveKeepsItsLastReading' },
 { name => "two readings on a device are taken for one", file => $d, unit => "./internal/recon/disk",
   from => 'return found, n == 1', to => 'return found, n >= 1',
   test => 'TestASleepingDriveKeepsItsLastReading|TestByDeviceNeedsOneReading' },

 { name => "a failed start of the events follower ends it", file => $d, unit => "./internal/recon/disk",
   from => "			select {
			case <-ctx.Done():
			case <-time.After(followRetry):
			}
			continue", to => "			return",
   test => 'TestTheFollowerOfEventsStartsAgainAndSaysWhenItIsDown' },
 { name => "a follower that stays down raises nothing", file => $d, unit => "./internal/recon/disk",
   from => 'if s.followDown != "" && s.o.Now().Sub(s.followSince) >= followAlarmAfter {', to => 'if false {',
   test => 'TestTheFollowerOfEventsStartsAgainAndSaysWhenItIsDown' },
 { name => "the alarm is raised at the first failed start", file => $d, unit => "./internal/recon/disk",
   from => 'if s.followDown != "" && s.o.Now().Sub(s.followSince) >= followAlarmAfter {', to => 'if s.followDown != "" {',
   test => 'TestTheFollowerOfEventsStartsAgainAndSaysWhenItIsDown' },
 { name => "a follower that is up still says it is down", file => $d, unit => "./internal/recon/disk",
   from => "s.followDown, s.followSince = \"\", time.Time{}", to => "s.followSince = time.Time{}",
   test => 'TestTheFollowerOfEventsStartsAgainAndSaysWhenItIsDown' },

 { name => "the audit walk ignores its context", file => "internal/store/audit.go", unit => "./internal/store",
   from => "			if err := ctx.Err(); err != nil {
				return err
			}
			b, err := br.ReadBytes", to => "			b, err := br.ReadBytes",
   test => 'TestAuditWalkStopsWithItsContext' },
 { name => "the commit log walk ignores its context", file => "internal/store/log.go", unit => "./internal/store",
   from => "		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if logScanHook != nil {", to => "		if logScanHook != nil {",
   test => 'TestLogWalkStopsWithItsContext' },
 { name => "a stopped integrity walk raises an alarm", file => "internal/commit/boot.go", unit => "./internal/commit",
   from => "		if ctx.Err() != nil {
			return out, err
		}", to => '',
   test => 'TestIntegrityWalkStoppedByItsContextRaisesNothing' },

 { name => "a refused self-test is a result", file => $d, unit => "./internal/recon/disk",
   from => 'if smartCommandFailed(err) || out == "" {', to => 'if out == "" {',
   test => 'TestSmartTestRefusedByTheDriveIsAnError' },
 { name => "a health bit is a failed command", file => $d, unit => "./internal/recon/disk",
   from => 'return code < 0 || code&7 != 0', to => 'return code != 0',
   test => 'TestSmartTestRefusedByTheDriveIsAnError' },
 { name => "a refused long test is recorded as running", file => $d, unit => "./internal/recon/disk",
   from => 'if !smartCommandFailed(err) {
		s.mu.Lock()', to => 'if true {
		s.mu.Lock()',
   test => 'TestSmartTestRefusedByTheDriveIsAnError' },
]
