# Break checks for the system-state lab tests (net suite): the alarm lines sent to a log action, the
# alarm trap, and the clock alarm. Each breaks one thing and names the test that has to notice.
# Loaded by test/lab/mutate.pl. The e2e tests (TestSystemStateObjectsAsReadAndFull and
# TestSupportBundleHoldsNoSecret) are not run by it; their break checks are done by hand.
return [
 # T-HEALTH-1: the alarm topic's lines.
 { name => "a warning alarm is logged at info", file => "internal/commit/boot.go",
   from => "\tcase alarm.Warning:\n\t\treturn slog.LevelWarn", to => "\tcase alarm.Warning:\n\t\treturn slog.LevelInfo",
   test => 'TestAlarmLinesReachSyslogOnBothFamilies' },
 { name => "a cleared alarm is logged under another message", file => "internal/commit/boot.go",
   from => '"alarm.cleared": "alarm cleared"', to => '"alarm.cleared": "alarm gone"',
   test => 'TestAlarmLinesReachSyslogOnBothFamilies' },
 { name => "alarm lines carry another topic", file => "internal/commit/boot.go",
   from => '"topic", "alarm", "kind", a.Kind, "object"', to => '"topic", "alarms", "kind", a.Kind, "object"',
   test => 'TestAlarmLinesReachSyslogOnBothFamilies' },
 { name => "an acknowledgement is not logged", file => "internal/commit/health.go",
   from => 'e.log.Info(strings.Replace(event, "alarm.", "alarm ", 1), "topic", "alarm", "kind", id,', to => 'e.log.Debug(strings.Replace(event, "alarm.", "alarm ", 1), "topic", "alarm", "kind", id,',
   test => 'TestAlarmLinesReachSyslogOnBothFamilies' },

 # The alarm trap.
 { name => "alarm traps go out whether or not alarm is in traps", file => "internal/recon/snmpd/snmpd.go",
   from => 'if slices.Contains(traps, "alarm") {', to => 'if true || slices.Contains(traps, "alarm") {',
   test => 'TestSNMPAlarmTrap' },
 { name => "alarm traps are never sent", file => "internal/recon/snmpd/snmpd.go",
   from => 'if slices.Contains(traps, "alarm") {', to => 'if false && slices.Contains(traps, "alarm") {',
   test => 'TestSNMPAlarmTrap' },
 { name => "a v3 target is sent a v2c trap", file => "internal/recon/snmpd/snmpd.go",
   from => 'TrapTarget{V3: u.Get("version").Str() != "v2c", Args: args, Host: host}', to => 'TrapTarget{V3: false, Args: args, Host: host}',
   test => 'TestSNMPAlarmTrap' },

 # The clock.
 { name => "clock-unsynced is never raised", file => "internal/recon/clock/alerts.go",
   from => 'if d.NTPOn && d.Sources > 0 && !synced {', to => 'if d.NTPOn && d.Sources > 0 && !synced && false {',
   test => 'TestClockSourcesAndServingThroughAZoneChange' },
 { name => "clock-unsynced is raised with no grace", file => "internal/recon/clock/alerts.go",
   from => 'if now.Sub(s.unsyncedFrom) >= s.o.UnsyncedAfter {', to => 'if now.Sub(s.unsyncedFrom) >= 0 {',
   test => 'TestClockSourcesAndServingThroughAZoneChange' },
 { name => "clock-unsynced stays up once raised", unit => "./internal/recon/clock", file => "internal/recon/clock/alerts.go",
   from => "\t} else {\n\t\ts.unsyncedFrom = time.Time{}\n\t}\n\n\t// clock-stepped", to => "\t} else if false {\n\t\ts.unsyncedFrom = time.Time{}\n\t}\n\n\t// clock-stepped",
   test => 'TestUnsyncedAlarmWaitsAndEscalates' },

 # T-HA, the peer's alarms (TestHAPeerHealthFollowsThePeersErrors, on both families of the sync link).
 { name => "the peer is never said to need attention", file => "internal/ha/role/role.go",
   from => 'func (h PeerHealth) NeedsAttention() bool { return h.Highest == "error" || h.Highest == "critical" }', to => 'func (h PeerHealth) NeedsAttention() bool { return false }',
   test => 'TestHAPeerHealthFollowsThePeersErrors' },
 { name => "a warning at the peer needs attention", file => "internal/ha/role/role.go",
   from => 'func (h PeerHealth) NeedsAttention() bool { return h.Highest == "error" || h.Highest == "critical" }', to => 'func (h PeerHealth) NeedsAttention() bool { return h.Highest == "error" || h.Highest == "critical" || h.Highest == "warning" }',
   test => 'TestHAPeerHealthFollowsThePeersErrors' },
 { name => "everything at the peer needs attention", file => "internal/ha/role/role.go",
   from => 'func (h PeerHealth) NeedsAttention() bool { return h.Highest == "error" || h.Highest == "critical" }', to => 'func (h PeerHealth) NeedsAttention() bool { return true }',
   test => 'TestHAPeerHealthFollowsThePeersErrors' },
 { name => "the heartbeat carries no health", file => "internal/ha/replica/replica.go",
   from => 'Freeze: l.Freeze, Running: l.Running, UpdateState: l.UpdateState, ActiveOnlyBusy: l.ActiveOnlyBusy, Health: &l.Health,', to => 'Freeze: l.Freeze, Running: l.Running, UpdateState: l.UpdateState, ActiveOnlyBusy: l.ActiveOnlyBusy,',
   test => 'TestHAPeerHealthFollowsThePeersErrors' },
 { name => "the peer's health is dropped on receipt", file => "internal/ha/replica/replica.go",
   from => "	if r.peer.Health != nil {
		p.Health = *r.peer.Health
	}", to => "	if r.peer.Health != nil && false {
		p.Health = *r.peer.Health
	}",
   test => 'TestHAPeerHealthFollowsThePeersErrors' },
 { name => "the box sends its alarms without the highest severity", file => "cmd/flintwalld/ha.go",
   from => 'return role.PeerHealth{Highest: c.Highest, Critical: c.Critical,', to => 'return role.PeerHealth{Highest: "", Critical: c.Critical,',
   test => 'TestHAPeerHealthFollowsThePeersErrors' },
 { name => "the alarm is raised at the wrong severity", file => "internal/recon/ha/status.go",
   from => 'out = append(out, recon.Alert{Kind: "ha-peer-health", Severity: pr.Health.Highest,', to => 'out = append(out, recon.Alert{Kind: "ha-peer-health", Severity: "info",',
   test => 'TestHAPeerHealthFollowsThePeersErrors' },
 { name => "the alarm is read from the option, not the replicator", file => "internal/recon/ha/status.go",
   from => "	pr := s.peer()
", to => "	pr := s.o.Peer()
",
   test => 'TestHAPeerHealthFollowsThePeersErrors' },
 { name => "the health summary reads the option, not the replicator", file => "internal/recon/ha/replica.go",
   from => "func (s *Subsystem) PeerHealthText() string {
	p := s.peer()", to => "func (s *Subsystem) PeerHealthText() string {
	p := s.o.Peer()",
   test => 'TestHAPeerHealthFollowsThePeersErrors' },
];
