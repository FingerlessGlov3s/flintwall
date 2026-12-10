# Break checks for M8 step 5: an acknowledgement and its undoing are sent on the event socket, so
# every page's alarm count follows at once (A-4372), and the tour's alarm stand-in raises what the tour reads
# (A-4375). Run with MUTATIONS=m8views perl test/lab/mutate.pl. They run as unit tests, with no VM. The interface's
# own break checks are by hand.
[
 { name => "an acknowledgement is not published", file => "internal/commit/health.go", unit => "./internal/commit",
   from => "\te.bus.publish(Event{Kind: event, Time: changed, Path: system.HealthPath, Data: map[string]any{\"alarm\": withSeverity(now, severityOf(now))}})",
   to => "\t_, _ = changed, now",
   test => 'TestHubAlarmAcknowledgedReachesReaders' },
 { name => "an acknowledgement is published as the other event", file => "internal/commit/health.go", unit => "./internal/commit",
   from => "\tevent := \"alarm.unacknowledged\"\n\tif on {\n\t\tevent = \"alarm.acknowledged\"\n\t}",
   to => "\tevent := \"alarm.acknowledged\"\n\tif on {\n\t\tevent = \"alarm.unacknowledged\"\n\t}",
   test => 'TestHubAlarmAcknowledgedReachesReaders' },
 { name => "an acknowledgement's alarm is sent as it was before", file => "internal/commit/health.go", unit => "./internal/commit",
   from => "\t\tnow = e.alarms[i]\n", to => "",
   test => 'TestHubAlarmAcknowledgedReachesReaders' },
 { name => "the tour's stand-in raises nothing", file => "internal/web/viewstour_test.go", unit => "./internal/web",
   from => "\tgo e.RaiseAlarm(kind, \"every check of the route via \"+n+\" failed\")", to => "\t_ = e",
   test => 'TestTourViewsStandIn' },
 { name => "the tour box has no /system/health", file => "internal/web/uitour_test.go", unit => "./internal/web",
   from => "objs = append(objs, &tourAlarm, &system.Health)", to => "objs = append(objs, &tourAlarm)",
   test => 'TestTourViewsStandIn' },
 { name => "ping's prefix said twice again", file => "internal/recon/tool/ping.go", unit => "./internal/recon/tool",
   from => 'func pingErr(msg string) string { return "ping: " + strings.TrimPrefix(msg, "ping: ") }',
   to => 'func pingErr(msg string) string { return "ping: " + msg }',
   test => 'TestPingErrSaysThePrefixOnce' },
]
