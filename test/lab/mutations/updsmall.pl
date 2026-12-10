# Break checks for the small update fixes (A-2724, A-2725): each breaks one fix and names the test that
# must notice. All run as unit tests, so no VM is needed: MUTATIONS=updsmall perl test/lab/mutate.pl
my $bx = "internal/update/box";
my $r  = "internal/recon/update";
[
 { name => "accepting a timer leaves the status cache as it was", file => "$r/be.go", unit => "./$r",
   from => "\ts.snap = snapshot{}\n\ts.mu.Unlock()\n\treturn map[string]any{\"accepted\"", to => "\ts.mu.Unlock()\n\treturn map[string]any{\"accepted\"",
   test => '^TestSelfTestAcceptEmptiesTheStatusCache$' },
 { name => "a refused acceptance empties the status cache too", file => "$r/be.go", unit => "./$r",
   from => "\tif err != nil {\n\t\treturn nil, fmt.Errorf(\"fw-update self-test accept: %s\", failReason(err, errOut))",
   to => "\ts.mu.Lock()\n\ts.snap = snapshot{}\n\ts.mu.Unlock()\n\tif err != nil {\n\t\treturn nil, fmt.Errorf(\"fw-update self-test accept: %s\", failReason(err, errOut))",
   test => '^TestSelfTestAcceptEmptiesTheStatusCache$' },
 { name => "no driver named still reads a timer", file => "$bx/kernel.go", unit => "./$bx",
   from => "\tif driver == \"\" {\n\t\treturn \"unknown\"\n\t}\n", to => "",
   test => '^TestHangReportAsksTheRecordedTimer$' },
 { name => "the trial report reads a timer nobody recorded", file => "$bx/updater.go", unit => "./$bx",
   from => 'WatchdogReset: u.P.WatchdogReset(u.P.ProvedWatchdog(u.Sys.BoardID())),', to => 'WatchdogReset: u.P.WatchdogReset("i6300esb"),',
   test => '^TestHangReportAsksTheRecordedTimer$' },
 { name => "the self-test asks no timer in particular", file => "$bx/selftestrun.go", unit => "./$bx",
   from => 'switch u.P.WatchdogReset(driver) {', to => 'switch u.P.WatchdogReset("") {',
   test => '^TestSelfTestHonouredThenTheSecondTimerResets$|^TestSelfTest' },
 { name => "two timers that can't be told apart are read anyway", file => "$bx/kernel.go", unit => "./$bx",
   from => "\tif len(unowned) == 1 {", to => "\tif len(unowned) >= 1 {",
   test => '^TestWatchdogResetAmbiguousTimersAreUnknown$' },
 { name => "a timer that can't say reads as no", file => "$bx/kernel.go", unit => "./$bx",
   from => "\t\t\treturn \"no\"\n\t\t}\n\t}\n\treturn \"unknown\"", to => "\t\t\treturn \"no\"\n\t\t}\n\t}\n\treturn \"no\"",
   test => '^TestWatchdogResetAndUnclean$|^TestHangReportAsksTheRecordedTimer$' },
];
