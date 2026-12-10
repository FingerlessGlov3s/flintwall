# Break checks for earlier Rust items fixed (C-2, C-3, C-4, P-4,
# S-4, L-14, L-15, L-16, the helper's liveness check and the database frame's goroutine), the ones that
# run on the development PC: the connection log's cargo tests and the core's Go unit tests.
#   MUTATIONS=ownrust perl test/lab/mutate.pl
# The logd fixes and the helper's system call filter are cargo tests that need Linux; they were broken
# by hand on a net VM.
my $cl = "rust/connlog";
[
 { name => "a denied message that gets no tuple is dropped uncounted", file => "$cl/src/connlog.rs", cargo => $cl,
   from => "self.c.denied_dropped += 1; // no tuple came", to => "",
   test => 'a_denied_message_that_makes_no_record_is_counted' },
 { name => "a denied attempt that ended in the tick is uncounted", file => "$cl/src/connlog.rs", cargo => $cl,
   from => "self.c.denied_dropped += 1; // ended in the tick", to => "",
   test => 'a_denied_message_that_makes_no_record_is_counted' },
 { name => "a record's time is the age clock's", file => "$cl/src/connlog.rs", cargo => $cl,
   from => "time: p.first_wall,", to => "time: p.first,",
   test => 'a_wall_clock_step_back_changes_no_age' },
 { name => "a connection's end is stamped on the age clock", file => "$cl/src/connlog.rs", cargo => $cl,
   from => "at: now + self.off,", to => "at: now,",
   test => 'an_end_record_is_stamped_and_timed_on_the_wall_clock' },
 { name => "the live table is built in one slice", file => "$cl/src/connlog.rs", cargo => $cl,
   from => "d.pos = end;", to => "d.pos = d.ids.len();",
   test => 'the_live_table_in_slices_is_the_table' },
 { name => "a connection that went is still in the live table", file => "$cl/src/connlog.rs", cargo => $cl,
   from => "if let Some(r) = self.by_conn.get(&id) {", to => "if let Some(r) = self.by_conn.values().next() {",
   test => 'the_live_table_in_slices_is_the_table' },
 { name => "the group logd may bind is not written", file => "internal/recon/logging/logging.go", unit => "./internal/recon/logging",
   from => "gerr = logd.WriteGroupFile(s.o.GroupFile, cfg.NflogGroup)", to => "gerr = nil",
   test => 'TestTheGroupLogdMayBindIsWrittenAndKept' },
 { name => "a missing group file is no op", file => "internal/recon/logging/logging.go", unit => "./internal/recon/logging",
   from => '(s.o.GroupFile == "" || actual.(State).Group == d.Group)', to => 'true',
   test => 'TestTheGroupLogdMayBindIsWrittenAndKept' },
 { name => "a silent helper is not ended", file => "internal/recon/fw/connlog_helper.go", unit => "./internal/recon/fw",
   from => "if silent > limit {", to => "if false && silent > limit {",
   test => 'TestAHelperThatSendsNoStatsIsEnded' },
 { name => "a helper still starting is held to the running limit", file => "internal/recon/fw/connlog_helper.go", unit => "./internal/recon/fw",
   from => "limit = helperStartTimeout", to => "limit = helperStatsTimeout",
   test => 'TestAHelperThatSendsNoStatsIsEnded' },
 { name => "the database frame is sent on the loop", file => "internal/recon/fw/connlog_helper.go", unit => "./internal/recon/fw",
   from => "go func() { // the database frame", to => "func() { // the database frame",
   test => 'TestTheDatabaseFrameIsSentOffTheLoop' },
]
