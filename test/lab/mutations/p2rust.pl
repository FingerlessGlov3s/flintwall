# Break checks for the logging fixes (section 08), the ones that run on the
# development PC: the connection log's cargo tests and the core's Go unit tests.
#   MUTATIONS=p2rust perl test/lab/mutate.pl
# The logd fixes (the disk search's memory of a file's start, the collector backoff, a sink that
# could not be made, the connection limit) are cargo tests that need Linux and were broken by hand
# on a net VM.
my $cl = "rust/connlog";
[
 { name => "an IP database integer of any length is folded", file => "$cl/src/mmdb.rs", cargo => $cl,
   from => "if size > 8 {", to => "if size > 800 {",
   test => 'an_integer_longer_than_eight_bytes_is_refused' },
 { name => "a connection's mangle list is not capped", file => "$cl/src/connlog.rs", cargo => $cl,
   from => "if p.mangle.len() < MANGLE_LIST_MAX {", to => "if true {",
   test => 'a_repeated_syn_cannot_grow_a_mangle_list_without_limit' },
 { name => "what the mangle cap left out isn't said", file => "$cl/src/connlog.rs", cargo => $cl,
   from => "if p.mangle_over > 0 {", to => "if false {",
   test => 'a_repeated_syn_cannot_grow_a_mangle_list_without_limit' },
 { name => "reading the log shares the one logd connection", file => "internal/recon/logging/logging.go", unit => "./internal/recon/logging",
   from => "if s.o.Reads != nil {", to => "if false && s.o.Reads != nil {",
   test => 'TestAReadingTheLogDoesNotHoldStatus' },
 { name => "an action logd couldn't make raises no alarm", file => "internal/recon/logging/logging.go", unit => "./internal/recon/logging",
   from => 'if why, _ := st.Actions[name]["setup-error"].(string); why != "" {',
   to => 'if why, _ := st.Actions[name]["setup-error"].(string); false && why != "" {',
   test => 'TestAnActionThatCouldNotBeMadeRaisesAnAlarm' },
 { name => "a frame to the helper can wait for ever", file => "internal/recon/fw/connlog_helper.go", unit => "./internal/recon/fw",
   from => "_ = d.SetWriteDeadline(time.Now().Add(helperWriteTimeout))", to => "_ = d",
   test => 'TestAHelperThatStopsReadingCannotHoldASend' },
 { name => "a line seen before a break is noted again", file => "internal/recon/accounts/sshlog.go", unit => "./internal/recon/accounts",
   from => "if e.ID <= after && after != 0 {", to => "if false {",
   test => 'TestWatchSSHNotesALineOnceAcrossABreak' },
]
