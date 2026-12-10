# Break checks for the HA graceful shutdown wait (A-2650, A-2651): a planned give-up keeps the track
# file at its value from before the hold until its steps are done, and the poll leaves the
# active-only entries alone meanwhile and stopped after. The unit ones run here with go test; the
# last needs the HA lab VM.
# Run with MUTATIONS=hagsw VM=... perl test/lab/mutate.pl
my $h = "internal/recon/ha";
[
 { name => "the track file fails at the start of a planned give-up", file => "$h/ha.go", unit => "./$h",
   from => "	if s.trackHeld != nil {\n		return *s.trackHeld\n	}\n", to => "",
   test => 'TestPlannedGiveUpHoldsTrackThroughGracefulShutdown' },
 { name => "the poll stops active-only entries during the wait", file => "$h/runtime.go", unit => "./$h",
   from => '&& len(s.active) > 0 && s.trackHeld == nil', to => '&& len(s.active) > 0',
   test => 'TestPlannedGiveUpHoldsTrackThroughGracefulShutdown' },
 { name => "the poll starts active-only entries on a held box", file => "$h/runtime.go", unit => "./$h",
   from => 'want := s.machine.Role() == "active" && s.machine.Track() == 0', to => 'want := s.machine.Role() == "active"',
   test => 'TestPlannedGiveUpHoldsTrackThroughGracefulShutdown' },
 { name => "the VIP leaves during graceful-shutdown-wait", file => "$h/ha.go",
   from => "	if s.trackHeld != nil {\n		return *s.trackHeld\n	}\n", to => "",
   test => 'TestEveryHAGracefulShutdownWait' },
]
