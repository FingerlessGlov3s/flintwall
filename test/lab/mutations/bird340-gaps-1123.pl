# Break checks for the BIRD crash watch the net tests run (A-3131). All are lab ones, as the
# watch reads the VM's kernel log: VM=root@<address>, with SSH and SCP set as run-net-tests.sh takes them, on a VM with
# the image's BIRD (test/lab/install-image-bird.sh).
#   MUTATIONS=bird340-gaps-1123 perl test/lab/mutate.pl
my $f = "test/net/birdcrash_linux_test.go";
[
 { name => "lab: the watch never reports", file => $f,
   from => "		if len(lines) > 0 {\n			t.Errorf(\"BIRD crashed during", to => "		if false && len(lines) > 0 {\n			t.Errorf(\"BIRD crashed during",
   test => 'TestBirdCrashWatch' },
 { name => "lab: an abort or signal line is not a crash", file => $f,
   from => '(segfault at|general protection|trap |potentially unexpected fatal signal)', to => '(segfault at|general protection|trap )',
   test => 'TestBirdCrashWatch' },
 { name => "lab: the span starts at the beginning of the log", file => $f,
   from => '		if l.seq >= from && birdCrashRe.MatchString(l.msg) {', to => '		if birdCrashRe.MatchString(l.msg) {',
   test => 'TestBirdCrashWatch' },
 { name => "lab: requireBIRD does not start the watch", file => "test/net/bird_linux_test.go",
   from => "	watchBirdCrashes(t)\n}", to => "}",
   test => 'TestBirdCrashWatch' },
]
