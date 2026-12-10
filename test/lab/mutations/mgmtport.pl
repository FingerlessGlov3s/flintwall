# Break checks for a first boot's management port (A-2664). Run with MUTATIONS=mgmtport perl test/lab/mutate.pl
# They run as unit tests (image/fwplatform/mgmtport_test.go), so no VM is needed. OS test 13 reads the
# same behaviour on a real boot and has no entry here.
my $cp = "image/overlay/usr/libexec/flintwall/core-prepare";
my $cs = "image/overlay/usr/libexec/flintwall/core-state";
[
 { name => "a first boot ignores the name the port was found under", file => $cp, unit => "./image/fwplatform",
   from => "\t\targ=\$port\n\telif", to => "\t\targ=eth1\n\telif",
   test => 'TestFirstBootUsesThePortFoundByItsAddress' },
 { name => "no port found writes no first config", file => $cp, unit => "./image/fwplatform",
   from => "\t\targ=none\n\tfi", to => "\t\texit 0\n\tfi",
   test => 'TestFirstBootWithNoPortFoundStillMakesTheFirstConfig' },
 { name => "no port found says nothing", file => $cp, unit => "./image/fwplatform",
   from => 'echo "$wanted" >/run/flintwall/management-port-missing', to => ':',
   test => 'TestFirstBootWithNoPortFoundStillMakesTheFirstConfig' },
 { name => "a committed box with no port found gets a first config", file => $cp, unit => "./image/fwplatform",
   from => 'elif find /config/config/commits -name commit.json 2>/dev/null | grep -q .; then', to => 'elif false; then',
   test => 'TestCommittedBoxWithNoPortFoundGetsNoFirstConfig' },
 { name => "a renamed port on a committed box no longer holds the core back", file => $cp, unit => "./image/fwplatform",
   from => '[ "$(cat "$named")" != "$port" ]', to => 'false',
   test => 'TestCommittedBoxWhosePortWasRenamedIsHeldBack' },
 { name => "the status doesn't say the port is missing", file => $cs, unit => "./image/fwplatform",
   from => 'if [ -s /run/flintwall/management-port-missing ]; then', to => 'if false; then',
   test => 'TestStatusSaysTheManagementPortIsMissing' },
]
