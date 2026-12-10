# Break checks for the version gate on BIRD's own restart of an OSPF instance with BFD sessions (A-3087). The unit ones run here; the lab one on a VM with the image's BIRD 3.4.0 (test/lab/install-image-bird.sh):
# VM=root@<address>, with SSH and SCP set as run-net-tests.sh takes them.
#   MUTATIONS=bird34-1123 perl test/lab/mutate.pl
my $b = "internal/recon/bird";
[
 { name => "every version takes the change in a configure", file => "$b/bird.go", unit => "./$b",
   from => 'len(in) > 0 && tested(inBIRDRestartSafe)', to => 'len(in) > 0 && true',
   test => 'TestOSPFProtocolRestartWithBFDRestartsTheDaemon' },
 { name => "3.2.4 is on the list", file => "$b/bird.go", unit => "./$b",
   from => 'var inBIRDRestartSafe = map[string]bool{"3.4.0": true}', to => 'var inBIRDRestartSafe = map[string]bool{"3.4.0": true, "3.2.4": true}',
   test => 'TestOSPFProtocolRestartWithBFDRestartsTheDaemon' },
 { name => "any version that starts 3.4.0 is taken", file => "$b/bird.go", unit => "./$b",
   from => 'len(in) > 0 && tested(inBIRDRestartSafe)', to => 'len(in) > 0 && strings.HasPrefix(version, "3.4.0")',
   test => 'TestOSPFProtocolRestartWithBFDRestartsTheDaemon' },
 { name => "a control socket error is taken as the tested version", file => "$b/bird.go", unit => "./$b",
   from => "	rep, err := s.o.Ctl.Do(ctx, \"show status\")\n	if err != nil {\n		return \"\"", to => "	rep, err := s.o.Ctl.Do(ctx, \"show status\")\n	if err != nil {\n		return \"3.4.0\"",
   test => 'TestOSPFProtocolRestartWithBFDRestartsTheDaemon' },
 { name => "a bfd change on an instance with BFD sessions is let through by the version", file => "$b/bird.go", unit => "./$b",
   from => '		if sameOSPFBFD(prev.Sessions[name], next.Sessions[name]) {', to => '		if true {',
   test => 'TestOSPFBFDChangeIsGatedByVersion' },
 { name => "the gate never opens", file => "$b/bird.go", unit => "./$b",
   from => 'len(in) > 0 && tested(inBIRDRestartSafe)', to => 'false && len(in) > 0',
   test => 'TestOSPFProtocolRestartWithBFDRestartsTheDaemon' },
 { name => "lab: the gate never opens (3.4.0 restarts the daemon)", file => "$b/bird.go",
   from => 'len(in) > 0 && tested(inBIRDRestartSafe)', to => 'false && len(in) > 0',
   test => 'TestP5OSPFInstanceStopsWithBFD' },
]
