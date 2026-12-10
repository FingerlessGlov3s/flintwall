# Break checks for the regression fixes from the confirmation net run. The unit
# ones run here or, for a linux-only test, on the VM; the lab ones run on a net VM: VM=root@<address>, with SSH and SCP
# set as run-net-tests.sh takes them.
#   MUTATIONS=fixnet1123 perl test/lab/mutate.pl
my $t = "internal/recon/tool";
my $b = "internal/recon/bird";
[
 # A-3087: a change BIRD restarts an OSPF instance with BFD sessions for restarts the daemon.
 { name => "a router id or area change on an instance with BFD is a plain configure", file => "$b/bird.go", unit => "./$b",
   from => 'case same && len(before) > 0 && ospfRestartLines(old) != ospfRestartLines(blk):', to => 'case false:',
   test => 'TestOSPFProtocolRestartWithBFDRestartsTheDaemon' },
 { name => "the router id is not a line BIRD restarts for", file => "$b/bird.go", unit => "./$b",
   from => 'strings.HasPrefix(l, "router id ") || ', to => '',
   test => 'TestOSPFProtocolRestartWithBFDRestartsTheDaemon' },
 { name => "a second area is not a restart", file => "$b/bird.go", unit => "./$b",
   from => 'return fmt.Sprintf("%s\nabr %v", strings.Join(keep, "\n"), areas > 1)', to => 'return strings.Join(keep, "\n")',
   test => 'TestOSPFProtocolRestartWithBFDRestartsTheDaemon' },
 { name => "the channel's table is not a restart", file => "$b/bird.go", unit => "./$b",
   from => 'case depth == 2 && strings.HasPrefix(l, "table "):', to => 'case false:',
   test => 'TestOSPFProtocolRestartWithBFDRestartsTheDaemon' },
 { name => "every top-level line is a restart (a stub-router flip on HA would restart the daemon)", file => "$b/bird.go", unit => "./$b",
   from => 'case depth == 1 && (strings.HasPrefix(l, "router id ")', to => 'case depth == 1 && (true || strings.HasPrefix(l, "router id ")',
   test => 'TestOSPFProtocolRestartWithBFDRestartsTheDaemon' },
 { name => "a daemon that never comes up is taken as started", file => "internal/recon/proc/proc.go", unit => "./internal/recon/proc",
   from => '	return fmt.Errorf("%s didn\'t come up: no live process in %s", d.Comm, d.PIDFile)', to => '	return nil',
   test => 'TestStartWaitsForTheDaemonAndFailsWhenItDoesNotComeUp' },
 { name => "Start does not wait for the pid file", file => "internal/recon/proc/proc.go", unit => "./internal/recon/proc",
   from => '	deadline := time.Now().Add(startWait)', to => '	deadline := time.Now()',
   test => 'TestStartWaitsForTheDaemonAndFailsWhenItDoesNotComeUp' },
 { name => "lab: a router id change on an instance with BFD is a plain configure", file => "$b/bird.go",
   from => 'case same && len(before) > 0 && ospfRestartLines(old) != ospfRestartLines(blk):', to => 'case false:',
   test => 'TestP5OSPFInstanceStopsWithBFD' },
 # A-2378: iperf3 is refused as a helper user whose output the firewall drops.
 { name => "iperf3 may run as a helper user", file => "$t/capture_linux.go", unit => "./$t",
   from => 'if h, ok := nft.HelperByUID(int(c.uid)); ok {', to => 'if h, ok := nft.HelperByUID(int(c.uid)); ok && false {',
   test => 'TestBandwidthRefusesADeniedHelperUser' },
 { name => "the bandwidth server falls back to the capture user, whose output is dropped", file => "$t/capture_linux.go",
   from => 'if h, ok := nft.HelperByUID(int(c.uid)); ok {', to => 'if h, ok := nft.HelperByUID(int(c.uid)); ok && false {',
   test => 'TestToolBandwidthRefusesTheCaptureUser' },
 { name => "a helper user is known by a uid that is not its own", file => "internal/compile/nft/addon.go", unit => "./$t",
   from => '		if h.UID == uid {', to => '		if h.UID == uid+1 {',
   test => 'TestBandwidthRefusesADeniedHelperUser' },
]
