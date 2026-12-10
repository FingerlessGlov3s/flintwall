# Break checks for the small fixes batch (N-4, N-11). Run with MUTATIONS=smallfixes perl test/lab/mutate.pl
# The nft ones are unit tests, and the zone one also in the lab (net tests, VM=..., its own DIR). The logd
# ones run internal/logd's TestN11 against the built binary on a VM (lab => "logd", run-logd-tests.sh).
my $rs = "rust/logd";
my $nft = "internal/compile/nft";
[
 { name => "a unicast DHCPv6 relay server is open on every interface", file => "$nft/dhcpserver.go", unit => "./internal/compile/nft",
   from => 'udp sport 547 udp dport 547", ifs([]string{n}), addr,', to => 'udp sport 547 udp dport 547", "", addr,',
   test => 'TestRelay6UnicastServerIsScopedToUpstream' },
 { name => "a unicast DHCPv6 relay server is open in every zone", file => "$nft/dhcpserver.go", unit => "./internal/compile/nft",
   from => "\t\tif mine[n] {\n\t\t\tups = append(ups, n)", to => "\t\tif true {\n\t\t\tups = append(ups, n)",
   test => 'TestRelay6UnicastServerIsScopedToUpstream' },
 { name => "a unicast DHCPv6 relay server is open in every zone and interface (lab)", file => "$nft/dhcpserver.go",
   from => "		if mine[n] {
			ups = append(ups, n)", to => "		if true {
			ups = append(ups, n)",
   also => ['udp sport 547 udp dport 547", ifs([]string{n}), addr,', 'udp sport 547 udp dport 547", "", addr,'],
   test => 'TestDHCPv6RelayServerRowIsScopedToUpstream' },
 { name => "a connect in flight is not cancelled by a stop", file => "$rs/src/remote.rs", lab => "logd",
   from => "connect_tcp(target, local, Duration::from_secs(10), &|| {\n                self.stop.load(SeqCst)\n            })",
   to => "connect_tcp(target, local, Duration::from_secs(10), &|| false)",
   test => 'TestN11DroppingASinkDoesNotWaitForItsConnect' },
 { name => "the connect wait never looks at cancel", file => "$rs/src/net.rs", lab => "logd",
   from => "        if cancel() {\n            return Err(io::Error::new(io::ErrorKind::Interrupted",
   to => "        if false && cancel() {\n            return Err(io::Error::new(io::ErrorKind::Interrupted",
   test => 'TestN11DroppingASinkDoesNotWaitForItsConnect' },
 { name => "a TLS handshake in flight is not cancelled by a stop", file => "$rs/src/remote.rs", lab => "logd",
   from => "                            if self.stop.load(SeqCst) {\n                                ok = Err(",
   to => "                            if false {\n                                ok = Err(",
   test => 'TestN11DroppingASinkDoesNotWaitForItsConnect' },
]
