# Break checks for the fixes (A-3760 to A-3767): the NAT and mangle chain split, the proxy-ndp record,
# a check that follows the current router, and the one function for an alias's addresses.
#   MUTATIONS=p9net perl test/lab/mutate.pl
# The proxy ones run the Linux-only tests, so they run on a Linux box (the lab VM or a container); the rest run
# with go test anywhere.
my $nft = "internal/compile/nft";
my $fwr = "internal/recon/fw";
my $net = "internal/recon/netdev";
[
 { name => "a NAT or mangle row says its count and its rate on one line", file => "$nft/connlimit.go", unit => "./$nft",
   from => 'head, count, tail, both := splitCountRate(e)
	if !both {', to => 'head, count, tail, both := splitCountRate(e)
	_, _, _ = head, count, tail
	if !both || true {',
   test => 'TestNATAndMangleRowsWithACountAndARateSayTheCountOnce' },
 { name => "the split row's rate is said ahead of the jump", file => "$nft/connlimit.go", unit => "./$nft",
   from => 'return sub, expansion{fam: e.fam, text: tail}, true', to => 'return sub, expansion{fam: e.fam, text: e.text + tail[:0]}, true',
   test => 'TestNATAndMangleRowsWithACountAndARateSayTheCountOnce' },
 { name => "a mangle row that stops the rows can carry both limits", file => "internal/schema/firewall/validate.go", unit => "./internal/schema/firewall",
   from => '!c.Get("passthrough").Bool() && c.Row.Get("connection-limit")', to => 'c.Get("passthrough").Bool() && c.Row.Get("connection-limit")',
   test => 'TestEachCodeFiresAndHasANearMiss' },
 { name => "a recorded orphan stays when no row names its interface", file => "$fwr/nptproxy_linux.go", unit => "./$fwr",
   from => '	for k := range n.mine {
		gone[k] = true
	}', to => '	for k := range n.mine {
		_ = k
	}',
   test => 'TestNPTProxyRemovesRecordedOrphansAtStartWithNoRows|TestNPTProxyTakesTheKernelsEntriesAsTheTruth' },
 { name => "the first start with no rows reads nothing", file => "$fwr/nptproxy_linux.go", unit => "./$fwr",
   from => '&& (running || len(rules) == 0) && !first {', to => '&& (running || len(rules) == 0) && (first || true) {',
   test => 'TestNPTProxyRemovesRecordedOrphansAtStartWithNoRows' },
 { name => "an entry the operator added is taken for the proxy's own", file => "$fwr/nptproxy_linux.go", unit => "./$fwr",
   from => '				if n.mine[k] {
					n.have[k] = true
				}', to => '				if true {
					n.have[k] = true
				}',
   test => 'TestNPTProxyTakesTheKernelsEntriesAsTheTruth|TestNPTProxyRemovesRecordedOrphansAtStartWithNoRows' },
 { name => "an entry is made before it is recorded", file => "$fwr/nptproxy_linux.go", unit => "./$fwr",
   from => '	n.recordAll(add)
	for _, k := range add {', to => '	for _, k := range add {',
   test => 'TestNPTProxyRemovesRecordedOrphansAtStartWithNoRows' },
 { name => "a removed entry stays in the record", file => "$fwr/nptproxy_linux.go", unit => "./$fwr",
   from => '		if n.mine[k] {
			delete(n.mine, k)
			removed = true
		}', to => '		if n.mine[k] {
			removed = true
		}',
   test => 'TestNPTProxyRemovesRecordedOrphansAtStartWithNoRows' },
 { name => "a check that follows the router is given no router", file => "$net/radefault.go", unit => "./$net",
   from => 'sets = append(sets, raSet{id, "gateway", addr})', to => '_ = addr',
   test => 'TestACheckThatFollowsTheCurrentRouterMovesWithTheDefault' },
 { name => "a check with the router as its target is given no router", file => "$net/radefault.go", unit => "./$net",
   from => 'sets = append(sets, raSet{id, "target", addr})', to => '_ = addr',
   test => 'TestACheckThatFollowsTheCurrentRouterMovesWithTheDefault' },
 { name => "the second router gets no time for its check to recover", file => "$net/radefault.go", unit => "./$net",
   from => 'extra[iface] = max(extra[iface], recover+durationOf(cr.Get("timeout"))+durationOf(cr.Get("interval")))', to => 'extra[iface] = max(extra[iface], 0*recover)',
   test => 'TestACheckThatFollowsTheCurrentRouterMovesWithTheDefault' },
 { name => "a check that follows the router keeps probing a name", file => "$net/checks_linux.go", unit => "./$net",
   from => 'if s.Target == routing.CheckCurrentRouter || s.Gateway == routing.CheckCurrentRouter {', to => 'if false {',
   test => 'TestAFollowingCheckWithNoRouterSendsNoProbe' },
 { name => "a following check's probe is not let out of the box", file => "$nft/compile.go", unit => "./$nft",
   from => '				daddr = "fe80::/10"', to => '				daddr = "fe80::1"',
   test => 'TestAProbeOfTheCurrentRouterIsLetOutOnItsInterface' },
 { name => "a following check can have an IPv4 target", file => "internal/schema/routing/validate.go", unit => "./internal/schema/routing",
   from => '	if v4Target {', to => '	if false && v4Target {',
   test => 'TestCheckAgainstItsRoute' },
 { name => "a following check needs no ra-default-check", file => "internal/schema/routing/validate.go", unit => "./internal/schema/routing",
   from => '	case !named:', to => '	case !named && false:',
   test => 'TestCheckAgainstItsRoute' },
 { name => "a deprecated address is answered whatever include-deprecated says", file => "internal/schema/liveaddr/kernel.go", unit => "./internal/recon/dns",
   from => 'if x.Deprecated && !deprecated {', to => 'if false {',
   test => 'TestStaticAddressAliasAnswersASLAACAddress' },
 { name => "an IPv4 address of the interface is answered by the record", file => "internal/schema/liveaddr/kernel.go", unit => "./internal/recon/dns",
   from => 'if !x.Addr.Is6() || x.Addr.Is4In6() || x.Addr.IsLinkLocalUnicast() || !x.Global {', to => 'if x.Addr.Is4In6() || x.Addr.IsLinkLocalUnicast() || !x.Global {',
   test => 'TestStaticAddressAliasAnswersASLAACAddress' },
 { name => "an IPv4 address of the interface is held by the firewall's alias", file => "internal/schema/liveaddr/kernel.go", unit => "./internal/recon/fw",
   from => 'if !x.Addr.Is6() || x.Addr.Is4In6() || x.Addr.IsLinkLocalUnicast() || !x.Global {', to => 'if x.Addr.Is4In6() || x.Addr.IsLinkLocalUnicast() || !x.Global {',
   test => 'TestTheFirewallAliasAndTheRecordReadTheSameAddresses' },
 { name => "the record does not read the kernel", file => "internal/schema/dns/aliasaddr.go", unit => "./internal/recon/dns",
   from => '	if kernel != nil {
		addrs = append(addrs, kernel(iface)...)
	}', to => '',
   test => 'TestStaticAddressAliasAnswersASLAACAddress' },
]
