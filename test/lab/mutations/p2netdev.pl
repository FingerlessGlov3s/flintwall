# Break checks for the netdev and WAN fixes. Loaded by test/lab/mutate.pl.
# The L2TP library's tests are in third_party, a module of their own that the vendored copy leaves
# out, so they run by name with -mod=mod, on a Linux VM (ON_VM=1 on a machine that isn't Linux).
my $g = "-mod=mod github.com/katalix/go-l2tp/l2tp";
my $gf = "third_party/go-l2tp/l2tp";
my $d = "internal/recon/dhcp";
my $r = "internal/recon/relay";
my $n = "internal/recon/netdev";
my $a = "internal/recon/ra";
my $p = "internal/recon/ppp";
return [
 { name => "an AVP shorter than its header is accepted", file => "$gf/avp.go", unit => $g,
   from => 'if h.totalLen() < avpHeaderLen {', to => 'if false && h.totalLen() < avpHeaderLen {',
   test => 'TestAVPLengthUnderHeaderIsRefused|TestParseMessageBufferNeverPanics|TestTransportSurvivesMalformedAVP' },
 { name => "an unknown optional AVP's payload is read as AVPs", file => "$gf/avp.go", unit => $g,
   from => "r.Seek(int64(h.dataLen()), io.SeekCurrent); err != nil {\n\t\t\t\treturn nil, errors.New(\"malformed AVP buffer: invalid length for current AVP\")\n\t\t\t}\n\t\t\tcontinue",
   to => "r.Seek(0, io.SeekCurrent); err != nil {\n\t\t\t\treturn nil, errors.New(\"malformed AVP buffer: invalid length for current AVP\")\n\t\t\t}\n\t\t\tcontinue",
   test => 'TestUnknownOptionalAVPIsSkippedWhole' },
 { name => "a parser panic is not caught", file => "$gf/transport.go", unit => $g,
   from => 'messages, err = nil, fmt.Errorf("dropping frame: parser panicked: %v", r)', to => 'panic(r)',
   test => 'TestParserPanicDropsTheFrameOnly' },
 { name => "a receiver panic does not fail the transport", file => "$gf/transport.go", unit => $g,
   from => "\t\t\tclose(xport.nrChan)\n\t\t}\n\t}()\n\tfor {", to => "\t\t}\n\t}()\n\tfor {",
   test => 'TestReceiverPanicFailsTheTransportNotTheProcess' },
 { name => "a delegation's length is not checked", file => "$d/accept.go", unit => "./$d",
   from => 'case p.Bits() < minLen || p.Bits() > maxLen:', to => 'case false:',
   test => 'TestDelegationIsChecked' },
 { name => "a delegation may overlap the box's own prefix", file => "$d/accept.go", unit => "./$d",
   from => 'if o.Addr().Is6() && o.Masked().Overlaps(p) {', to => 'if false {',
   test => 'TestDelegationIsChecked' },
 { name => "a delegation may be link-local or multicast", file => "$d/accept.go", unit => "./$d",
   from => 'if n.Contains(a) {', to => 'if false {',
   test => 'TestDelegationIsChecked' },
 { name => "the IA_NA address is not checked", file => "$d/accept.go", unit => "./$d",
   from => 'case !usableUnicast(l.Addr):', to => 'case false:',
   test => 'TestIANAAddressIsChecked' },
 { name => "a refused delegation still reaches the pool", file => "$d/state.go", unit => "./$d",
   from => 'l, why = Accepted6Among(l, minLen, maxLen, c.lanFor(cl.Key, now), c.lanFor(cl.Key, now), peers)', to => '_, why = Accepted6Among(l, minLen, maxLen, c.lanFor(cl.Key, now), c.lanFor(cl.Key, now), peers)',
   test => 'TestRefusedDelegationNeverReachesThePool' },
 { name => "a held delegation is not checked again when the config changes", file => "$d/state.go", unit => "./$d",
   from => "	if nl.Prefix.IsValid() {
		return cl.L6, nil
	}", to => "	if true {
		return cl.L6, nil
	}",
   test => 'TestHeldDelegationIsDroppedWhenTheConfigOverlaps' },
 { name => "a relayed delegation's route follows the last Reply", file => "$r/check6.go", unit => "./$r",
   from => 'if had && valid != 0 && old.via.WithZone("") != via.WithZone("") {', to => 'if false {',
   test => 'TestContestedDelegationKeepsItsRoute' },
 { name => "a probe that fails lets the route move", file => "$r/check6.go", unit => "./$r",
   from => 'moved := err == nil && !alive', to => 'moved := !alive',
   test => 'TestContestedDelegationKeepsItsRoute' },
 { name => "every contesting Reply starts a probe", file => "$r/check6.go", unit => "./$r",
   from => 'if !r.probing[p] {', to => 'if true {',
   test => 'TestContestedDelegationProbesOnce' },
 { name => "the holder's own renewal is probed", file => "$r/check6.go", unit => "./$r",
   from => 'old.via.WithZone("") != via.WithZone("") {', to => 'true {',
   test => 'TestRenewalByTheSameRouterIsNotContested' },
 { name => "an interface keeps any number of advertising routers", file => "$n/radefault.go", unit => "./$n",
   from => 'bounded.Room(h.routers[iface], r.Addr, raMaxRouters,', to => 'bounded.Room(h.routers[iface], r.Addr, 1<<30,',
   test => 'TestForgedAdvertisementsAreBounded' },
 { name => "an interface that asked for no router is listened to", file => "$n/radefault.go", unit => "./$n",
   from => "\treturn h.wanted[iface]\n}", to => "\treturn true\n}",
   test => 'TestAdvertisementsOnUnaskedInterfacesAreIgnored' },
 { name => "the monitor keeps any number of other routers", file => "$a/monitor.go", unit => "./$a",
   from => 'bounded.Room(m.heard[iface], r.Addr, maxOtherRouters,', to => 'bounded.Room(m.heard[iface], r.Addr, 1<<30,',
   test => 'TestOtherRoutersAreBounded' },
 { name => "every new router asks for a pass", file => "$a/monitor.go", unit => "./$a",
   from => 'm.gate.Allow(iface, r.Last, newKickEvery)', to => 'true',
   test => 'TestOtherRoutersAreBounded' },
 { name => "a router keeps any number of prefixes", file => "$a/monitor.go", unit => "./$a",
   from => 'if len(r.Prefixes) > maxOtherPrefixes {', to => 'if false {',
   test => 'TestOtherRoutersAreBounded' },
 { name => "the interface pppd's log names gets the sysctls", file => "$p/ppp.go", unit => "./$p",
   from => 'go s.setSysctls(c.spec.Name, d.Spec.Live)', to => 'go s.setSysctls(c.att.Iface, d.Spec.Live)',
   test => 'TestPeersInterfaceWordIsNotKept' },
 { name => "pppd's log word is kept as the interface", file => "$p/parse.go", unit => "./$p",
   from => "		// The word is the peer's text as far as pppd copies it, so it isn't kept: the client's own name
		// is the interface.
		return \"interface\"", to => "		a.Iface = strings.TrimPrefix(t, \"Using interface \")
		return \"interface\"",
   test => 'TestPeersInterfaceWordIsNotKept' },
 { name => "IPCP's DNS servers are not checked", file => "$p/status.go", unit => "./$p",
   from => 'if why := wan.ServerFault(a, own); why != "" {', to => 'if why := wan.ServerFault(a, own); false && why != "" {',
   test => 'TestIPCPDNSServersAreChecked' },
 { name => "a partial last line of dhcpcd's log is counted as read", file => "$d/proc_linux.go", unit => "./$d",
   from => 'break // a partial last line, or the end: not counted yet', to => 'read += int64(len(line)) + 1; break',
   test => 'TestReadLogWaitsForTheEndOfALine' },
 { name => "a failed route lookup ends the flow", file => "$n/flush_linux.go", unit => "./$n",
   from => "		if werr != nil {
			return false, werr", to => "		if false {
			return false, werr",
   test => 'TestKillMovedLeavesAFlowWhoseLookupFailed' },
];
