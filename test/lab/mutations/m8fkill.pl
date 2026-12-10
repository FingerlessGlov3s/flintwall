# Break checks for kill reset=yes (A-4423, A-4424): which connections are reset, the rule's text, the
# counters, the probes, the box's own sockets, failing closed, one reset at a time, and the stray table.
# The unit ones run here; the net ones run TestKillResetEndsATCPFlow on a lab VM:
#   MUTATIONS=m8fkill VM=root@<address> DIR=/root/<dir> RUN=<tag> perl test/lab/mutate.pl
my $k = "internal/recon/fw/killreset.go";
my $kl = "internal/recon/fw/killreset_linux.go";
my $u = "./internal/recon/fw";
my $net = 'TestKillResetEndsATCPFlow';
[
 # Which connections a reset can end.
 { name => "an offloaded connection is taken for one a reset can end", file => $k, unit => $u,
   from => 'case c.Offload || c.HWOffload:', to => 'case false:',
   test => 'TestResetClassPicksOpenTCPOnly|TestKillResetSaysWhatItDid' },
 { name => "UDP is taken for TCP", file => $k, unit => $u,
   from => 'case c.ProtoNum != 6:', to => 'case c.ProtoNum == 0:',
   test => 'TestResetClassPicksOpenTCPOnly|TestKillResetSaysWhatItDid' },
 { name => "a closing connection is reset", file => $k, unit => $u,
   from => 'case "established", "syn-recv", "fin-wait", "close-wait", "last-ack":', to => 'case "established", "syn-recv", "fin-wait", "close-wait", "last-ack", "time-wait", "syn-sent":',
   test => 'TestResetClassPicksOpenTCPOnly' },
 # The rule.
 { name => "the rule answers one direction only", file => $k, unit => $u,
   from => 'el = append(el, fmt.Sprintf("%d . original, %d . reply", id, id))', to => 'el = append(el, fmt.Sprintf("%d . original", id))',
   test => 'TestResetScriptNamesOnlyItsConnections' },
 { name => "the elements never lapse", file => $k, unit => $u,
   from => '\t\tflags timeout\n\t\tcounter\n\t\ttimeout %ds\n", int(resetElementTimeout/time.Second))', to => '\t\tcounter\n", )',
   test => 'TestResetScriptNamesOnlyItsConnections' },
 { name => "the rule drops instead of resetting", file => $k,
   from => '@kill reject with tcp reset', to => '@kill drop',
   test => $net },
 # The counters.
 { name => "the counters' directions are swapped", file => $k, unit => $u,
   from => "\t\t\t\tcase \"original\":\n\t\t\t\t\tgot[0] = true", to => "\t\t\t\tcase \"original\":\n\t\t\t\t\tgot[1] = true",
   test => 'TestParseResetCountsReadsEachDirection' },
 { name => "one end answered counts as both", file => $k, unit => $u,
   from => 'case g[0] && g[1]:', to => 'case g[0] || g[1]:',
   test => 'TestKillResetSaysWhatItDid' },
 # The probes.
 { name => "no probe is sent", file => $k, unit => $u,
   from => 'if err := sendProbe(e[0], e[1]); err != nil {', to => 'if err := error(nil); err != nil && e[0] == e[1] {',
   test => 'TestKillResetSaysWhatItDid' },
 { name => "the client's probe comes from the client itself", file => $k, unit => $u,
   from => '{netip.AddrPortFrom(c.Dst, c.DstPort), netip.AddrPortFrom(c.Src, c.SrcPort)},', to => '{netip.AddrPortFrom(c.Src, c.SrcPort), netip.AddrPortFrom(c.Dst, c.DstPort)},',
   test => 'TestBoxSocketIsTheBoxsEnd|TestKillResetSaysWhatItDid' },
 { name => "the probe's IPv4 header has no checksum", file => $k, unit => $u,
   from => 'binary.BigEndian.PutUint16(ip[10:], inetChecksum(ip))', to => '_ = ip',
   test => 'TestProbePacketIsAValidSYN' },
 # (IPv4's pseudo-header layout gives the same one's-complement sum, so that is no break; leaving out the
 # next header is.)
 { name => "the probe's IPv6 checksum leaves out the next header", file => $k, unit => $u,
   from => 'pseudo = append(pseudo, 0, 0, 0, 20, 0, 0, 0, 6)', to => 'pseudo = append(pseudo, 0, 0, 0, 20)',
   test => 'TestProbePacketIsAValidSYN' },
 { name => "an IPv4 probe goes with IPv6's link-layer type", file => $kl,
   from => "\tproto := uint16(unix.ETH_P_IPV6)\n\tif d.Is4() {\n\t\tproto = unix.ETH_P_IP\n\t}", to => "\tproto := uint16(unix.ETH_P_IPV6)\n\tif d.Is4() {\n\t\tproto = unix.ETH_P_IPV6\n\t}",
   test => $net },
 # The box's own sockets.
 { name => "a connection the box took is taken for a forwarded one", file => $k, unit => $u,
   from => 'case local(c.ReplySrc):', to => 'case false:',
   test => 'TestBoxSocketIsTheBoxsEnd' },
 { name => "the box's socket is looked up and not destroyed", file => $kl,
   from => 'Header: netlink.Header{Type: sockDestroy,', to => 'Header: netlink.Header{Type: sockDiagByFamily,',
   test => $net },
 # Removal.
 { name => "the entries are deleted by the wrong tuple", file => $kl,
   from => 'Proto: conntrack.ProtoTuple{Protocol: c.ProtoNum, SourcePort: c.SrcPort, DestinationPort: c.DstPort}', to => 'Proto: conntrack.ProtoTuple{Protocol: c.ProtoNum, SourcePort: c.DstPort, DestinationPort: c.SrcPort}',
   test => $net },
 { name => "reset is read as a filter", file => "internal/recon/fw/actions.go", unit => $u,
   from => "\tdelete(q, \"reset\")\n", to => "\n",
   test => 'TestKillResetSaysWhatItDid' },
 # Fail closed, and nothing left behind.
 { name => "a failed load removes the TCP connections anyway", file => $k, unit => $u,
   from => 'removedBox, _ := deleteConns(leave)', to => 'removedBox, _ := deleteConns(append(leave, fwd...))',
   test => 'TestKillResetFailsClosedWithoutItsRule' },
 { name => "the table is not removed at the end", file => $k, unit => $u,
   from => 'if _, err := s.run(cleanup, "add table "+nft.Family+" "+resetTable+"\ndelete table "+nft.Family+" "+resetTable+"\n", "-f", "-"); err != nil {', to => 'if _, err := s.run(cleanup, "", "-t"); err != nil {',
   test => 'TestKillResetSaysWhatItDid|TestKillResetFailsClosedWithoutItsRule|TestKillResetCancelledStillCleansUp' },
 { name => "two resets run at once", file => $k, unit => $u,
   from => 'if !s.resetting.CompareAndSwap(false, true) {', to => 'if false {',
   test => 'TestKillResetOneAtATime' },
 { name => "the plan leaves a stray reset table", file => "internal/recon/fw/fw.go", unit => $u,
   from => "\tif data.strayReset {\n\t\tpush(", to => "\tif false {\n\t\tpush(",
   test => 'TestAnApplyRemovesAStrayResetTableOnly' },
 { name => "an apply removes the table of a running reset", file => "internal/recon/fw/fw.go", unit => $u,
   from => 'if data.strayReset && s.resetting.CompareAndSwap(false, true) {', to => 'if data.strayReset {',
   test => 'TestAnApplyRemovesAStrayResetTableOnly' },
]
