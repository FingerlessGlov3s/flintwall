# Break checks for the DNS and DHCP fixes (A-4140 to A-4149). Run with
# MUTATIONS=r8dnsdhcp perl test/lab/mutate.pl. The unit ones need no VM, except the tests defined in
# *_linux_test.go (the relay's MAC cache, the snooper), which run on the VM (set VM=). Each puts the old
# behaviour back, or takes a check out, and the test beside the rule has to fail.
my $d = "internal/recon/dns";
my $h = "internal/recon/dhcpd";
[
 # Option 79 per message (A-4140)
 { name => "the MAC cache is by address alone", file => "internal/recon/relay/relay_linux.go", unit => "./internal/recon/relay",
   from => 'k := macKey{src.WithZone(""), xid}', to => 'k := macKey{src.WithZone(""), [3]byte{}}',
   test => 'TestMACCacheIsPerMessageAndDisputeIsFinal' },
 { name => "a dispute does not hold", file => "internal/recon/relay/relay_linux.go", unit => "./internal/recon/relay",
   from => "\t\te.disputed = true\n", to => "\t\te.disputed = false\n",
   test => 'TestMACCacheIsPerMessageAndDisputeIsFinal' },
 # Other servers by source address (A-4141)
 { name => "a reply is judged by the server identifier it names", file => "$h/snoop_linux.go", unit => "./$h",
   from => "name, own, ok := n.nets.resolve(ifindex, src, true, hw)", to => "name, own, ok := n.nets.resolve(ifindex, func() netip.Addr {\n\t\t\tif sid.IsValid() {\n\t\t\t\treturn sid\n\t\t\t}\n\t\t\treturn src\n\t\t}(), true)",
   test => 'TestSnooperTellsServersByTheirSource' },
 # gateway=self behind a relay (A-4142)
 { name => "gateway self is the box's address outside the clients' subnet", file => "internal/compile/kea/v4.go", unit => "./internal/compile/kea",
   from => "\t\tgwSelf = netip.Addr{}\n", to => "\t\t_ = gwSelf\n",
   test => 'TestGatewaySelfBehindRelaySendsNoRouter' },
 # Listen addresses the box does not hold (A-4143)
 { name => "an address the box does not hold is not missing", file => "$d/listenmiss.go", unit => "./$d",
   from => 'if !held[a.WithZone("").Unmap()] {', to => 'if false && !held[a.WithZone("").Unmap()] {',
   test => 'TestListenAddressTheBoxDoesNotHold' },
 { name => "a failed read of the kernel's addresses clears the alarm", file => "$d/listenmiss.go", unit => "./$d",
   from => "\t\tmissing = s.listenMissed\n", to => "\t\tmissing = nil\n",
   test => 'TestListenAddressTheBoxDoesNotHold' },
 { name => "the warning is given for an address a row holds", file => "internal/schema/dns/validate.go", unit => "./internal/schema/dns",
   from => 'a.IsUnspecified() || held[a.WithZone("").Unmap()] {', to => 'a.IsUnspecified() {',
   test => 'TestEachDNSCodeFiresAndHasANearMiss' },
 # Blocklist lists kept until the commit is final (A-4144)
 { name => "a back-to-the-old-source row does not get its list", file => "$d/blocklist.go", unit => "./$d",
   from => 'if p := s.bl.prev[id]; p != nil && p.URL == url && p.Format == format {', to => 'if p := s.bl.prev[id]; p != nil && false && p.URL == url && p.Format == format {',
   test => 'TestFeedListSurvivesRemovalRenameAndChangeUntilSettled' },
 { name => "Settle removes a feed whose row is still there", file => "$d/blocklist.go", unit => "./$d",
   from => "\t\tif _, ok := rows[id]; ok {\n\t\t\tcontinue\n\t\t}\n\t\tif m.busy {", to => "\t\tif _, ok := rows[id]; ok && false {\n\t\t\tcontinue\n\t\t}\n\t\tif m.busy {",
   test => 'TestFeedListSurvivesRemovalRenameAndChangeUntilSettled' },
 { name => "a removed row's feed is dropped at once", file => "$d/blocklist.go", unit => "./$d",
   from => "\t\tif _, ok := rows[id]; !ok && m.Name != \"\" {\n\t\t\tdelete(s.bl.alerts, \"dns-blocklist-failed:\"+m.Name)\n", to => "\t\tif _, ok := rows[id]; !ok && m.Name != \"\" {\n\t\t\tdelete(s.bl.alerts, \"dns-blocklist-failed:\"+m.Name)\n\t\t\tdelete(s.bl.feeds, id)\n",
   test => 'TestFeedListSurvivesRemovalRenameAndChangeUntilSettled' },
 # RPZ passthru (A-4145)
 { name => "a feed's own passthru line is blocked", file => "$d/blocklist.go", unit => "./$d",
   from => 'if z.Action != "as-feed" && len(f) == 2 && isPassthru(f[1]) {', to => 'if false && z.Action != "as-feed" && len(f) == 2 && isPassthru(f[1]) {',
   test => 'TestRPZPassthruIsLeftOutOfABlockingAction' },
 # Router words do not reload (A-4146)
 { name => "the words that say why the router lifetime is what it is reload radvd", file => "internal/recon/ra/ra.go", unit => "./internal/recon/ra",
   from => 'same := sameJSON(withoutWhy(final), withoutWhy(a.Rec.Applied))', to => 'same := sameJSON(final, a.Rec.Applied)',
   test => 'TestRouterWordsDoNotReload' },
 { name => "a dormant alias record says nothing of a disabled alias", file => "$d/render.go", unit => "./$d",
   from => 'case ar.Get("disabled").Bool():', to => 'case false:',
   test => 'TestStaticStatusSaysWhyAnAliasRecordIsDormant' },
 # Status reads (A-4147)
 { name => "a page of feed rows asks unbound for its zones each time", file => "$d/blocklist.go", unit => "./$d",
   from => 'if cur.ok && cur.last == last && now.Sub(cur.at) < localViewFor && now.Sub(cur.at) >= 0 {', to => 'if cur.ok && cur.last == last && now.Sub(cur.at) < 0 && now.Sub(cur.at) >= 0 {',
   test => 'TestFeedStatusDoesNotReadTheWholeZoneFile' },
 { name => "the zone serial is the wrong word of the line", file => "$d/blocklist.go", unit => "./$d",
   from => 'if fl := strings.Fields(l); len(fl) >= 5 {', to => 'if fl := strings.Fields(l); len(fl) >= 10 {',
   test => 'TestFeedStatusDoesNotReadTheWholeZoneFile' },
 # Imports and history (A-4148)
 { name => "a stopped import keeps the rows before the failure", file => "$h/importexp.go", unit => "./$h",
   from => 'if env.Unstage == nil {', to => 'if true {',
   test => 'TestStaticLeaseImportStopAddsNothing' },
 { name => "a file's repeated client is not a duplicate", file => "$h/importexp.go", unit => "./$h",
   from => "\t\t// The file's own later rows for the same client are duplicates of this one.\n\t\tfor _, f := range ids {", to => "\t\t// The file's own later rows for the same client are duplicates of this one.\n\t\tfor _, f := range []string(nil) {",
   test => 'TestStaticLeaseImportStopAddsNothing' },
 { name => "a word that is not yes or no is no", file => "$h/importexp.go", unit => "./$h",
   from => "\treturn false, false\n}\n\nfunc contains", to => "\treturn false, true\n}\n\nfunc contains",
   test => 'TestImportBooleansAreYesOrNo' },
 { name => "the history view takes an unreadable time for none", file => "$h/status.go", unit => "./$h",
   from => 'if at, err = time.Parse(time.RFC3339, v); err != nil {', to => 'if at, err = time.Parse(time.RFC3339, v); err != nil && false {',
   test => 'TestHistoryViewRefusesAnUnreadableTime' },
]
