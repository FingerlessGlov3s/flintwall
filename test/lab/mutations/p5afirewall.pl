# Break checks for the firewall answers (A-3070 to A-3072). Loaded by
# test/lab/mutate.pl; MUTATIONS=p5afirewall runs only these. Unit tests; the lab cases are
# TestHelperUsersReachNothing, TestNATAndMangleRowsCountAFullSetInTheKernel and
# TestAnIPv6VXLANWithOnlyVtepsIsRefused.
my $nft = "internal/compile/nft";
return [
 { name => "p5a: the login helper's user has no deny-all chain", file => "$nft/addon.go", unit => "./$nft",
   from => "{\"login\", 950, false},", to => "",
   test => 'TestHelperUsersHaveADenyAllOutputChain' },
 { name => "p5a: a NAT row doesn't count what its full set has no room for", file => "$nft/nat_mangle.go", unit => "./$nft",
   from => "for _, l := range c.limitCountLines(r.ID, e.pre, e.text) {", to => "for _, l := range []string(nil) {",
   test => 'TestNATAndMangleRowsCountWhatAFullSetHasNoRoomFor' },
 { name => "p5a: a mangle row doesn't count what its full set has no room for", file => "$nft/nat_mangle.go", unit => "./$nft",
   from => "for _, l := range c.limitCountLines(r.ID, pre, me.text) {", to => "for _, l := range []string(nil) {",
   test => 'TestNATAndMangleRowsCountWhatAFullSetHasNoRoomFor' },
 { name => "p5a: a row's counting line refuses what it counts", file => "$nft/connlimit.go", unit => "./$nft",
   from => "out = append(out, strings.TrimSpace(pre+\" \"+again+key+\" != @\"+m[1]+\" \"+stmt))", to => "out = append(out, strings.TrimSpace(pre+\" \"+again+key+\" != @\"+m[1]+\" \"+stmt)+\" drop\")",
   test => 'TestNATAndMangleRowsCountWhatAFullSetHasNoRoomFor' },
 { name => "p5a: IPv6 vteps with no local address are accepted", file => "internal/schema/iface/validate.go", unit => "./internal/schema/iface",
   from => "if lf == 0 && group == \"\" && c.Row.Get(\"local-address\").IsZero() {", to => "if false {",
   test => 'TestRulesFireAndNearMissesDont' },
]
