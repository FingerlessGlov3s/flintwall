# Break checks for a pair's per-source new-connection rate (A-835), source-connection-rate. The net tests run on a lab VM:
#   MUTATIONS=connrate VM=root@<address> perl test/lab/mutate.pl
my $nft = "internal/compile/nft";
my $fws = "internal/schema/firewall";
my $fwr = "internal/recon/fw";
[
 { name => "the rate's line isn't written", file => "$nft/connlimit.go",
   from => "\tr := fw.PairConnRate(c.c, p)\n\tif r.Count == 0 {", to => "\tr := fw.PairConnRate(c.c, p)\n\tif true {",
   test => 'TestSourceConnectionRate|TestWANDefaultSourceRate$' },
 { name => "the rate's burst is left out", file => "$fws/connlimit.go",
   from => 'return fmt.Sprintf("%d/%s burst %d packets", r.Count, r.Unit, r.Burst)', to => 'return fmt.Sprintf("%d/%s", r.Count, r.Unit)',
   test => 'TestWANDefaultSourceRate$' },
 { name => "an IPv6 source's rate is per address, not per /64", file => "$nft/connlimit.go",
   from => "\t\tkey := sourceKey(fam, r.Prefix(fam))\n\t\tc.implicit(p, ch, fmt.Sprintf(\"ct state new update", to => "\t\tkey := sourceKey(fam, 128)\n\t\tc.implicit(p, ch, fmt.Sprintf(\"ct state new update",
   test => 'TestSourceConnectionRate' },
 { name => "a new rate keeps the old set", file => "$nft/connlimit.go",
   from => 'return fmt.Sprintf("pcr_%s.%s_%d%c_%d_%d_%d_v%d", p.From, p.To, r.Count, r.Unit[0], r.Burst, r.Prefix(fam), r.Sources, fam)', to => 'return fmt.Sprintf("pcr_%s.%s_%d_%d_v%d", p.From, p.To, r.Prefix(fam), r.Sources, fam)',
   test => 'TestANewConnectionRateTakesEffect' },
 { name => "auto's rate is on every pair, not only a WAN zone's", file => "$fws/connlimit.go",
   from => "\tcase v == \"auto\" || v == \"\":\n\t\tif p.From == \"self\" || ZoneRole(c, p.From) != RoleWAN {\n\t\t\tr.Why", to => "\tcase v == \"auto\" || v == \"\":\n\t\tif p.From == \"self\" {\n\t\t\tr.Why",
   test => 'TestWANDefaultSourceRateUntagged' },
 { name => "auto has no rate on a WAN zone's pair", file => "$fws/connlimit.go",
   from => "\t\tv, r.Why = DefaultWANConnRate, \"auto, from \"+p.From+\", a zone with role=wan\"", to => "\t\tv, r.Why = \"none\", \"auto, from \"+p.From+\", a zone with role=wan\"",
   test => 'TestWANDefaultSourceRate$' },
 { name => "who's over its rate isn't read", file => "$fwr/connlimit.go",
   from => 'func(fam int) string { return nft.ConnRateSet(p, r, fam) }, nft.ConnRateOverSet,', to => 'func(fam int) string { return nft.ConnRateSet(p, r, fam) }, nft.ConnLimitOverSet,',
   test => 'TestSourceConnectionRate' },
]
