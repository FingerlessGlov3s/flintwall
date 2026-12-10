# Break checks for the own-community scrub and the per-family alias lengths.
#   MUTATIONS=p5arouting perl test/lab/mutate.pl
my $c = "internal/bird/conf";
my $s = "internal/schema/routing";
[
 # A-3073, A-3074
 { name => "auto scrubs a customer and a route-server client too", file => "$c/bgp.go", unit => "./$c",
   from => 'return r != "customer" && r != "rs-client"', to => 'return r != "" && true',
   test => 'TestScrubOwnCommunities' },
 { name => "yes is read as auto", file => "$c/bgp.go", unit => "./$c",
   from => "\tcase \"yes\":\n\t\treturn true\n\tcase \"no\":\n\t\treturn false\n\t}\n\tr := p.get", to => "\tcase \"no\":\n\t\treturn false\n\t}\n\tr := p.get",
   test => 'TestScrubOwnCommunities' },
 { name => "no large communities are scrubbed", file => "$c/bgp.go", unit => "./$c",
   from => 'w("bgp_large_community.delete([ %s ]);", c)', to => '_ = c',
   test => 'TestScrubOwnCommunities' },
 { name => "a four-octet AS is given a standard delete", file => "$c/bgp.go", unit => "./$c",
   from => "\t\tif localAS <= 65535 {\n\t\t\tif c :=", to => "\t\tif localAS <= 4294967295 {\n\t\t\tif c :=",
   test => 'TestScrubOwnCommunities' },
 { name => "a kept large community is not left out of the delete", file => "$c/bgp.go", unit => "./$c",
   from => 'if len(f) != 3 || f[0] != fmt.Sprint(as) {', to => 'if true {',
   test => 'TestOwnLargeCommunities' },
 { name => "a kept large community of another AS is taken as the box's", file => "$c/bgp.go", unit => "./$c",
   from => 'if len(f) != 3 || f[0] != fmt.Sprint(as) {', to => 'if len(f) != 3 {',
   test => 'TestOwnLargeCommunities' },
 { name => "scrub no raises no guard warning", file => "$s/validate_bird.go", unit => "./$s",
   from => 'for _, f := range []string{"guard-private-as", "scrub-own-communities"} {', to => 'for _, f := range []string{"guard-private-as"} {',
   test => 'TestBirdRules' },
 # A-3075
 { name => "an IPv6 alias entry takes the IPv4 range", file => "$c/filter.go", unit => "./$c",
   from => 'lengths = r.Get("alias-lengths-ipv6").Str()', to => 'lengths = r.Get("alias-lengths").Str()',
   test => 'TestPrefixListAliasLengthsPerFamily' },
 { name => "a range past its family's width is accepted at commit", file => "$s/validate_bird.go", unit => "./$s",
   from => 'if _, err := ParseMatchPrefix(f.zero + l); err != nil {', to => 'if _, err := ParseMatchPrefix(f.zero + l); err != nil && false {',
   test => 'TestBirdRules' },
 { name => "a network alias's IPv6 entry is held to the IPv4 range", file => "$s/validate_bird.go", unit => "./$s",
   from => "field = \"alias-lengths-ipv6\"\n\t\t\t\t\t\t\t}", to => "field = \"alias-lengths\"\n\t\t\t\t\t\t\t}",
   test => 'TestBirdRules' },
 # A-3076
 { name => "the migration does not move an IPv6-only range", file => "internal/schema/migrate_v2.go", unit => "./internal/schema/all",
   from => 'if n, _ := fmt.Sscanf(l, "{%d,%d}", &lo, &hi); n == 2 && hi > 32 {', to => 'if n, _ := fmt.Sscanf(l, "{%d,%d}", &lo, &hi); n == 2 && hi > 128 {',
   test => 'TestMigrationV2' },
 { name => "the migration does not pin a customer's scrub", file => "internal/schema/migrate_v2.go", unit => "./internal/schema/all",
   from => 'if r, _ := fields["role"].(string); (r == "customer" || r == "rs-client") && !templateNo[t] {', to => 'if r, _ := fields["role"].(string); r == "rs-client" && !templateNo[t] {',
   test => 'TestMigrationV2' },
 { name => "the migration turns a stored false into yes", file => "internal/schema/migrate_v2.go", unit => "./internal/schema/all",
   from => 'map[bool]string{true: "yes", false: "no"}[v]', to => 'map[bool]string{true: "yes", false: "yes"}[v]',
   test => 'TestMigrationV2' },
]
