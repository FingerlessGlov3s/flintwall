# Break checks for the NAT family follow-up: the schema's field order and default for
# a NAT row's family, and W-FW-73, the warning of an IPv4-only masquerade or dest-nat row on an interface with
# IPv6 addresses. Run with MUTATIONS=m8fnat perl test/lab/mutate.pl. All run as unit tests, so no VM is needed.
# The interface's own breaks (the unset mark, the event details note) are by hand, in
[
 { name => "an IPv6 address is not one", file => "internal/schema/firewall/natfamily.go", unit => "./internal/schema/firewall",
   from => 'p.Addr().Unmap().Is6()', to => 'false && p.Addr().Unmap().Is6()',
   test => 'TestEachCodeFiresAndHasANearMiss' },
 { name => "a disabled address counts", file => "internal/schema/firewall/natfamily.go", unit => "./internal/schema/firewall",
   from => 'if a.Get("interface").Str() != name || a.Get("disabled").Bool() {', to => 'if a.Get("interface").Str() != name {',
   test => 'TestEachCodeFiresAndHasANearMiss' },
 { name => "an IPv6 row for another interface covers this one", file => "internal/schema/firewall/natfamily.go", unit => "./internal/schema/firewall",
   from => 'if len(oi) == 0 || slices.ContainsFunc(oi, func(n string) bool { return slices.Contains(v6, n) }) {', to => 'if len(oi) >= 0 {',
   test => 'TestEachCodeFiresAndHasANearMiss' },
 { name => "an IPv6 row does not clear the warning", file => "internal/schema/firewall/natfamily.go", unit => "./internal/schema/firewall",
   from => 'if f := Get(&NAT, o, "family").Str(); f != "ipv6" && f != "both" {', to => 'if f := Get(&NAT, o, "family").Str(); f != "ipv6" && f != "both" || true {',
   test => 'TestEachCodeFiresAndHasANearMiss' },
 { name => "a row of the other kind clears the warning", file => "internal/schema/firewall/natfamily.go", unit => "./internal/schema/firewall",
   from => 'if o.ID == r.ID || kind(Get(&NAT, o, "action").Str()) != side {', to => 'if o.ID == r.ID || kind(Get(&NAT, o, "action").Str()) == "never" {',
   test => 'TestEachCodeFiresAndHasANearMiss' },
 { name => "a row for both families is warned of", file => "internal/schema/firewall/natfamily.go", unit => "./internal/schema/firewall",
   from => 'Get(&NAT, r, "family").Str() != "ipv4" {', to => 'Get(&NAT, r, "family").Str() == "ipv6" {',
   test => 'TestEachCodeFiresAndHasANearMiss' },
 { name => "a dest-nat is not looked at", file => "internal/schema/firewall/natfamily.go", unit => "./internal/schema/firewall",
   from => 'side = "in"
		}', to => 'side = ""
		}',
   test => 'TestEachCodeFiresAndHasANearMiss' },
 { name => "the zone a row names is not read", file => "internal/schema/firewall/natfamily.go", unit => "./internal/schema/firewall",
   from => 'for _, z := range r.Get(side + "-zone").Items() {', to => 'for _, z := range r.Get(side + "-zone").Items()[:0] {',
   test => 'TestEachCodeFiresAndHasANearMiss' },
 { name => "NAT family moves to the end of the form", file => "internal/schema/firewall/firewall.go", unit => "./internal/schema/firewall",
   from => 'f("family", families, "ipv4", live, general, "Which family the row translates.', to => 'f("family-late", families, "ipv4", live, general, "Which family the row translates.',
   test => 'TestNATFamilyIsAmongTheFirstFields' },
 { name => "NAT family defaults to both", file => "internal/schema/firewall/firewall.go", unit => "./internal/schema/firewall",
   from => 'f("family", families, "ipv4", live, general, "Which family the row translates.', to => 'f("family", families, "both", live, general, "Which family the row translates.',
   test => 'TestNATFamilyIsAmongTheFirstFields' },
]
