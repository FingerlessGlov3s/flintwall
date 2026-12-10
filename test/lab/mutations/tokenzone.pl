# Break checks for a token's link-local allowed-from, matched by interface name or index (A-5650).
# Run with MUTATIONS=tokenzone perl test/lab/mutate.pl. All of them run as unit tests, so no VM is needed.
[
 { name => "a zoned allowed-from entry ignores the source's zone", file => "internal/schema/system/token.go", unit => "./internal/schema/system",
   from => 'if zone != "" && !(src.Is6()', to => 'if false && !(src.Is6()',
   test => "TestSourceMatchesZoneByNameOrIndex" },
 { name => "two zones match when they resolve at all", file => "internal/schema/system/token.go", unit => "./internal/schema/system",
   from => 'return ok && ia == ib', to => 'return ok && ia > 0 && ib > 0',
   test => "TestSourceMatchesZoneByNameOrIndex" },
 { name => "an index is never read as an interface", file => "internal/schema/system/token.go", unit => "./internal/schema/system",
   from => 'if n, err := strconv.Atoi(zone); err == nil && n > 0 {', to => 'if n, err := strconv.Atoi(zone); err == nil && n < 0 {',
   test => "TestHostZoneResolvesARealInterface" },
 { name => "a zoned entry takes a global source with a zone", file => "internal/schema/system/token.go", unit => "./internal/schema/system",
   from => '!(src.Is6() && src.IsLinkLocalUnicast() && SameZone(', to => '!(SameZone(',
   test => "TestSourceMatchesZoneByNameOrIndex" },
 { name => "identical unknown zone text matches", file => "internal/schema/system/token.go", unit => "./internal/schema/system",
   from => 'if a == "" || b == "" {', to => 'if a == b {' . "\n\t\treturn true\n\t}\n\tif a == \"\" || b == \"\" {",
   test => "TestSameZoneFailsClosed" },
 { name => "the core matches zones by text again", file => "internal/commit/token.go", unit => "./internal/commit",
   from => 'if !system.SourceMatchesWith(src, from, e.zoneResolver()) {', to => 'if !system.SourceMatchesWith(src, from, func(z string) (int, bool) { return len(z), true }) {',
   test => "TestTokenAllowedFromLinkLocalByNameMeetsIndexZonedSource|TestTokenRefusalsEachHaveTheirReason" },
]
