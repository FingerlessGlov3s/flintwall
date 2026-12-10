# Break checks for the routing fixes. Run with MUTATIONS=p7routing perl test/lab/mutate.pl
# All of them run as unit tests, so no VM is needed. The BIRD patch's check is a lab run
# (the control is the build without it).
[
 { name => "the placeholder guard lets a static's every prefix through", file => "internal/bird/conf/bgp.go", unit => "./internal/bird/conf",
   from => "			ps := byTable[t]
", to => "			ps := byTable[t]
			for k := range g.ph {
				if k.table == t {
					for p := range g.ph[k] {
						if !slices.Contains(ps, p) {
							ps = append(ps, p)
						}
					}
				}
			}
",
   test => 'TestPlaceholderGuardIsByPrefix' },
 { name => "a network of the default prefix is taken", file => "internal/schema/routing/validate_bird.go", unit => "./internal/schema/routing",
   from => 'if p.Bits() == 0 {', to => 'if p.Bits() == 99 {',
   test => 'TestBirdRules' },
 { name => "a confederation member keeps the external guard", file => "internal/bird/conf/bgp.go", unit => "./internal/bird/conf",
   from => 'ext := ebgp && !(!inst.Get("confederation").IsZero() && p.get("confederation-member").Bool())', to => 'ext := ebgp',
   test => 'TestConfederationMemberIsInterior' },
 { name => "an empty path's origin is the sub-AS", file => "internal/bird/conf/bgp.go", unit => "./internal/bird/conf",
   from => "		ownAS = c.Int()", to => "		ownAS = localAS",
   test => 'TestConfederationMemberIsInterior' },
 { name => "match-rpki reads an empty path's last AS", file => "internal/bird/conf/filter.go", unit => "./internal/bird/conf",
   from => '"((bgp_path.len = 0 && roa_check(fw_roa%d, net, fw_ownas) = ROA_%s)', to => '"((bgp_path.len = 0 && roa_check(fw_roa%d, net, bgp_path.last) = ROA_%s)',
   test => 'TestConfederationMemberIsInterior' },
 { name => "a reload failed line is ignored", file => "internal/recon/bird/bird.go", unit => "./internal/recon/bird",
   from => 'for _, name := range reloadFailed(rrep) {', to => 'for _, name := range reloadFailed(rrep)[:0] {',
   test => 'TestReloadFailedRestartsTheProtocol' },
 { name => "static ROAs alone are not said", file => "internal/schema/routing/validate_bird.go", unit => "./internal/schema/routing",
   from => 'c.Get("rov").Bool() && !anyEnabled(c.Config, RPKIPath) && anyEnabled(c.Config, ROAPath)', to => 'false',
   test => 'TestBirdRules' },
 { name => "a peer's rov off with a static ROA is not warned", file => "internal/schema/routing/validate_bird.go", unit => "./internal/schema/routing",
   from => 'get("rov").Str() == "no" && anyEnabled(c.Config, RPKIPath, ROAPath)', to => 'get("rov").Str() == "no" && anyEnabled(c.Config, RPKIPath)',
   test => 'TestBirdRules' },
 { name => "the template's values reach an actor refused it", file => "internal/commit/view.go", unit => "./internal/commit",
   from => 'n, _, _ := strings.Cut(v, "=")', to => 'n := strings.TrimSpace(v)',
   test => 'TestPeerStatusHidesTheTemplateFromAnActorRefusedIt' },
 { name => "local and default are taken as BIRD's table", file => "internal/schema/routing/validate_bird.go", unit => "./internal/schema/routing",
   from => 'if v := c.Row.Get(f).Str(); v == "local" || v == "default" {', to => 'if v := c.Row.Get(f).Str(); false {',
   test => 'TestBirdRules' },
 { name => "lab: a reload failed line is ignored", file => "internal/recon/bird/bird.go",
   from => 'for _, name := range reloadFailed(rrep) {', to => 'for _, name := range reloadFailed(rrep)[:0] {',
   test => 'TestP7ReloadFailedRestartsThePeer$' },
]
