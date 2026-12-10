# Break checks for the routing read-back debt, part B. Run with MUTATIONS=debtroutingb perl test/lab/mutate.pl
# All run as unit tests, so no VM is needed.
[
 { name => "a template's remote-as does not stand in for a peer's", file => "internal/schema/routing/validate_bird.go", unit => "./internal/schema/routing",
   from => 'if get("remote-as").IsZero() {', to => 'if c.Row.Get("remote-as").IsZero() && false {',
   test => 'TestBirdRules' },
 { name => "a disabled template leaves its peers up", file => "internal/bird/conf/bgp.go", unit => "./internal/bird/conf",
   from => 'disabled := !inst.Enabled() || routing.PeerTemplateDisabled(g.e.Config, row)', to => 'disabled := !inst.Enabled()',
   test => 'TestDisabledTemplateDisablesItsPeers' },
 { name => "a block at the default writes passive no", file => "internal/bird/conf/ospf.go", unit => "./internal/bird/conf",
   from => 'if r.Get("passive").Bool() {
			w(depth, "passive yes;")
		}', to => 'w(depth, "passive %s;", yesno(r.Get("passive").Bool()))',
   test => 'TestBFDPassiveIsWrittenForYesOnly' },
 { name => "a peer with bfd-passive off writes passive no", file => "internal/bird/conf/bgp.go", unit => "./internal/bird/conf",
   from => 'if v := p.get("bfd-passive"); !v.IsZero() && v.Bool() {
		bfd = append(bfd, "passive yes;")', to => 'if v := p.get("bfd-passive"); !v.IsZero() {
		bfd = append(bfd, "passive "+yesno(v.Bool())+";")',
   test => 'TestBFDPassiveIsWrittenForYesOnly' },
 { name => "a neighbour block can carry timers that never reach the daemon", file => "internal/schema/routing/validate_bird.go", unit => "./internal/schema/routing",
   from => 'if !c.Row.Get(f).IsZero() {
				c.Error("E-BFD-NEIGHBOR", f, "own-params"', to => 'if false {
				c.Error("E-BFD-NEIGHBOR", f, "own-params"',
   test => 'TestBirdRules' },
 { name => "a changed local address of a BFD neighbour keeps its old session", file => "internal/recon/bird/bird.go", unit => "./internal/recon/bird",
   from => 'if b, ok := before[key]; ok && b != line {', to => 'if b, ok := before[key]; ok && b != line && false {',
   test => 'TestBFDRestartsOnlyForANeighbourBIRDKeeps' },
 { name => "every BFD neighbour that stays restarts the protocol", file => "internal/recon/bird/bird.go", unit => "./internal/recon/bird",
   from => 'if b, ok := before[key]; ok && b != line {', to => 'if b, ok := before[key]; ok && (b != line || true) {',
   test => 'TestBFDRestartsOnlyForANeighbourBIRDKeeps' },
]
