# Break checks for the peer and tunnel lab tests of batch F: the pppd count, the core's descriptors
# across failed attempts, the router advertisement limits, a tunnel's hostname by family, the
# bridge VLAN table's refusal, and the PPP family-off rule. Each breaks one thing and names the
# test that has to notice. Loaded by test/lab/mutate.pl.
my $p = "internal/recon/ppp";
my $n = "internal/recon/netdev";
my $nd = "internal/schema/nd/nd.go";
my $v = "internal/schema/iface/validate.go";
return [
 # E-ND-2 and E-ND-3: Flintwall's own limits, past which the advertisement daemon would go on.
 { name => "ra-interval max 1801 is accepted", file => $nd,
   from => 'case hi < 4 || hi > 1800:', to => 'case hi < 4 || hi > 1801:',
   test => 'TestNDLimitsAreFlintwallsOwn' },
 { name => "ra-interval max below 4 is accepted", file => $nd,
   from => 'case hi < 4 || hi > 1800:', to => 'case hi < 2 || hi > 1800:',
   test => 'TestNDLimitsAreFlintwallsOwn' },
 { name => "ra-interval min above 0.75 of the max is accepted", file => $nd,
   from => 'float64(lo) > 0.75*float64(hi)', to => 'float64(lo) > 0.80*float64(hi)',
   test => 'TestNDLimitsAreFlintwallsOwn' },
 { name => "ra-interval min below 3 is accepted", file => $nd,
   from => 'case lo < 3 || float64(lo)', to => 'case lo < 2 || float64(lo)',
   test => 'TestNDLimitsAreFlintwallsOwn' },
 { name => "ra-lifetime 9001 is accepted", file => $nd,
   from => '} else if n > 9000 {', to => '} else if n > 9001 {',
   test => 'TestNDLimitsAreFlintwallsOwn' },
 { name => "ra-lifetime one below the interval max is accepted", file => $nd,
   from => '} else if ok && n < int64(hi) {', to => '} else if ok && n < int64(hi)-1 {',
   test => 'TestNDLimitsAreFlintwallsOwn' },

 # A tunnel's hostname: which of the name's addresses it takes.
 { name => "IPIP and SIT take any family of a name", file => "$n/links.go",
   from => "\tif kind == \"ipip\" || kind == \"sit\" {\n\t\treturn fam4\n\t}", to => "\tif kind == \"ipip\" || kind == \"sit\" {\n\t\treturn famAny\n\t}",
   test => 'TestTunnelHostnameFollowsDNS' },
 { name => "an IPv4 local address takes the name's IPv6", file => "$n/links.go",
   from => "\tcase 4:\n\t\treturn fam4\n\tcase 16:\n\t\treturn fam6", to => "\tcase 4:\n\t\treturn fam6\n\tcase 16:\n\t\treturn fam4",
   test => 'TestTunnelHostnameFollowsDNS' },
 { name => "a GRE with no local address prefers IPv6", file => "$n/kernel.go",
   from => "\t\tif v4 := pick(fam4); len(v4) > 0 {\n\t\t\treturn v4\n\t\t}\n\t\treturn pick(fam6)", to => "\t\tif v6 := pick(fam6); len(v6) > 0 {\n\t\t\treturn v6\n\t\t}\n\t\treturn pick(fam4)",
   test => 'TestTunnelHostnameFollowsDNS' },
 { name => "a tunnel waiting for a family doesn't say which", file => "$n/links.go",
   from => 'spec.Waiting = "no " + famWord(fam) + " address yet for " + h', to => 'spec.Waiting = "no address yet for " + h',
   test => 'TestTunnelHostnameFollowsDNS' },

 # pppd after a settings change.
 { name => "a changed pppd isn't waited for before the new one dials", file => "$p/ppp.go",
   from => 'if stale != 0 && !s.reapStale(ctx, stale, sp) {', to => 'if stale != 0 && false && !s.reapStale(ctx, stale, sp) {',
   test => 'TestPPPDCountAfterSettingsChange' },
 { name => "a pppd of other settings is taken over", file => "$p/ppp.go",
   from => 'adopt := rec.Pid != 0 && rec.Restart == sp.Restart && s.os.Alive(rec.Pid, sp.Name, sp.ID)', to => 'adopt := rec.Pid != 0 && s.os.Alive(rec.Pid, sp.Name, sp.ID)',
   test => 'TestPPPDCountAfterSettingsChange' },
 { name => "a restart doesn't stop the old client", file => "$p/ppp.go",
   from => "\t\t\ts.stop(d.ID, \"configuration changed\")\n\t\t\ts.start(d.Spec)", to => "\t\t\ts.start(d.Spec)",
   test => 'TestPPPDCountAfterSettingsChange' },

 # The core's descriptors across failed attempts.
 { name => "the tunnel's socket stays open when the password can't be read", file => "$p/supervisor.go",
   from => "\t\t\tfor _, f := range files { // the tunnel's socket, which pppd will never get\n\t\t\t\tf.Close()\n\t\t\t}", to => "\t\t\tfor range files {\n\t\t\t}",
   test => 'TestL2TPFailedAttemptsKeepNoDescriptors' },
 { name => "the tunnel's socket stays open after pppd started", file => "$p/supervisor.go",
   from => "\tfor i := range pw {\n\t\tpw[i] = 0\n\t}\n\tfor _, f := range files {\n\t\tf.Close()\n\t}", to => "\tfor i := range pw {\n\t\tpw[i] = 0\n\t}\n\tfor range files {\n\t}",
   test => 'TestL2TPFailedAttemptsKeepNoDescriptors' },

 # The family-off rule of PPP clients.
 { name => "an explicit false route beside a family that is off is refused", file => "internal/schema/ppp/validate.go", unit => "./internal/schema/ppp",
   from => 'return !v.IsZero() && v.String() != "false" && v.Str() != "false"', to => 'return !v.IsZero() && v.Str() != "false"',
   test => 'TestFamilyOffAcceptsExplicitFalseRoutes' },
 { name => "the family-off rule never fires", file => "internal/schema/ppp/validate.go", unit => "./internal/schema/ppp",
   from => 'return !v.IsZero() && v.String() != "false" && v.Str() != "false"', to => 'return false',
   test => 'TestFamilyOffAcceptsExplicitFalseRoutes' },

 # The bridge's VLAN table: a tagged-only port with no entry is refused.
 { name => "a tagged-only port with no VLAN entry is accepted", file => $v,
   from => '!inVLANTable(c.Config, c.Row.Get("name").Str(), r.Get("interface").Str()) {', to => 'false && !inVLANTable(c.Config, c.Row.Get("name").Str(), r.Get("interface").Str()) {',
   test => 'TestBridgeVLANTable' },
 { name => "a disabled VLAN row still counts as the port's entry", file => $v,
   from => 'if r.Get("bridge").Str() != bridge || r.Get("disabled").Bool() {', to => 'if r.Get("bridge").Str() != bridge {',
   test => 'TestBridgeVLANTable' },
];
