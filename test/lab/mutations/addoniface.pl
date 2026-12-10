# Break checks for an addon's outbound-interfaces (A-781): the counted oifname drop in its own
# chain, where it sits, the grant reaching the compiler, the warning and the status.
# Run with MUTATIONS=addoniface VM=... perl test/lab/mutate.pl
my $a = "internal/compile/nft/addon.go";
my $drop = 'ch.add("fib daddr type != local oifname != "+ifnameSet(c.ifGroups(a.Interfaces))+" "+c.counter(AddonIfaceCounter(a.Name))+" drop", tag+":interfaces")';
[
 # The drop itself, on its own and on a box.
 { name => "no interface drop", file => $a, unit => "./internal/compile/nft",
   from => $drop, to => '_ = ifnameSet',
   test => 'TestAddonOutboundInterfaces' },
 { name => "no interface drop, on a box", file => $a,
   from => $drop, to => '_ = ifnameSet',
   test => '^TestAddonOutboundInterfaces$' },
 { name => "no interface drop, by a tunnel's underlay", file => $a,
   from => $drop, to => '_ = ifnameSet',
   test => '^TestAddonOutboundInterfacesTunnel$' },
 { name => "the interface drop accepts, on a box", file => $a,
   from => '+" drop", tag+":interfaces")', to => '+" accept", tag+":interfaces")',
   test => '^TestAddonOutboundInterfaces$' },
 { name => "the interface drop matches the listed interfaces, on a box", file => $a,
   from => 'oifname != "+ifnameSet(c.ifGroups(a.Interfaces))', to => 'oifname "+ifnameSet(c.ifGroups(a.Interfaces))',
   test => '^TestAddonOutboundInterfaces$' },
 { name => "the interface drop spares the box's own addresses no more", file => $a, unit => "./internal/compile/nft",
   from => '"fib daddr type != local oifname != "', to => '"oifname != "',
   test => 'TestAddonOutboundInterfaces' },
 # Where it sits: after the established accept, a moved connection gets out.
 { name => "the interface drop after the established accept", file => $a, unit => "./internal/compile/nft",
   from => "\t\t\tannounce()\n\t\t\t$drop\n\t\t}\n\t\tch.add(\"ct state established,related accept\", tag)\n",
   to => "\t\t\tannounce()\n\t\t}\n\t\tch.add(\"ct state established,related accept\", tag)\n\t\tif len(a.Interfaces) > 0 {\n\t\t\t$drop\n\t\t}\n",
   test => 'TestAddonOutboundInterfaces' },
 { name => "replies are held to the list", file => $a, unit => "./internal/compile/nft",
   from => 'ch.add("ct state established,related ct direction reply accept", tag+":reply")', to => '',
   test => 'TestAddonOutboundInterfaces' },
 { name => "the list changes the chain when it's empty", file => $a, unit => "./internal/compile/nft",
   from => 'if len(a.Interfaces) > 0 {', to => 'if a.Interfaces != nil || true {',
   test => 'TestAddonOutboundInterfaces' },
 # The grant from the row to the compiler.
 { name => "outbound-interfaces never reaches the firewall", file => "cmd/flintwalld/addon.go", unit => "./cmd/flintwalld",
   from => 'n.Interfaces = append(n.Interfaces, i.Str())', to => '_ = i',
   test => 'TestAddonGrantsReachTheFirewall' },
 { name => "a disabled addon keeps its grants", file => "cmd/flintwalld/addon.go", unit => "./cmd/flintwalld",
   from => 'if d := r.Get("disabled"); d.IsZero() || d.Bool() {', to => 'if false {',
   test => 'TestAddonGrantsReachTheFirewall' },
 # The warning and the status.
 { name => "W-ADDON-2 never fires", file => "internal/schema/system/addon.go", unit => "./internal/schema/system",
   from => "\t\t\tif !in {\n", to => "\t\t\tif false {\n",
   test => 'TestOutboundInterfaceOutsideItsZones' },
 { name => "W-ADDON-2 reads any zone, granted or not", file => "internal/schema/system/addon.go", unit => "./internal/schema/system",
   from => 'in = in || slices.Contains(zoneIfs[z.Str()], it.Str())', to => 'in = in || slices.Contains(zoneIfs[z.Str()], it.Str()) || len(zoneIfs) > 0',
   test => 'TestOutboundInterfaceOutsideItsZones' },
 { name => "the status shows every interface of a zone with a list", file => "internal/recon/addon/addon.go", unit => "./internal/recon/addon",
   from => "\t\t\t\tif slices.Contains(list, n) {\n", to => "\t\t\t\tif true {\n",
   test => 'TestDescribeOutbound' },
 { name => "the status doesn't say an interface is missing", file => "internal/recon/addon/addon.go", unit => "./internal/recon/addon",
   from => "\t\tif !exists(n) {\n", to => "\t\tif false {\n",
   test => 'TestDescribeOutbound' },
]
