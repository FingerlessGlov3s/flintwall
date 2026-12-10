# Break checks for A-5754: a change that takes a link down and up, as a bond's mode, puts back in the same commit
# what the kernel deletes with it: routes, nexthops, static neighbours, the IPv6 addresses keep-addr-on-down
# doesn't keep, and the VLANs on it as they were.
#   MUTATIONS=bondflap VM=root@<address> perl test/lab/mutate.pl
[
 { name => "a link a change takes down and up has nothing put back", file => "internal/recon/netdev/links.go",
   from => 'if flapsLink(f.info, l, rest) {',
   to   => 'if false && flapsLink(f.info, l, rest) {',
   test => 'TestBondModeChangeKeepsWhatIsOnIt' },
 { name => "the VLANs on a link that goes down and up are left out", file => "internal/recon/netdev/links.go",
   from => 'if c.Kind == "vlan" && c.Parent == info.Name && c.Up && !kernelLooseBinding(c) {',
   to   => 'if false && c.Kind == "vlan" && c.Parent == info.Name && c.Up && !kernelLooseBinding(c) {',
   test => 'TestBondModeChangeKeepsWhatIsOnIt' },
 { name => "a disabled VLAN the kernel raises with its parent is left up", file => "internal/recon/netdev/kernel_linux.go",
   from => 'if n, ok := byIndex[idx]; ok && n.Up != w {',
   to   => 'if n, ok := byIndex[idx]; false && ok && n.Up != w {',
   test => 'TestBondModeChangeKeepsWhatIsOnIt' },
 { name => "the IPv6 addresses a down and up deletes aren't put back", file => "internal/recon/netdev/addrs.go",
   from => '!(flaps[v.Iface] && losesOnDown(v, a.Ifaces[v.Iface]))',
   to   => '!(false && flaps[v.Iface] && losesOnDown(v, a.Ifaces[v.Iface]))',
   test => 'TestBondModeChangeKeepsWhatIsOnIt/keep-addr-on-down=false' },
 { name => "a link that goes down and up is taken as gone by the routes", file => "internal/recon/netdev/routes.go",
   from => "if !flaps[name] {\n\t\t\t\t// A link that only goes down and up for a change is up again after it, with its addresses and",
   to   => "if true {\n\t\t\t\t// A link that only goes down and up for a change is up again after it, with its addresses and",
   test => 'TestBondModeChangeKeepsWhatIsOnIt' },
 { name => "a link that goes down and up is taken as down by the nexthops", file => "internal/recon/netdev/nexthops.go",
   from => "if !flaps[name] {\n\t\t\t\t// A link that only goes down and up for a change is up again after it, with its addresses.",
   to   => "if true {\n\t\t\t\t// A link that only goes down and up for a change is up again after it, with its addresses.",
   test => 'TestBondModeChangeKeepsWhatIsOnIt' },
]
