# Break checks for the neighbour proxy clean-up, the multicast address rule and the check quorum test
# (A-5700 to A-5702). The net tests run on a lab VM:
#   MUTATIONS=neighfix VM=root@<address> perl test/lab/mutate.pl
my $net = "internal/recon/netdev";
[
 { name => "an unpublished row ignores a proxy entry left in the kernel", file => "$net/addrs.go", unit => "./internal/recon/netdev",
   from => "\t\treturn false // a proxy entry the row no longer publishes", to => "\t\treturn true // a proxy entry the row no longer publishes",
   test => 'TestNeighOKProxyEntry' },
 { name => "setting a row unpublished leaves its proxy entry", file => "$net/kernel_linux.go",
   from => "\t\t\t\tstale.Flags = netlink.NTF_PROXY", to => "\t\t\t\tstale.Flags = 0",
   test => '^TestEverySetting$' },
 { name => "a proxy entry hides that the ordinary one is also there", file => "$net/kernel_linux.go", unit => "./internal/recon/netdev",
   from => "\t\t\t\t\tcur.Proxy = true // a plain entry", to => "\t\t\t\t\tcur.Proxy = false // a plain entry",
   test => 'TestReadNeighsDumpsOncePerFamily' },
 { name => "a multicast address needs no autojoin", file => "internal/schema/ipcfg/ipcfg.go", unit => "./internal/schema/ipcfg",
   from => "if v6 && p.Addr().IsMulticast() && !c.Get(\"autojoin\").Bool() {", to => "if false && v6 && p.Addr().IsMulticast() && !c.Get(\"autojoin\").Bool() {",
   test => 'TestMulticastAddressNeedsAutojoin' },
 { name => "any multicast address is refused, joined or not", file => "internal/schema/ipcfg/ipcfg.go", unit => "./internal/schema/ipcfg",
   from => "if v6 && p.Addr().IsMulticast() && !c.Get(\"autojoin\").Bool() {", to => "if v6 && p.Addr().IsMulticast() {",
   test => 'TestMulticastAddressNeedsAutojoin' },
 { name => "one failing target takes a check down whatever down-when says", file => "$net/checks.go",
   from => "\tcase failing >= down:", to => "\tcase failing >= down || failing >= 1:",
   test => '^TestEveryCheckQuorum$' },
 { name => "one passing target brings a check up whatever up-when says", file => "$net/checks.go",
   from => "\tcase passing >= up:", to => "\tcase passing >= up || passing >= 1:",
   test => '^TestEveryCheckQuorum$' },
 { name => "the up quorum is always one", file => "internal/schema/routing/checktargets.go",
   from => "return min(down, n), min(up, n)", to => "return min(down, n), 1",
   test => '^TestEveryCheckQuorum$' },
]
