# Break checks for the DHCP other-server detection's MAC test (R8-DNSDHCP-2). The tests are in a
# linux test file, so they run on a VM:
#   MUTATIONS=r8answers VM=root@<address> perl test/lab/mutate.pl
my $d = "internal/recon/dhcpd";
[
 { name => "a reply is the box's own by its address alone", file => "$d/snoop.go", unit => "./$d",
   from => "\t\tif ownHit && len(hw) > 0 {", to => "\t\tif false {",
   test => 'TestSnooperForgedOwnAddressDifferentMAC' },
 { name => "the same, on the lookup both address families share", file => "$d/snoop.go", unit => "./$d",
   from => "\t\tif ownHit && len(hw) > 0 {", to => "\t\tif false {",
   test => 'TestNetCacheOwnNeedsMAC' },
 { name => "the box's interface MACs are not read", file => "$d/snoop.go", unit => "./$d",
   from => "\t\t\ts.macs[strings.ToLower(i.HardwareAddr.String())] = struct{}{}", to => "\t\t\t_ = i",
   test => 'TestLoadNetReadsMACs' },
 { name => "the packet's source MAC is not passed to the lookup", file => "$d/snoop_linux.go", unit => "./$d",
   from => "n.nets.resolve(ifindex, src, true, hw)", to => "n.nets.resolve(ifindex, src, true, nil)",
   test => 'TestSnooperForgedOwnAddressDifferentMAC' },
]
