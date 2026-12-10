# Break checks for Kea's account (A-5651): Kea run as a helper user had its
# DHCPv6 answers dropped by the helper's output chain while its status said running. The unit ones run here;
# the lab one runs on net VM 1 (the HA tests need its conntrack library): VM=root@<address>, with SSH and SCP
# set as run-net-tests.sh takes them.
#   MUTATIONS=m8hadhcp6 perl test/lab/mutate.pl
my $d = "internal/recon/dhcpd";
[
 { name => "Kea may run as a helper user", file => "$d/account.go", unit => "./$d",
   from => 'if h, ok := nft.HelperByUID(uid); ok {', to => 'if h, ok := nft.HelperByUID(uid); ok && false {',
   test => 'TestKeaAccountRefusesAHelperUID|TestNewKeepsTheKeaAccountRefusal' },
 { name => "--kea-user by number is looked up as a name", file => "$d/account.go", unit => "./$d",
   from => 'if a, b, ok := strings.Cut(name, ":"); ok {', to => 'if a, b, ok := strings.Cut(name, ":"); ok && false {',
   test => 'TestKeaAccountRefusesAHelperUID|TestNewKeepsTheKeaAccountRefusal' },
 { name => "the subsystem drops the account's refusal", file => "$d/dhcpd.go", unit => "./$d",
   from => 'o.uid, o.gid, userErr = keaAccount(o.User)', to => 'o.uid, o.gid, _ = keaAccount(o.User)',
   test => 'TestNewKeepsTheKeaAccountRefusal' },
 { name => "a helper is known by a uid that is not its own (Kea's check)", file => "internal/compile/nft/addon.go", unit => "./$d",
   from => '		if h.UID == uid {', to => '		if h.UID == uid+1 {',
   test => 'TestKeaAccountRefusesAHelperUID' },
 { name => "the net harness runs Kea as the VM's own kea account", file => "test/net/harness_linux_test.go", unit => "./test/repo",
   from => 'args = append(args, "--kea-user", keaUser)', to => 'args = append(args)',
   test => 'TestNetHarnessRunsKeaAsTheImage' },
 { name => "the net harness's kea ids are not the image's", file => "test/net/harness_linux_test.go", unit => "./test/repo",
   from => 'const keaUser = "103:104"', to => 'const keaUser = "107:108"',
   test => 'TestNetHarnessRunsKeaAsTheImage' },
 # Lab: the boxes run Kea as the VM's own kea (uid 107 on the net VMs). The refusal is what fails the test: the
 # commit with the DHCP servers is refused, naming the pairing helper. (Before the fix, the same setup failed
 # the test's DHCPv6 control instead.)
 { name => "lab: the boxes run Kea as the VM's own kea account", file => "test/net/harness_linux_test.go",
   from => 'args = append(args, "--kea-user", keaUser)', to => 'args = append(args)',
   test => 'TestHAStandbyIsSilent' },
]
