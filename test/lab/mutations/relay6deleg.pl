# Break checks for the DHCPv6 relay's delegation routes, as TestDHCPv6RelayRefusesForgedReplies reads
# them: max-delegations, and a changed relay dropping the routes it made (A-1162). Net tests: run with
# MUTATIONS=relay6deleg VM=root@<address> perl test/lab/mutate.pl
my $r = "internal/recon/relay";
[
 { name => "max-delegations is not enforced", file => "$r/check6.go",
   from => "\t\tif n >= max {\n", to => "\t\tif false {\n",
   test => 'TestDHCPv6RelayRefusesForgedReplies' },
 { name => "max-delegations lets one more through", file => "$r/check6.go",
   from => "\t\tif n >= max {\n", to => "\t\tif n > max {\n",
   test => 'TestDHCPv6RelayRefusesForgedReplies' },
 { name => "a changed relay keeps the routes it made", file => "$r/relay.go",
   from => "\t\t\tif old.m.Family == 6 {\n\t\t\t\ts.routes.dropRelay(old.m.Name)", to => "\t\t\tif false {\n\t\t\t\ts.routes.dropRelay(old.m.Name)",
   test => 'TestDHCPv6RelayRefusesForgedReplies' },
]
