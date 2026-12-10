# Break checks for the stale tests rewritten.
# Run with MUTATIONS=netfixb VM=... perl test/lab/mutate.pl
[
 { name => "DoH on the web service's port is accepted", file => "internal/schema/all/ports.go",
   from => "if get(\"/ip/dns\", \"doh-server\").Bool() {", to => "if false {",
   test => 'TestDNSServesTLSAndHTTPS$' },
 { name => "a management row for web ignores the service being off", file => "internal/schema/firewall/mgmtservice.go",
   from => "\tif !WebEnabled(c, name) {\n\t\treturn nil\n\t}", to => "",
   test => 'TestManagementRole$' },
 { name => "web's management row stays on 443 when the port moves", file => "internal/schema/firewall/mgmtservice.go",
   from => "port = int(v.Int())", to => "port = port + 0",
   test => 'TestManagementRole$' },
 { name => "table names are written where ip does not look", file => "internal/recon/netdev/routes_linux.go",
   from => "return filepath.Join(k.iprouteDir, \"rt_tables.d\", \"flintwall.conf\")", to => "return filepath.Join(k.iprouteDir, \"rt_tables.x\", \"flintwall.conf\")",
   test => 'TestIPPrintsNames$' },
];
