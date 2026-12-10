# Break checks for the M8 integration fixes (A-4620): reject-with where nothing is rejected is warned of (W-FW-74), and
# a pair's reject-with has no tcp-reset. Loaded by test/lab/mutate.pl; MUTATIONS=m8intfixes runs only these.
my $fw = "internal/schema/firewall";
return [
 { name => "m8intfixes: W-FW-74 never fires", file => "$fw/lint.go", unit => "./$fw",
   from => "if act := Get(o.obj, r, o.field).Str(); act != \"reject\" {", to => "if act := Get(o.obj, r, o.field).Str(); act == \"x\" {",
   test => 'TestEachCodeFiresAndHasANearMiss' },
 { name => "m8intfixes: W-FW-74 fires on a reject", file => "$fw/lint.go", unit => "./$fw",
   from => "if act := Get(o.obj, r, o.field).Str(); act != \"reject\" {", to => "if act := Get(o.obj, r, o.field).Str(); act != \"\" {",
   test => 'TestEachCodeFiresAndHasANearMiss' },
 { name => "m8intfixes: W-FW-74 counts the default as a setting", file => "$fw/lint.go", unit => "./$fw",
   from => "if r.Get(\"reject-with\").IsZero() {\n				continue", to => "if false {\n				continue",
   test => 'TestEachCodeFiresAndHasANearMiss' },
 { name => "m8intfixes: W-FW-74 skips the pairs", file => "$fw/lint.go", unit => "./$fw",
   from => "{PolicyPath, \"default-action\", \"default-action\", &Policy}", to => "{RulePath, \"action\", \"action\", &Rule}",
   test => 'TestEachCodeFiresAndHasANearMiss' },
 { name => "m8intfixes: a pair takes tcp-reset again", file => "$fw/firewall.go", unit => "./$fw",
   from => "pairRejects = schema.Enum(\"icmp-admin-prohibited\", \"icmp-no-route\", \"icmp-address-unreachable\", \"icmp-port-unreachable\")", to => "pairRejects = schema.Enum(\"icmp-admin-prohibited\", \"icmp-no-route\", \"icmp-address-unreachable\", \"icmp-port-unreachable\", \"tcp-reset\")",
   test => 'TestAPairsRejectWithHasNoTCPReset' },
];
