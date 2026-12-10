# Break checks for zone roles (A-720, A-839): the management role's admin services, its pairs with no
# per-source default, and W-FW-68. The net test runs on a lab VM:
#   MUTATIONS=zonerole VM=root@<address> perl test/lab/mutate.pl
my $fws = "internal/schema/firewall";
[
 { name => "a management zone gets no admin services by default", file => "$fws/roles.go",
   from => "\tif RoleOf(z) == RoleManagement {", to => "\tif false {",
   test => '^TestManagementRole$' },
 { name => "an empty management list takes the default", file => "$fws/roles.go",
   from => "\tif v := z.Get(\"management\"); !v.IsZero() {", to => "\tif v := z.Get(\"management\"); len(v.Items()) > 0 {",
   test => '^TestManagementRole$' },
 { name => "a zone at the default role is a management zone", file => "$fws/roles.go",
   from => "\t\treturn r\n\t}\n\treturn RoleInternal", to => "\t\treturn r\n\t}\n\treturn RoleManagement",
   test => '^TestManagementRole$' },
 { name => "a management zone's pairs get the WAN's per-source limit", file => "$fws/connlimit.go",
   from => "\t\tif p.From == \"self\" || ZoneRole(c, p.From) != RoleWAN {\n\t\t\tl.Why", to => "\t\tif p.From == \"self\" || ZoneRole(c, p.From) != RoleWAN && ZoneRole(c, p.From) != RoleManagement {\n\t\t\tl.Why",
   test => '^TestManagementRole$' },
 { name => "W-FW-68 isn't checked", file => "$fws/lint.go",
   from => "\tl.wanToManagement()\n", to => "\n",
   test => '^TestManagementRole$' },
 { name => "W-FW-68 misses a rule into the management zone", file => "$fws/lint.go",
   from => "\t\tif p, ok := hits(l.rowPairsMirror(r)); ok {", to => "\t\tif p, ok := hits(l.rowPairsMirror(r)); ok && false {",
   test => '^TestManagementRole$' },
]
