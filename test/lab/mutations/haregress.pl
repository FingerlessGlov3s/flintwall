# An HA instance whose row id changes keeps the state keepalived keeps across the reload (A-2210):
# the role machine carries it to the renamed instance, maps keepalived's events under the old name to
# it, and a renamed instance is not joined to the sync group as an added one. MUTATIONS=haregress runs
# these alone. The lab side is T-HA-9 (TestHARenamedInstancesKeepState) and
# TestHAInstanceAddedKeepsRole.
[
 { name => "a renamed instance starts at init", file => "internal/ha/role/role.go", unit => "./internal/ha/role",
   from => "\t\t\t} else if old, ok := going[cfg.Keys[id]]; ok && cfg.Keys[id] != \"\" {", to => "\t\t\t} else if old, ok := going[cfg.Keys[id]]; ok && false {",
   test => 'TestRenamedInstanceKeepsState' },
 { name => "an event under the old name is dropped", file => "internal/ha/role/role.go", unit => "./internal/ha/role",
   from => "\tif i == nil && m.inst[m.renamed[id]] != nil {", to => "\tif false {",
   test => 'TestRenamedInstanceKeepsState' },
 { name => "the key leaves the family out", file => "internal/recon/ha/ha.go", unit => "./internal/recon/ha",
   from => "return fmt.Sprintf(\"%s/%d/%d\", r.Get(\"interface\").Str(), r.Get(\"virtual-router-id\").Int(), schemaha.Family(r))",
   to => "return fmt.Sprintf(\"%s/%d\", r.Get(\"interface\").Str(), r.Get(\"virtual-router-id\").Int())",
   test => 'TestRenamedInstancesKeepTheirState|TestInstanceKeyIsKeepalivedsMatch' },
 { name => "the subsystem gives the machine no keys", file => "internal/recon/ha/ha.go", unit => "./internal/recon/ha",
   from => "\t\tc.Keys[r.ID] = InstanceKey(r)\n", to => "",
   test => 'TestRenamedInstancesKeepTheirState' },
 { name => "a renamed instance joins the sync group as an added one", file => "internal/recon/ha/join.go", unit => "./internal/recon/ha",
   from => "&& !s.ranAsLocked(running, id):", to => ":",
   test => 'TestRenamedInstancesKeepTheirState' },
];
