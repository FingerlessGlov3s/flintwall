# Break checks for TestEverySetting's coverage: a field added to
# the schema with no case and no reason has to fail it, in each of the areas whose fields come from a table
# of cases (BGP peers, filters, OSPF interfaces, containers) and in one whose fields come from a reason.
# Run with MUTATIONS=everysetting VM=... perl test/lab/mutate.pl
#
# mutate.pl needs the test to pass unmutated first, so these are INVALID while the debt file lists fields
# TestEverySetting still fails on; until then the same four were run by hand, each against the committed
# tree, and the failing count rose by exactly the one field (the result file has the numbers).
[
 { name => "a new BGP peer field with no case or reason", file => "internal/schema/routing/bgp.go",
   from => "		f(\"debug\", ",
   to => "		f(\"zz-break-check\", schema.Bool, false, live, gSession, \"Break check, not a setting.\"),
		f(\"debug\", ",
   test => 'TestEverySetting$' },
 { name => "a new filter field with no case or reason", file => "internal/schema/routing/filter.go",
   from => "		f(\"raw\", ",
   to => "		f(\"zz-break-check\", schema.Bool, false, live, general, \"Break check, not a setting.\"),
		f(\"raw\", ",
   test => 'TestEverySetting$' },
 { name => "a new OSPF interface field with no case or reason", file => "internal/schema/routing/ospf.go",
   from => "		f(\"tx-class\", ",
   to => "		f(\"zz-break-check\", schema.Bool, false, flap, general, \"Break check, not a setting.\"),
		f(\"tx-class\", ",
   test => 'TestEverySetting$' },
 { name => "a new container field with no case or reason", file => "internal/schema/container/container.go",
   from => "		f(\"update-health-wait\", ",
   to => "		f(\"zz-break-check\", schema.Bool, false, live, \"Updates\", \"Break check, not a setting.\"),
		f(\"update-health-wait\", ",
   test => 'TestEverySetting$' },
];
