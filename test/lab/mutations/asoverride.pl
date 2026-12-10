# Break checks for as-override's in-place replacement (A-2663, A-2680): each writes the rebuild of the path wrongly,
# one way at a time. The unit ones run here; the lab ones run TestEveryBGPRouters, which reads the path the far
# router holds, IPv4 and IPv6. Lab: VM=root@<address> FW_ES_ONLY=as-override, with SSH and SCP set as
# run-net-tests.sh takes them.
#   MUTATIONS=asoverride FW_ES_ONLY=as-override VM=... perl test/lab/mutate.pl
my $c = "internal/bird/conf";
[
 { name => "lab, FW_ES_ONLY=as-override: the peer's AS is deleted and the box's put in front", file => "$c/bgp.go",
   from => "\t\tw(\"\tbgp_path = ao_p;\")", to => "\t\tw(\"\tbgp_path.delete(%d); bgp_path.prepend(%d);\", ra, seenAS)",
   test => 'TestEveryBGPRouters$' },
 { name => "lab, FW_ES_ONLY=as-override: the rebuilt path is never reversed back", file => "$c/bgp.go",
   from => "\t\tw(\"\tbgp_path = ao_p;\")", to => "\t\tw(\"\tbgp_path = ao_r;\")",
   test => 'TestEveryBGPRouters$' },
 { name => "lab, FW_ES_ONLY=as-override: the peer's AS is kept", file => "$c/bgp.go",
   from => "if ao_a = %d then ao_r = ao_r.prepend(%d); else ao_r = ao_r.prepend(ao_a);\", ra, seenAS)",
   to => "if ao_a = %d then ao_r = ao_r.prepend(ao_a); else ao_r = ao_r.prepend(ao_a);\", ra)",
   test => 'TestEveryBGPRouters$' },
 { name => "a path with a set or a confederation segment is flattened and sent", file => "$c/bgp.go", unit => "./$c",
   from => "\t\tw(\"\tif ao_n != bgp_path.len then reject;\")", to => "",
   test => 'TestASOverrideReplacesInPlace' },
 { name => "the peer's AS is deleted and the box's put in front (unit)", file => "$c/bgp.go", unit => "./$c",
   from => "\t\tw(\"\tbgp_path = ao_p;\")", to => "\t\tw(\"\tbgp_path.delete(%d); bgp_path.prepend(%d);\", ra, seenAS)",
   test => 'TestASOverrideReplacesInPlace' },
 { name => "a peer outside the confederation gets the sub-AS", file => "$c/bgp.go", unit => "./$c",
   from => "if c := inst.Get(\"confederation\"); !c.IsZero() && !p.get(\"confederation-member\").Bool() {",
   to => "if c := inst.Get(\"confederation\"); false && !c.IsZero() {",
   test => 'TestASOverrideUsesTheASTheNeighbourSees' },
 { name => "a confederation member gets the confederation's AS", file => "$c/bgp.go", unit => "./$c",
   from => "if c := inst.Get(\"confederation\"); !c.IsZero() && !p.get(\"confederation-member\").Bool() {",
   to => "if c := inst.Get(\"confederation\"); !c.IsZero() {",
   test => 'TestASOverrideUsesTheASTheNeighbourSees' },
]
