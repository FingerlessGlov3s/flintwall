# Break checks for the read-back cases (A-2754): each writes the setting
# wrongly into BIRD's configuration and runs the lab case that reads it back. The case has to fail, and has to have passed
# with nothing broken. Lab: VM=root@<address> and the field in FW_ES_ONLY (named in each entry), with SSH and SCP set as
# run-net-tests.sh takes them.
#   MUTATIONS=birdreadback FW_ES_ONLY=<field> VM=... perl test/lab/mutate.pl
my $c = "internal/bird/conf";
[
 { name => "lab, FW_ES_ONLY=deterministic-med: deterministic MED is always off", file => "$c/bgp.go",
   from => "\tw(\"deterministic med %s;\", yesno(inst.Get(\"deterministic-med\").Bool()))", to => "\tw(\"deterministic med no;\")",
   test => 'TestEveryBGPRouters$' },
 { name => "lab, FW_ES_ONLY=igp-metric: the IGP metric is always compared", file => "$c/bgp.go",
   from => "\tw(\"igp metric %s;\", yesno(inst.Get(\"igp-metric\").Bool()))", to => "\tw(\"igp metric yes;\")",
   test => 'TestEveryBGPRouters$' },
 { name => "lab, FW_ES_ONLY=debug: the daemon-wide debug classes are never written", file => "$c/conf.go",
   from => "\t\tw(\"debug protocols { %s };\", strings.Join(d, \", \"))", to => "\t\tw(\"\")",
   test => 'TestEveryBGPSetting$/bird$' },
 { name => "lab, FW_ES_ONLY=real-broadcast: real broadcast is always off", file => "$c/ospf.go",
   from => "\t\t\tw(3, \"real broadcast %s;\", yesno(ir.Get(\"real-broadcast\").Bool()))", to => "\t\t\tw(3, \"real broadcast no;\")",
   test => 'TestEveryOSPFAreas$' },
 { name => "lab, FW_ES_ONLY=ptp-netmask: the netmask is never switched", file => "$c/ospf.go",
   from => "\t\t\tcase \"yes\", \"no\":\n\t\t\t\tw(3, \"%s %s;\", f[1], ir.Get(f[0]).Str())", to => "\t\t\tcase \"yes\", \"no\":\n\t\t\t\tw(3, \"\")",
   test => 'TestEveryOSPFAreas$' },
];
