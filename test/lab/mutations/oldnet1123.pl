# Break checks for the three older network faults of the final confirmation run (A-3145, A-3146, A-3147): the tests'
# fixes make them pass, and these show they still fail when the product does the wrong thing. Run on a lab VM, with
# FW_ES_ONLY narrowing the every-setting tests to the cases that read the code broken here:
#   MUTATIONS=oldnet1123 FW_ES_ONLY=ecmp,ecmp-limit,igp-metric VM=root@<address> perl test/lab/mutate.pl
my $chr = "internal/recon/chrony/chrony.go";
my $conf = "internal/bird/conf";
[
 { name => "a family source gets the other family's address", file => $chr,
   from => "\t\tif a.Is4() == (family == \"ipv4\") {\n\t\t\tout = append(out, a.String())", to => "\t\tif a.Is4() != (family == \"ipv4\") {\n\t\t\tout = append(out, a.String())",
   test => '^TestNTPSourceFamily$' },
 { name => "a family source is never given the address it looked up", file => $chr,
   from => "\t\t\t\tword, names = \"server\", addrs\n", to => "\t\t\t\tword = \"server\"\n",
   test => '^TestNTPSourceFamily$' },
 { name => "ecmp off is written as on", file => "$conf/ospf.go",
   from => "\tif in.Get(\"ecmp\").Bool() {", to => "\tif true {",
   test => '^TestEveryOSPFSetting$' },
 { name => "ecmp-limit is not written", file => "$conf/ospf.go",
   from => "w(1, \"ecmp yes limit %d;\", in.Get(\"ecmp-limit\").Int())", to => "w(1, \"ecmp yes limit %d;\", 16)",
   test => '^TestEveryOSPFSetting$' },
 { name => "igp-metric off is written as on", file => "$conf/bgp.go",
   from => "w(\"igp metric %s;\", yesno(inst.Get(\"igp-metric\").Bool()))", to => "w(\"igp metric %s;\", yesno(true))",
   test => '^TestEveryBGPRouters$' },
]
