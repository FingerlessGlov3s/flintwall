# Break checks for fix-final-net-1123: a table that goes between its own listing and its sets' reads
# is the table missing (A-3135). Run with MUTATIONS=fixfinalnet1123 perl test/lab/mutate.pl. The first
# two run as unit tests; the last runs TestVerifyCatchesAFirewallThatDidntLoad on the VM (VM=, SSH=,
# SCP= as for run-net-tests.sh).
[
 { name => "a set read's failure is never checked against the table", file => "internal/recon/fw/fw.go", unit => "./internal/recon/fw",
   from => "\ttexts, err := s.readSets(ctx, static)\n\tif err != nil {\n\t\treturn s.goneOr(ctx, a, err)\n",
   to => "\ttexts, err := s.readSets(ctx, static)\n\tif err != nil {\n\t\treturn nil, err\n",
   test => 'TestATableThatGoesMidReadIsMissing' },
 { name => "a set read's failure always reads as the table gone", file => "internal/recon/fw/fw.go", unit => "./internal/recon/fw",
   from => "lerr == nil || !strings.Contains(lerr.Error(), \"No such file\")", to => "lerr == nil && lerr != nil",
   test => 'TestATableThatGoesMidReadIsMissing' },
 { name => "the lab: a set read's failure is never checked against the table", file => "internal/recon/fw/fw.go",
   from => "\ttexts, err := s.readSets(ctx, static)\n\tif err != nil {\n\t\treturn s.goneOr(ctx, a, err)\n",
   to => "\ttexts, err := s.readSets(ctx, static)\n\tif err != nil {\n\t\treturn nil, err\n",
   test => 'TestVerifyCatchesAFirewallThatDidntLoad$' },
]
