# Break checks for the three faults the OS confirmation found: a view action declared as needing a row, the
# first config's settings row in the old type, and the CLI hiding the product codes of refusals.
# Run with MUTATIONS=fixosfaults perl test/lab/mutate.pl. All Go, run here as unit tests.
[
 { name => "connection-log stats is declared to need a row", file => "internal/schema/firewall/firewall.go", unit => "./internal/schema/all",
   from => '{Name: "stats", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject', to => '{Name: "stats", Needs: "read", ReadOnly: true, Scope: schema.ScopeRow',
   test => 'TestViewActionsDeclareTheirScope' },
 { name => "connection kill-all is declared to need a row", file => "internal/schema/firewall/firewall.go", unit => "./internal/schema/all",
   from => '{Name: "kill-all", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject', to => '{Name: "kill-all", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow',
   test => 'TestConnectionActionsTakeNoRow' },
 { name => "the first config writes the module lock as a string", file => "image/fwplatform/firstconfig.go", unit => "./image/fwplatform",
   from => 'f["module-lock"] = false', to => 'f["module-lock"] = "no"',
   test => 'TestEveryAnswerKeyMakesAFirstConfigTheSchemaTakes' },
 { name => "the CLI leaves the code off a typed refusal", file => "internal/cli/client.go", unit => "./internal/cli",
   from => 'if code == "" || strings.Contains(message, code) {', to => 'if true {',
   test => 'TestCLIShowsTheProductCodeOfARefusal' },
 { name => "a failed job leaves its code off", file => "internal/cli/jobs.go", unit => "./internal/cli",
   from => 'msg = problemLine(j.Problems[0].Code, "", j.Problems[0].Message)', to => 'msg = j.Problems[0].Message',
   test => 'TestCLIShowsTheProductCodeOfAFailedJob' },
]
