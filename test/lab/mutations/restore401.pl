# Break checks for the restore-from-plain-export notice (A-5690). Run with MUTATIONS=restore401 perl test/lab/mutate.pl
# All are unit tests, so no VM is needed. Each takes out one part of what an import says about a secret the box lacks,
# and the test beside it has to fail.
[
 { name => "the missing-secret notice leaves out what carries a value", file => "internal/commit/textio.go", unit => "./internal/commit",
   from => 'return "set it again, or restore from a file that carries it: /export show-secrets, /export json passphrase= or a backup with secrets"', to => 'return "set it again"',
   test => 'TestRestoreFromPlainExportSaysSecretsAreMissing' },
 { name => "the missing-secret notice names no row", file => "internal/commit/textio.go", unit => "./internal/commit",
   from => 'if n := r.Get(o.Key).Str(); o.Key != "" && n != "" {', to => 'if n := r.Get(o.Key).Str(); false && n != "" {',
   test => 'TestRestoreFromPlainExportSaysSecretsAreMissing' },
 { name => "the missing-secret notice is not raised", file => "internal/commit/textio.go", unit => "./internal/commit",
   from => "\t\t\tresult.Problems = append(result.Problems, p)\n\t\t}\n\t\ten := a.entry(\"config.import\")", to => "\t\t\t_ = p\n\t\t}\n\t\ten := a.entry(\"config.import\")",
   test => 'TestRestoreOfAnAddonLoginFromPlainExport' },
 { name => "the CLI's import prints no count of missing secrets", file => "internal/cli/rootcmds.go", unit => "./internal/cli",
   from => "\tif missing > 0 {\n\t\tfmt.Fprintf(c.errw, \"notice: %d secrets have no value", to => "\tif false {\n\t\tfmt.Fprintf(c.errw, \"notice: %d secrets have no value",
   test => 'TestImportOfAnotherBoxsPlainExportSaysSecretsAreMissing' },
 { name => "the CLI's import leaves out the field", file => "internal/cli/rootcmds.go", unit => "./internal/cli",
   from => '"notice: %s %s\n", strings.TrimSpace(p.Path+" "+p.Field), p.Message)', to => '"notice: %s %s\n", p.Path, p.Message)',
   test => 'TestImportOfAnotherBoxsPlainExportSaysSecretsAreMissing' },
]
