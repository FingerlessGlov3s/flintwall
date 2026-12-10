# Break checks for two permission fixes (A-3921, A-3922): the key export asking for
# backup-secrets for any passphrase given, and a browser terminal held to every rule of the web session it
# runs under. Run with MUTATIONS=r8perm1 perl test/lab/mutate.pl
# All of them run as unit tests, so no VM is needed. Each puts the old behaviour back, or takes a check out,
# and the test beside the rule has to fail.
my $c = "internal/commit";
my $u = "./internal/commit";
[
 { name => "a passphrase of no, off, 0 or false is read as not given", file => "$c/updateperm.go", unit => $u,
   from => "\t\t\treturn given && v != nil\n", to => "\t\t\t_ = given\n\t\t\treturn argAsked(v)\n",
   test => 'TestCertificateKeyExportPassphraseWordsNeedBackupSecrets' },
 { name => "a switch argument asks for its permission when merely given", file => "$c/updateperm.go", unit => $u,
   from => "\treturn argAsked(v)\n}", to => "\treturn given\n}",
   test => 'TestUpdateActionNeedsPermission' },
 { name => "a terminal is not a web session for any rule", file => "$c/terminal.go", unit => $u,
   from => "\treturn a.Via == \"web\" || (a.Session != \"\" && e.underWeb(a.Session))", to => "\treturn a.Via == \"web\"",
   test => 'TestTerminalHoldsWebShellRule|TestTerminalHoldsCurrentPasswordRule|TestTerminalHoldsWebServiceLockoutRule' },
 { name => "web-shell can be turned on from a terminal", file => "$c/shellperm.go", unit => $u,
   from => "if !e.webBound(a) && a.Token == \"\" {", to => "if a.Via != \"web\" && a.Token == \"\" {",
   test => 'TestTerminalHoldsWebShellRule' },
 { name => "a terminal adds a way to log in with no current password", file => "$c/groups.go", unit => $u,
   from => "return e.webBound(a) &&", to => "return a.Via == \"web\" &&",
   test => 'TestTerminalHoldsCurrentPasswordRule' },
 { name => "a terminal changes its own SSH keys with no current password", file => "$c/groups.go", unit => $u,
   from => "if !ownChecked(a) || !e.webBound(a) {", to => "if !ownChecked(a) || a.Via != \"web\" {",
   test => 'TestTerminalHoldsOwnKeyRemovalRule' },
 { name => "a terminal is given no lockout warning for the web service", file => "$c/lockout.go", unit => $u,
   from => "if ok && e.webBound(a) {", to => "if false {",
   test => 'TestTerminalHoldsWebServiceLockoutRule' },
 { name => "a terminal's change to the web service asks for no confirm", file => "$c/users.go", unit => $u,
   from => "e.sessionPathOf(a); ok && (s.Via", to => "sessionPath(a); ok && (s.Via",
   test => 'TestTerminalHoldsWebServiceConfirmRule' },
 { name => "a terminal's session has no local address", file => "$c/guard.go", unit => $u,
   from => "Local: p.Local, Auth: p.Auth, Key: p.Key, Parent: parent,", to => "Key: p.Key, Parent: parent,",
   test => 'TestTerminalHoldsWebServiceLockoutRule' },
 { name => "a web session is asked for sshd's login method by the lockout check", file => "$c/lockout.go", unit => $u,
   from => "if path != system.SSHServicePath {\n\t\treturn true, \"\"", to => "if false {\n\t\treturn true, \"\"",
   test => 'TestTerminalHoldsWebServiceLockoutRule' },
]
