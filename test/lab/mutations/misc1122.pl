# Break checks for misc-1122 (A-2850 to A-2852). Run with MUTATIONS=misc1122 perl test/lab/mutate.pl
# All of them run as unit tests, so no VM is needed. The netdev budget tests are Linux-only: their break checks
# were run by hand on a lab VM.
[
 { name => "a token may run set-password on its own user", file => "internal/commit/passwords.go", unit => "./internal/commit",
   from => 'if a.Token != "" && (own || !a.Can(PermUserAdmin)) {', to => 'if a.Token != "" && !own && !a.Can(PermUserAdmin) {',
   test => 'TestTokenWithUserAdminManagesUsers|TestTokenCannotChangeHowItsUserLogsIn' },
 { name => "a token without user-admin may run set-password on another user", file => "internal/commit/passwords.go", unit => "./internal/commit",
   from => 'if a.Token != "" && (own || !a.Can(PermUserAdmin)) {', to => 'if a.Token != "" && own {',
   test => 'TestTokenWithUserAdminManagesUsers' },
 { name => "a token with user-admin skips the escalation rule on set-password", file => "internal/commit/passwords.go", unit => "./internal/commit",
   from => "\t\t\tif err := e.refuseEscalation(a, cfg, row, en); err != nil {\n\t\t\t\treturn nil, err\n\t\t\t}\n\t\t\t// A web session that sets", to => "\t\t\t// A web session that sets",
   test => 'TestTokenWithUserAdminManagesUsers' },
 { name => "a token with user-admin skips the escalation rule on expire-password", file => "internal/commit/passwords.go", unit => "./internal/commit",
   from => "\t\t\treturn nil, refuse(ErrForbidden, \"E-PERM\", \"permission\", system.UserPath, \"expiring a password needs the user-admin permission\")\n\t\t}\n\t\tif err := e.refuseEscalation(a, cfg, row, en); err != nil {\n\t\t\treturn nil, err\n\t\t}\n", to => "\t\t\treturn nil, refuse(ErrForbidden, \"E-PERM\", \"permission\", system.UserPath, \"expiring a password needs the user-admin permission\")\n\t\t}\n",
   test => 'TestTokenWithUserAdminManagesUsers' },
 { name => "a view that is changing is not a conflict", file => "internal/commit/reconcile.go", unit => "./internal/commit",
   from => 'if errors.Is(err, recon.ErrViewChanging) {', to => 'if false && errors.Is(err, recon.ErrViewChanging) {',
   test => 'TestViewChangingIsAConflictTheCallerCanRetry' },
]
