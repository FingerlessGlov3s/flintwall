# Break checks for the login, shell, backup and logd lab tests of batch G: the shell command's audit
# path (T-SHELL-2), restore-personal (T-BACKUP-1) and the master key's refusal (T-SECRET-6).
#   MUTATIONS=loginshelllogd VM=root@<address> perl test/lab/mutate.pl
# The logd ones (T-LOGD-8, T-LOGD-9) need the built binary and are broken by hand: see the results file.
[
 { name => "a shell command runs with no start on the audit record", file => "internal/commit/shell.go", lab => "m6",
   from => "\tif err := e.auditShell(a, entry); err != nil {\n\t\treturn nil, refuse(ErrFailure, \"E-SHELL\", \"audit\", system.ShellPath, \"not run: the command",
   to => "\tif err := error(nil); err != nil {\n\t\treturn nil, refuse(ErrFailure, \"E-SHELL\", \"audit\", system.ShellPath, \"not run: the command",
   test => 'TestM6ShellAudit' },
 { name => "a command's output is not capped at 4 MiB", file => "internal/shell/shell.go", lab => "m6",
   from => "const OutputLimit = 4 << 20", to => "const OutputLimit = 64 << 20",
   test => 'TestM6ShellAudit' },
 { name => "a child holding the output ends the call at once", file => "internal/shell/shell.go", lab => "m6",
   from => "const waitDelay = 5 * time.Second", to => "const waitDelay = 100 * time.Millisecond",
   test => 'TestM6ShellAudit' },
 { name => "an unaudited shell raises no alarm", file => "internal/commit/unaudited.go", lab => "m6",
   from => "\te.raiseAlarm(unauditedAlarm, what)\n}", to => "\t_ = what\n}",
   test => 'TestM6ShellAudit' },
 { name => "the unaudited alarm is never cleared", file => "internal/commit/unaudited.go", lab => "m6",
   from => "\te.clearAlarm(unauditedAlarm)\n}\n\n// loadDeferred", to => "}\n\n// loadDeferred",
   test => 'TestM6ShellAudit' },
 { name => "restore-personal restores no preference", file => "internal/commit/backup.go", lab => "m6",
   from => "\t\t\t\t\tall[path][u] = vals", to => "\t\t\t\t\t_, _ = u, vals",
   test => 'TestM6RestorePersonal' },
 { name => "restore-personal gives a removed user's preferences to nobody but doesn't name them", file => "internal/commit/backup.go", lab => "m6",
   from => "\t\t\t\tif !users[u] {\n\t\t\t\t\tskipped = append(skipped, u)\n\t\t\t\t\tcontinue\n\t\t\t\t}\n\t\t\t\tif prefs[path] == nil {", to => "\t\t\t\tif !users[u] {\n\t\t\t\t\tcontinue\n\t\t\t\t}\n\t\t\t\tif prefs[path] == nil {",
   test => 'TestM6RestorePersonal' },
 { name => "the daemon looks at no secret store before it makes a key (both layers of the refusal gone)", file => "cmd/flintwalld/masterkey.go",
   from => "o := masterkey.Options{Dir: filepath.Dir(k.file), Stores: k.stores}", to => "o := masterkey.Options{Dir: filepath.Dir(k.file)}",
   test => 'TestMasterKeyMissingWithASecret' },
 { name => "a locked master key raises no secrets alarm", file => "internal/commit/boot.go",
   from => "\t\te.raiseAlarm(\"secrets\", detail)", to => "\t\t_ = detail",
   test => 'TestMasterKeyMissingWithASecret' },
  { name => "a removed user's preferences stay for the next user of the name", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => "	e.dropRemovedUsersPersonal(prev, target)
", to => "	_ = prev
",
   test => 'TestRemovedUsersPreferencesAreDropped' },
 { name => "a commit drops the preferences of users who stay", file => "internal/commit/preferences.go", unit => "./internal/commit",
   from => 'case !still:', to => 'case !still || nw == old:',
   test => 'TestRemovedUsersPreferencesAreDropped' },
];
