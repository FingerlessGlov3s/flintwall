# Break checks for owner decisions (A-2660, A-2661, A-2662): an encrypted root forces
# confirm=manual, the manual-confirm clock runs from the counted checks, and connection-log-drop-noise
# drops only denied records. The two net entries run on a lab VM:
#   MUTATIONS=owner1121b VM=root@<address> perl test/lab/mutate.pl
my $nft = "internal/compile/nft/compile.go";
my $run = "internal/update/box/trialrun.go";
my $upd = "internal/update/box/updater.go";
my $u = "./internal/update/box";
my $c = "./internal/compile/nft";
[
 # A-2662
 { name => "a pair that accepts by default loses its record when on the noise list", file => $nft, unit => $c,
   from => "case act == \"accept\" && c.connlog && !pi.stateless():", to => "case act == \"accept\" && c.connlog && !noise && !pi.stateless():",
   test => 'TestDropNoiseLeavesDefaultAcceptRecord' },
 { name => "an accepted rule loses its record when its pair is on the noise list", file => $nft, unit => $c,
   from => "(action == \"accept\" || c.denied && !noise)", to => "(action == \"accept\" && !noise || c.denied && !noise)",
   test => 'TestDropNoiseLeavesAcceptedRecords' },
 { name => "a denied rule is recorded on a pair in the noise list", file => $nft, unit => $c,
   from => "(action == \"accept\" || c.denied && !noise)", to => "(action == \"accept\" || c.denied && (!noise || true))",
   test => 'TestDropNoiseLeavesAcceptedRecords' },
 { name => "the default's denied record is written on a pair in the noise list", file => $nft, unit => $c,
   from => "case act != \"accept\" && c.connlog && c.denied && !noise && !pi.stateless():", to => "case act != \"accept\" && c.connlog && c.denied && (!noise || true) && !pi.stateless():",
   test => 'TestDropNoiseLeavesAcceptedRecords' },
 { name => "net: an accepted rule loses its record when its pair is on the noise list", file => $nft,
   from => "(action == \"accept\" || c.denied && !noise)", to => "(action == \"accept\" && !noise || c.denied && !noise)",
   test => 'TestLogConnectionTraced' },
 { name => "net: a denied rule is recorded on a pair in the noise list", file => $nft,
   from => "(action == \"accept\" || c.denied && !noise)", to => "(action == \"accept\" || c.denied && (!noise || true))",
   test => 'TestLogConnectionTraced' },
 # A-2661
 { name => "the manual-confirm clock starts only when every check passes, counted or not", file => $run, unit => $u,
   from => "if countedPass && passedAt.IsZero() {", to => "if allPass && passedAt.IsZero() {",
   test => 'TestManualConfirmClockRunsFromCountedChecks' },
 { name => "an uncounted check that fails resets the manual-confirm clock", file => $run, unit => $u,
   from => "if !countedPass {\n\t\t\tpassedAt = time.Time{}", to => "if !allPass {\n\t\t\tpassedAt = time.Time{}",
   test => 'TestManualConfirmClockRunsFromCountedChecks' },
 { name => "a counted check that fails again does not restart the clock", file => $run, unit => $u,
   from => "if !countedPass {\n\t\t\tpassedAt = time.Time{}", to => "if false {\n\t\t\tpassedAt = time.Time{}",
   test => 'TestManualConfirmClockRunsFromCountedChecks' },
 { name => "an uncounted failing check is taken as counted", file => $run, unit => $u,
   from => "if trial.Counts(r, s.Strictness) {", to => "if true {",
   test => 'TestManualConfirmClockRunsFromCountedChecks' },
 # A-2660
 { name => "an encrypted root does not force confirm=manual", file => $upd, unit => $u,
   from => "if u.encryptedRoot() && s.Confirm != \"manual\" {", to => "if false && u.encryptedRoot() && s.Confirm != \"manual\" {",
   test => 'TestEncryptedRootForcesManualConfirm' },
 { name => "an unencrypted root is taken as encrypted", file => $upd, unit => $u,
   from => "return err == nil && v != \"\" && v != \"off\" && v != \"-\"", to => "return err == nil && v != \"-\"",
   test => 'TestEncryptedRootForcesManualConfirm' },
 { name => "arming doesn't say the confirm was forced", file => $upd, unit => $u,
   from => "u.ArmNote = forced", to => "u.ArmNote = \"\"",
   test => 'TestEncryptedRootForcesManualConfirm' },
 { name => "the armed stage doesn't say the confirm was forced", file => $upd, unit => $u,
   from => "rec.Reached(trial.StageArmed, forced, u.Now())", to => "rec.Reached(trial.StageArmed, \"\", u.Now())",
   test => 'TestEncryptedRootForcesManualConfirm' },
 { name => "the history row for a forced confirm is dropped", file => $upd, unit => $u,
   from => "trial.PreflightRow{Name: \"confirm\"", to => "trial.PreflightRow{Name: \"x\"",
   test => 'TestEncryptedRootForcesManualConfirm' },
 { name => "a forced manual trial gets no timeout", file => $upd, unit => $u,
   from => "if s.ConfirmTimeout <= 0 {", to => "if false {",
   test => 'TestEncryptedRootForcesManualConfirm' },
]
