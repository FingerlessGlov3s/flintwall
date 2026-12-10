# Break checks for the update fixes. Run with
# MUTATIONS=p5update perl test/lab/mutate.pl. Every one runs as a unit test, so no VM is needed.
my $u = "internal/update/box/updater.go";
my $act = "internal/recon/update/actions.go";
my $pair = "internal/recon/update/pair.go";
[
 # A cancel gives a kept version back and never discards it.
 { name => "a cancel discards an activated version", file => $u, unit => "./internal/update/box",
   from => 'func (p *Prepared) reused() bool { return p.Reused || p.How == "activate" || p.How == "retry" }',
   to => 'func (p *Prepared) reused() bool { return false }',
   test => 'TestCancelOfAnActivationKeepsTheVersion|TestCancelAfterAFailedArmKeepsTheVersion|TestCancelOfARetryKeepsTheFailedVersion' },
 { name => "Discard destroys a booted version", file => "internal/update/bootenv/bootenv.go", unit => "./internal/update/box",
   from => 'case Preparing, Prepared, Pending:', to => 'case Preparing, Prepared, Pending, Committed, "":',
   test => 'TestDiscardRefusesAKeptVersion' },
 { name => "a name with an orphan config is taken again", file => "internal/update/bootenv/bootenv.go", unit => "./internal/update/box",
   from => 'taken := append(slices.Clone(names), m.configNames()...)', to => 'taken := slices.Clone(names)',
   test => 'TestNextBootEnvironmentNameSkipsAnOrphanConfig' },
 # A commit cut short is finished by the next boot's report.
 { name => "a cut commit is never finished", file => $u, unit => "./internal/update/box",
   from => 'if def, err := u.ZFS.Bootfs(); err != nil || def != running {', to => 'if true {',
   test => 'TestBootReportFinishesACommitCutShort' },
 { name => "a trial in progress is taken for a cut commit", file => $u, unit => "./internal/update/box",
   from => 'if def, err := u.ZFS.Bootfs(); err != nil || def != running {', to => 'if def, err := u.ZFS.Bootfs(); err != nil && def != running {',
   test => 'TestBootReportLeavesARunningTrialAlone' },
 # Management on the address it has now.
 { name => "a lost management address counts against the new version", file => "internal/update/trial/checks.go", unit => "./internal/update/trial",
   from => 'if err != nil || ap.Addr().IsUnspecified() || r.Present == nil || r.Present[ap.Addr().String()] {', to => 'if err != nil || true {',
   test => 'TestManagementOnAChangedAddress' },
 { name => "an address the box still has may change", file => "internal/update/trial/checks.go", unit => "./internal/update/trial",
   from => '|| r.Present == nil || r.Present[ap.Addr().String()] {', to => '|| r.Present == nil {',
   test => 'TestManagementOnAChangedAddress' },
 { name => "the other family stands in for management", file => "internal/update/trial/checks.go", unit => "./internal/update/trial",
   from => 'kp.Addr().Is6() == ap.Addr().Is6() && r.Answers[k]', to => 'r.Answers[k]',
   test => 'TestManagementOnAChangedAddress' },
 # The cancel takes down what a killed install left.
 { name => "a cancel leaves a half-made boot environment", file => $u, unit => "./internal/update/box",
   from => 'if gone, err := u.bem().CleanInterrupted(); err != nil {', to => 'if gone, err := []string(nil), error(nil); err != nil {',
   test => 'TestCancelAfterAKilledInstallTakesTheMountsDown' },
 { name => "the mounts under the run directory are not listed", file => "internal/update/box/kernel.go", unit => "./internal/update/box",
   from => 'if f[1] == d || strings.HasPrefix(f[1], d+"/") {', to => 'if f[1] == d {',
   test => 'TestMountsUnderListsTheDeepestFirst' },
 # The entry is in the record before BootNext is set.
 { name => "BootNext is set before the record has the entry", file => $u, unit => "./internal/update/box",
   from => 'entry, err := efi.TrialEntryOn(u.FW, esps[0].Disk, esps[0].Part, esps[0].PartUUID)', to => 'entry, err := efi.ArmTrial(u.FW, esps[0].Disk, esps[0].Part)',
   test => 'TestRecordNamesTheEntryBeforeBootNextIsSet' },
 # The pair driver's version before the first status read.
 { name => "the pair driver answers with nothing before a status read", file => $pair, unit => "./internal/recon/update",
   from => 'if v := d.s.runningVersion(); v != "" {', to => 'if v := d.s.runningVersion(); true {',
   test => 'TestPairDriverVersionReadsStatusItself' },
 # Offers of an expired index.
 { name => "offers outlive their index", file => "internal/recon/update/download.go", unit => "./internal/recon/update",
   from => 'if b.Index != nil && !b.Index.Expires.IsZero() && !s.o.Now().Before(b.Index.Expires) {', to => 'if false {',
   test => 'TestKeptOffersOfAnExpiredIndexAreNotInstalledFrom' },
 { name => "update-pair does not ask whether the offers may be used", file => $pair, unit => "./internal/recon/update",
   from => 'if err := d.s.offersUsable(b); err != nil {', to => 'if err := error(nil); err != nil {',
   test => 'TestKeptOffersOfAnExpiredIndexAreNotInstalledFrom' },
 # Verify.
 { name => "a second verify of the running version runs", file => $act, unit => "./internal/recon/update",
   from => 'if !s.verifyRoot.CompareAndSwap(false, true) {', to => 'if false {',
   test => 'TestVerifyOfTheRunningVersionTakesOneSlot' },
 { name => "a second verify of a file runs", file => $act, unit => "./internal/recon/update",
   from => 'if !s.verifyFile.CompareAndSwap(false, true) {', to => 'if false {',
   test => 'TestVerifyTakesOneSlotAndOutlivesTheRequest' },
 { name => "verify ends with the request", file => $act, unit => "./internal/recon/update",
   from => 'ctx = context.WithoutCancel(ctx)', to => '_ = context.WithoutCancel(ctx)',
   test => 'TestVerifyTakesOneSlotAndOutlivesTheRequest' },
 # Alarms.
 { name => "a commit that could not finish raises nothing", file => "internal/update/box/trialrun.go", unit => "./internal/update/box",
   from => 'if all != nil {', to => 'if false {',
   test => 'TestACommitThatCouldNotFinishRaisesAnAlarm' },
 { name => "an unreadable key chain raises nothing", file => "internal/update/box/status.go", unit => "./internal/update/box",
   from => "\tcase err != nil:\n\t\t_ = u.P.RaiseUnchanged(Alarm{Kind: \"update-key-chain\", Severity: \"error\"", to => "\tcase false:\n\t\t_ = u.P.RaiseUnchanged(Alarm{Kind: \"update-key-chain\", Severity: \"error\"",
   test => 'TestKeyChainAlarmFollowsTheChain' },
 # An offline disk's ESP.
 { name => "an ESP on an offline disk is written", file => $u, unit => "./internal/update/box",
   from => 'if e.Offline != "" {', to => 'if false {',
   test => 'TestAnOfflineDisksESPIsLeftOut' },
 # The self-test and a pending confirm.
 { name => "the self-test reboots over a pending confirm", file => "internal/update/box/selftestrun.go", unit => "./internal/update/box",
   from => 'case cs.Confirm != nil:', to => 'case false && cs.Confirm != nil:',
   test => 'TestSelfTestRefusesWithAConfirmPending' },
 # Update-pair with a peer already on the release.
 { name => "update-pair goes on with a peer on another release", file => $pair, unit => "./internal/recon/update",
   from => 'if mine := b.Version; mine != "" && peerVer != "" && peerVer != mine {',
   to => 'if mine := b.Version; mine != "" && peerVer != "" && peerVer != mine && false {',
   test => 'TestUpdatePairWithAPeerAlreadyOnTheRelease' },
 { name => "a peer already on the release ends the install step", file => $pair, unit => "./internal/recon/update",
   from => '(v == img.Version && !already)', to => '(v == img.Version || already && false)',
   test => 'TestUpdatePairWithAPeerAlreadyOnTheRelease' },
 # A bad source's bytes do not defeat an honest one.
 { name => "a download resumed from wrong bytes is not asked again", file => "internal/update/fetch/download.go", unit => "./internal/update/fetch",
   from => 'if inherited {', to => 'if inherited && false {',
   test => 'TestDownloadAHonestSourceAfterABadOneThatDropped|TestDownloadPartialWithWrongBytesIsRefused' },
]
