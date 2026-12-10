# Break checks for the update fixes. Run with
# MUTATIONS=p7update perl test/lab/mutate.pl. Every one runs as a unit test, so no VM is needed.
my $box = "internal/update/box";
[
 { name => "the probe never reads the pool's health", file => "$box/poolreading.go", unit => "./$box",
   from => 'health = strings.TrimSpace(out)', to => '_ = out',
   test => 'TestReadPoolFillsTheHealthThePoolCheckCompares' },
 { name => "a lost address does not stand for the new one", file => "internal/update/trial/checks.go", unit => "./internal/update/trial",
   from => 'o.proto == k.proto && o.port == k.port && o.zone == k.zone', to => 'o.proto == k.proto && o.port == k.port',
   test => 'TestListenersFollowAnAddressThatChanged' },
 { name => "the trial's entry is reused on another disk", file => "internal/update/efi/boot.go", unit => "./internal/update/efi",
   from => 'wrongDisk := partUUID != ""', to => 'wrongDisk := false && partUUID != ""',
   test => 'TestTrialEntryFollowsTheDiskTheMenuIsOn' },
 { name => "a retry leaves out the boot menu", file => "$box/updater.go", unit => "./$box",
   from => "\tif m.ZBMIncluded {\n\t\t// The release's boot menu is still staged", to => "\tif false {\n\t\t// The release's boot menu is still staged",
   test => 'TestRetryCarriesTheReleasesBootMenu' },
 { name => "the commit settles in one round", file => "$box/trialrun.go", unit => "./$box",
   from => 'const settleRounds = 5', to => 'const settleRounds = 1',
   test => 'TestTrialCommitsAfterTheChecksHoldForSeveralRounds' },
 { name => "a stale ESP mount is released under a held lock", file => "$box/kernel.go", unit => "./$box",
   from => 'unlock, err := lock()', to => 'unlock, err := func() (func(), error) { return func() {}, nil }()',
   test => 'TestStaleESPMountsAreLeftWhileTheLockIsHeld' },
 { name => "a failed zfs list reads as not there", file => "$box/updater.go", unit => "./$box",
   from => 'if lerr != nil {', to => 'if false && lerr != nil {',
   test => 'TestReportDoesNotCallAFailedListGone' },
];
