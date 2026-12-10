# Break checks for container volumes in backups (BACKUP-CT-1, A-1880), the empty candidate (A-1883), a
# source's NTS trusted-certs as a reload, and SNMP's four core-status programs. Run with
# MUTATIONS=backupct perl test/lab/mutate.pl. The unit ones need no VM; the two with no unit key run the
# network tests (TestContainerBackupDatasets on a container box, TestSNMPOptions on an SNMP box).
my $ds = "internal/backup/dataset/dataset.go";
my $r = "internal/recon/backup/backup.go";
my $c = "internal/commit/backup.go";
[
 # What goes into a backup.
 { name => "a backup after a commit holds the volumes", file => $r, unit => "./internal/recon/backup",
   from => 'if !want || len(ids) == 0 {', to => 'if len(ids) == 0 {',
   test => 'TestARunHoldsTheChosenVolumesAndACommitBackupDoesNot' },
 { name => "a volume with no snapshot is left out of the backup", file => $ds, unit => "./internal/backup/dataset",
   from => 'if in.Err != "" {
			return nil, infos,', to => 'if false {
			return nil, infos,',
   test => 'TestPlanRefusesWhatCannotGoIn' },
 { name => "a failed volume does not fail the run", file => $r, unit => "./internal/recon/backup",
   from => 'imgs, est, err := s.volumePlan(ctx, e, row, withData)
	if err != nil {', to => 'imgs, est, err := s.volumePlan(ctx, e, row, withData)
	if false {',
   test => 'TestABackupThatCannotHoldAChosenVolumeFailsAndSaysWhy' },
 { name => "a box that cannot read volumes skips them", file => $r, unit => "./internal/recon/backup",
   from => 'if s.o.Datasets == nil {
		return nil, 0, recon.Unavailable("E-BACKUP-9", "backup-datasets names', to => 'if s.o.Datasets == nil {
		return nil, 0, nil
	}
	if false {
		return nil, 0, errors.New("backup-datasets names',
   test => 'TestABackupThatCannotHoldAChosenVolumeFailsAndSaysWhy' },
 { name => "a backup with volumes needs no backup-secrets", file => $c, unit => "./internal/commit",
   from => 'if withSecrets || len(datasets) > 0 {', to => 'if withSecrets {',
   test => 'TestBackupVolumesNeedBackupSecretsAndAreAudited' },
 { name => "a file with volumes is sealed whole", file => "internal/backup/backup.go", unit => "./internal/backup",
   from => 'if len(p.Datasets) > 0 {
		return nil, errors.New("a backup with container volumes is a streamed file")', to => 'if false {
		return nil, errors.New("a backup with container volumes is a streamed file")',
   test => 'TestSealIsForFilesWithoutVolumes' },
 { name => "the status lists no sizes", file => $r, unit => "./internal/recon/backup",
   from => 'out = append(out, in.Line())', to => '_ = in.Line()',
   test => 'TestStatusShowsTheSizesBeforeABackupIsMade' },
 { name => "backup-datasets accepts a tmpfs mount", file => "internal/schema/system/backup.go", unit => "./internal/schema/system",
   from => 'm.Get("type").Str() == "tmpfs"', to => 'm.Get("type").Str() == "nothing"',
   test => 'TestBackupDatasetsNeedsDatasetMounts' },
 # What a restore does.
 { name => "a restore starts a container it did not stop", file => $ds, unit => "./internal/backup/dataset",
   from => 'if was && h.Start != nil {
			if err := h.Start', to => 'if h.Start != nil {
			if err := h.Start',
   test => 'TestRestoreStartsOnlyWhatItStopped' },
 { name => "a restore leaves the container running", file => $ds, unit => "./internal/backup/dataset",
   from => 'if h.Stop != nil {
			var err error', to => 'if false {
			var err error',
   test => 'TestRestoreReceivesFirstAndStopsOnlyForTheSwap' },
 { name => "a restore does not check first", file => $ds, unit => "./internal/backup/dataset",
   from => 'if len(problems) > 0 {
		return map[string]any{"restored"', to => 'if false {
		return map[string]any{"restored"',
   test => 'TestRestoreChecksEverythingBeforeReadingAnything' },
 { name => "the volume's own settings are not carried over", file => $ds, unit => "./internal/backup/dataset",
   from => 'if len(props) > 0 {', to => 'if false {',
   test => 'TestRestoreReplacesTheVolumeAndKeepsItsSettings' },
 { name => "a failed settings step is not undone", file => $ds, unit => "./internal/backup/dataset",
   from => 'h.Zfs(ctx, nil, "rename", prev, v.Dataset)', to => '_ = prev',
   test => 'TestRestoreThatFailsLeavesTheVolumeAsItWas' },
 { name => "a container that would not stop is restored under", file => $ds, unit => "./internal/backup/dataset",
   from => 'continue
			}
		}
		for _, j := range byCT[name] {', to => '
			}
		}
		for _, j := range byCT[name] {',
   test => 'TestRestoreWhenStopFails' },
 { name => "a backup with no volumes is reported restored", file => $c, unit => "./internal/commit",
   from => 'if len(p.Datasets) == 0 {', to => 'if false {',
   test => 'TestBackupVolumesNeedBackupSecretsAndAreAudited' },
 # The lab: a real volume, written, backed up, changed and restored.
 { name => "the stream sent is not the snapshot's", file => $ds,
   from => 'if err := h.ZfsOut(ctx, w, "send", img.Snapshot); err != nil {', to => 'if err := h.ZfsOut(ctx, w, "send", "-nP", img.Snapshot); err != nil {',
   test => 'TestContainerBackupDatasets' },
 { name => "a restored volume loses its quota and mount point (network)", file => $ds,
   from => 'if len(props) > 0 {', to => 'if false {',
   test => 'TestContainerBackupDatasets' },
 # DESC-3: an empty candidate makes a new one.
 { name => "an empty candidate is left empty", file => "internal/commit/reconcile.go", unit => "./internal/commit",
   from => 'strings.TrimSpace(id) == "" {', to => 'strings.TrimSpace(id) == "x" {',
   test => 'TestEmptyCandidateMakesANewOne' },
 { name => "a failed action keeps the candidate it made", file => "internal/commit/reconcile.go", unit => "./internal/commit",
   from => 'if newCand != "" {
			_ = e.Discard(a, newCand)', to => 'if false {
			_ = e.Discard(a, newCand)',
   test => 'TestEmptyCandidateMakesANewOne' },
 # DESC-4: a source's NTS trusted-certs is a reload.
 { name => "a source's set change restarts chronyd", file => "internal/recon/chrony/chrony.go", unit => "./internal/recon/chrony",
   from => 'if name != "set0.pem" {
			if had, ok', to => 'if false {
			if had, ok',
   test => 'TestSourceTrustedCertsIsAReload' },
 { name => "the config names the hash of a source's set", file => "internal/recon/chrony/chrony.go", unit => "./internal/recon/chrony",
   from => 'if set == 0 {
				w("# %s %s", name, hashText(text))', to => 'if true {
				w("# %s %s", name, hashText(text))',
   test => 'TestSourceTrustedCertsIsAReload' },
 { name => "the sources are not taken away before they are put back", file => "internal/recon/chrony/chrony.go", unit => "./internal/recon/chrony",
   from => 'if !strings.Contains(l, " certset ") {', to => 'if true {',
   test => 'TestSourceTrustedCertsIsAReload' },
 { name => "the saved cookies of a source taken away are kept", file => "internal/recon/chrony/chrony.go", unit => "./internal/recon/chrony",
   from => 'if text == without.String() {
					old, _', to => 'if false {
					old, _',
   test => 'TestSourceTrustedCertsIsAReload' },
 { name => "a source's set change restarts chronyd (network)", file => "internal/recon/chrony/chrony.go",
   from => 'if set == 0 {
				w("# %s %s", name, hashText(text))', to => 'if true {
				w("# %s %s", name, hashText(text))',
   test => 'TestNTSSourceTrustedCertsReloads/IPv6' },
 { name => "a changed set is not applied", file => "internal/recon/chrony/chrony.go",
   from => 'if had, ok := a.Bundles[name]; !ok || had != text {', to => 'if had, ok := a.Bundles[name]; !ok || (had != text && false) {',
   test => 'TestNTSSourceTrustedCertsReloads/IPv6' },
 { name => "the saved cookies of a source taken away are kept (network)", file => "internal/recon/chrony/chrony.go",
   from => 'if text == without.String() {
					old, _', to => 'if false {
					old, _',
   test => 'TestNTSSourceTrustedCertsReloads/IPv6' },
 # SNMP-EXTEND-1: the four programs read the core's statuses.
 { name => "a stale value is still served", file => "internal/recon/snmpd/feed.go", unit => "./internal/recon/snmpd",
   from => 'FeedStale    = 60 // seconds', to => 'FeedStale    = 6000000 // seconds',
   test => 'TestFedProgramsServeTheCoresStatus' },
 { name => "values are written with no program configured", file => "internal/recon/snmpd/feed.go", unit => "./internal/recon/snmpd",
   from => 'if !s.wantsFeeds(want) {', to => 'if false {',
   test => 'TestFedProgramsServeTheCoresStatus' },
 { name => "the alarm count is the wrong way round", file => "internal/recon/snmpd/feed.go",
   from => 'val["alarms"] = fmt.Sprintf("%d %d", r, a)', to => 'val["alarms"] = fmt.Sprintf("%d %d", a, r)',
   test => 'TestSNMPOptions' },
 { name => "the HA role is the peer's", file => "cmd/flintwalld/snmpfeeds.go",
   from => 'field(ha.StatusPath, "role")', to => 'field(ha.StatusPath, "peer-role")',
   test => 'TestSNMPOptions' },
]
