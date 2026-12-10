# Break checks for the fixes: a carried row's secrets, an addon's watchable state,
# a candidate across a schema move, what safe mode and a confirm owe, a job's key shown once, a restored
# backup's bytes, path-less events, the text import's header, and preferences across a rename.
# Run with MUTATIONS=r8core perl test/lab/mutate.pl. All run as unit tests, so no VM is needed.
[
 { name => "a carried row's secret references are not kept", file => "internal/schema/config.go", unit => "./internal/commit",
   from => "if s := v.Str(); ValidSecretRef(s) {", to => "if s := v.Str(); false && ValidSecretRef(s) {",
   test => 'TestCarriedRowKeepsItsSecrets' },
 { name => "an addon's state is not watchable", file => "internal/schema/system/addon.go", unit => "./internal/schema/system",
   from => 'schema.StatusField{Name: "state", Watchable: true,', to => 'schema.StatusField{Name: "state",',
   test => 'TestTriggerWatchesAnAddonsState' },
 { name => "the watchable list is not held", file => "internal/schema/system/addon.go", unit => "./internal/schema/all",
   from => 'schema.StatusField{Name: "state", Watchable: true,', to => 'schema.StatusField{Name: "state",',
   test => 'TestWatchableFieldsAreTheListedOnes' },
 { name => "a candidate of an older schema is not migrated", file => "internal/commit/candjournal.go", unit => "./internal/commit",
   from => "} else if from < schema.Version {
				if migrated, err = migrateStaged(rec.Changes, from, e.locateRow); err != nil {", to => "} else if false {
				if migrated, err = migrateStaged(rec.Changes, from, e.locateRow); err != nil {",
   test => 'TestCandidateCrossesASchemaMove' },
 { name => "an edit after the start is not migrated", file => "internal/commit/candjournal.go", unit => "./internal/commit",
   from => "				if from < schema.Version {
					if cfs, err = migrateStaged(cfs, from, e.locateRow); err != nil {", to => "				if false {
					if cfs, err = migrateStaged(cfs, from, e.locateRow); err != nil {",
   test => 'TestCandidateCrossesASchemaMove' },
 { name => "a journal that does not say its schema is read as this one's only", file => "internal/commit/candmigrate.go", unit => "./internal/commit",
   from => "for v := schema.Version; v >= 2; v-- {", to => "for v := schema.Version; v >= schema.Version; v-- {",
   test => 'TestCandidateCrossesASchemaMove' },
 { name => "a candidate of a newer schema is read", file => "internal/commit/candjournal.go", unit => "./internal/commit",
   from => "if from > schema.Version {", to => "if false && from > schema.Version {",
   test => 'TestCandidateCrossesASchemaMove' },
 { name => "an unset field keeps its old name across a move", file => "internal/schema/migrate_change.go", unit => "./internal/commit",
   from => "if r.Path == path && r.Field == name && r.Arg == \"\" && r.To != \"\" {", to => "if false {",
   test => 'TestCandidateCrossesASchemaMove' },
 { name => "a user's state follows a removal at once under safe mode", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => "if e.confirmPending() || e.safeModeHeld() {
		return
	}
	e.afterUsersSettled(prev, target, c)", to => "if e.confirmPending() {
		return
	}
	e.afterUsersSettled(prev, target, c)",
   test => 'TestUsersEnrolmentWaitsForSafeMode' },
 { name => "ended claims are pruned at once under safe mode", file => "internal/commit/managed.go", unit => "./internal/commit",
   from => "if e.confirmPending() || e.safeModeHeld() {", to => "if e.confirmPending() {",
   test => 'TestManagedValuesWaitForSafeMode' },
 { name => "leaving safe mode owes nothing", file => "internal/commit/guard.go", unit => "./internal/commit",
   from => "	e.Probe(\"safe-off:cleared\")
	e.settleOwed()", to => "	e.Probe(\"safe-off:cleared\")",
   test => 'TestUsersEnrolmentWaitsForSafeMode' },
 { name => "safe mode's steps are not done commit by commit", file => "internal/commit/settle.go", unit => "./internal/commit",
   from => "case settleSafe:", to => "case \"never\":",
   test => 'TestSafeModeDropsWhatAUserAddedAndRemovedLeft' },
 { name => "a confirm notes nothing before its guard is cleared", file => "internal/commit/guard.go", unit => "./internal/commit",
   from => "if err := e.noteSettle(settleNote{Kind: settleConfirm, Parent: g.Previous}); err != nil {", to => "if err := error(nil); err != nil {",
   test => 'TestWhatAConfirmOrSafeModeOwesIsDoneAfterACrash' },
 { name => "safe mode notes nothing before its guard is cleared", file => "internal/commit/guard.go", unit => "./internal/commit",
   from => "if err := e.noteSettle(settleNote{Kind: settleSafe, Parent: prev.Checkpoint}); err != nil {", to => "if err := error(nil); err != nil {",
   test => 'TestWhatAConfirmOrSafeModeOwesIsDoneAfterACrash' },
 { name => "boot does not do what a note says is owed", file => "internal/commit/boot.go", unit => "./internal/commit",
   from => "	if !found {
		e.settleOwed()
		return
	}", to => "	if !found {
		return
	}",
   test => 'TestWhatAConfirmOrSafeModeOwesIsDoneAfterACrash' },
 { name => "a job's key is in the list and the watch", file => "internal/commit/jobs.go", unit => "./internal/commit",
   from => 'if _, has := j.Result["revealed"]; has {', to => 'if _, has := j.Result["revealed"]; false && has {',
   test => 'TestRevealedIsGivenByTheFirstReadOnly' },
 { name => "a backup is held to a count again", file => "internal/commit/history.go", unit => "./internal/commit",
   from => "decodeTop, decodeCfg = schema.DecodeStoredObject, schema.DecodeConfig", to => "decodeTop, decodeCfg = schema.DecodeStrictObject, schema.DecodeConfigBody",
   test => 'TestARestoredBackupIsHeldToBytesNotACount' },
 { name => "a path-less event goes to every reader", file => "internal/commit/eventhub.go", unit => "./internal/commit",
   from => "		if !readsAll(a) {
			return false
		}", to => "",
   test => 'TestHubPathlessEventsNeedWhatTheyAreAbout' },
 { name => "a client's event goes to a reader barred from its paths", file => "internal/commit/eventhub.go", unit => "./internal/commit",
   from => "		for _, p := range needs {", to => "		for _, p := range needs[:0] {",
   test => 'TestHubPathlessEventsNeedWhatTheyAreAbout' },
 { name => "a commit's reason goes to every reader", file => "internal/commit/eventhub.go", unit => "./internal/commit",
   from => "return HubMessage{Type: \"commit\", Body: body, full: readsAll}, true
	case \"confirm\":", to => "return HubMessage{Type: \"commit\", Body: body}, true
	case \"confirm\":",
   test => 'TestHubPathlessEventsNeedWhatTheyAreAbout' },
 { name => "a text export of a newer version is read", file => "internal/commit/textio.go", unit => "./internal/commit",
   from => "case n > schema.Version:", to => "case false:",
   test => 'TestTextImportRefusesWhatItCannotReadByItsHeader' },
 { name => "a text export of version 1 is read", file => "internal/commit/textio.go", unit => "./internal/commit",
   from => "case n < 2:", to => "case false:",
   test => 'TestTextImportRefusesWhatItCannotReadByItsHeader' },
 { name => "a text export's header of version 0 is read", file => "internal/commit/textio.go", unit => "./internal/commit",
   from => "case err != nil || n < 1:", to => "case err != nil:",
   test => 'TestTextImportRefusesWhatItCannotReadByItsHeader' },
 { name => "preferences do not follow a rename", file => "internal/commit/preferences.go", unit => "./internal/commit",
   from => 'case nw != old && nw != "":', to => 'case false:',
   test => 'TestPreferencesFollowARename' },
 { name => "a removed user's preferences stay", file => "internal/commit/preferences.go", unit => "./internal/commit",
   from => "case !still:", to => "case !still && false:",
   test => 'TestPreferencesFollowARename' },
 { name => "the menu state leaves the preferences when it could not be moved", file => "internal/commit/uistate.go", unit => "./internal/commit",
   from => "			if err != nil {
				e.log.Error(\"moving a user's menu state to the web UI state\"", to => "			if false {
				e.log.Error(\"moving a user's menu state to the web UI state\"",
   test => 'TestMenuStateStaysWhenItCannotBeMoved' },
]
