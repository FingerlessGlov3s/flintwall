# Break checks for secrets and users: /system/secret, /system/user/group, /system/user/api-token and
# /system/logging/audit (A-1488 to A-1496, A-1540 to A-1559). All of them run as unit tests, so no VM
# is needed:  MUTATIONS=secusers perl test/lab/mutate.pl
[
 # Step 1.
 { name => "a secret reference is taken from any field", file => "internal/commit/candidate.go", unit => "./internal/commit",
   from => 'if a.Via != "system" && !e.boundSecretRef(a, o, f.Name, s, view) {', to => 'if false {',
   test => 'TestSecretRefIsBoundToItsField' },
 { name => "the binding looks at the running config only", file => "internal/commit/secretbind.go", unit => "./internal/commit",
   from => "\trevs := e.commits.Revisions()\n", to => "\trevs := []int{}\n",
   test => 'TestSecretRefBindingKeepsUndoAndOwnCandidates' },
 { name => "the administrator set is a list of its own", file => "internal/commit/engine.go", unit => "./internal/commit",
   from => "for _, p := range auth.AllPerms {\n\t\tm[Perm(p)] = true\n\t}", to => "for _, p := range auth.AllPerms {\n\t\tif p != auth.PermAddon {\n\t\t\tm[Perm(p)] = true\n\t\t}\n\t}",
   test => 'TestAdministratorHoldsEveryAuthPermission' },
 { name => "full lacks the addon permission", file => "internal/auth/auth.go", unit => "./internal/commit",
   from => "PermUserAdmin, PermBackupSecrets, PermAddon, PermUpdate, PermDNSRaw}", to => "PermUserAdmin, PermBackupSecrets, PermUpdate, PermDNSRaw}",
   test => 'TestFullUserHoldsAddonAndReadDoesNot' },
 { name => "a failed integrity walk raises nothing", file => "internal/commit/boot.go", unit => "./internal/commit",
   from => "\t\te.raiseAlarm(\"integrity-unchecked\",", to => "\t\te.log.Info(\"integrity-unchecked\", \"detail\",",
   test => 'TestFailedIntegrityWalkIsAlarmed' },
 { name => "the key check tries one secret", file => "internal/store/secrets.go", unit => "./internal/store",
   from => "\tbad := 0\n\tfor ref := range s.refs {\n\t\tif _, err := s.get(ref); err != nil {\n\t\t\tbad++\n\t\t}\n\t}",
   to => "\tbad := 0\n\tfor ref := range s.refs {\n\t\tif _, err := s.get(ref); err != nil {\n\t\t\tbad++\n\t\t}\n\t\tbreak\n\t}",
   test => 'TestCheckKeyTriesEverySecret' },
 { name => "the secrets alarm names no referrer", file => "internal/commit/boot.go", unit => "./internal/commit",
   from => "\t\t\tby = \"used by \" + strings.Join(u, \", \")", to => "\t\t\tby = \"used\"",
   test => 'TestSecretsAlarmNamesTheUnreadableAndItsReferrer' },
 { name => "a peer is matched by name alone", file => "internal/commit/users.go", unit => "./internal/commit",
   from => "!ok || int(want) != uid {", to => "false && (!ok || int(want) != uid) {",
   test => 'TestPeerIsMatchedByUIDAndStrangersAreRefused' },
 { name => "a local stranger is served read", file => "internal/commit/users.go", unit => "./internal/commit",
   from => "\treturn e.refusedPeer(name, uid, \"the account is neither root nor a Flintwall user\")", to => "\treturn Actor{User: name, Via: \"api\", Perms: map[Perm]bool{PermRead: true}}",
   test => 'TestPeerIsMatchedByUIDAndStrangersAreRefused' },
 { name => "the socket answers a refused peer", file => "internal/api/api.go", unit => "./internal/api",
   from => "\t\tif a.Refused != \"\" {", to => "\t\tif false {",
   test => 'TestLocalStrangerIsRefusedOnTheSocket' },
 { name => "an exposed key raises no alarm", file => "internal/recon/masterkey/masterkey.go", unit => "./internal/recon/masterkey",
   from => "\tif len(st.Exposed) > 0 {", to => "\tif false {",
   test => 'TestExposedKeyFileAlarm' },
 # Step 2.
 { name => "a built-in name is a free group name", file => "internal/schema/system/group.go", unit => "./internal/commit",
   from => "if slices.Contains(BuiltinGroups, name) {", to => "if false && slices.Contains(BuiltinGroups, name) {", test => 'TestGroupValidation' },
 { name => "any prefix is a path", file => "internal/schema/system/group.go", unit => "./internal/commit",
   from => "if c.Registry != nil && !knownPrefix(c.Registry, r.Prefix) {", to => "if false {", test => 'TestGroupValidation' },
 { name => "a user's group needn't exist", file => "internal/schema/system/user.go", unit => "./internal/commit",
   from => "if _, ok := auth.Resolve(c.Config, g); !ok {", to => "if _, ok := auth.Resolve(c.Config, g); !ok && false {", test => 'TestUserGroupMustExist' },
 { name => "a group with members is removed", file => "internal/commit/candidate.go", unit => "./internal/commit",
   from => "			if err := groupHasMembers(view, row); err != nil {", to => "			if err := error(nil); err != nil {", test => 'TestUserGroupMustExist' },
 { name => "a group's channels are not read", file => "internal/auth/resolve.go", unit => "./internal/commit",
   from => "		g.Channels = append(g.Channels, it.Str())", to => "		_ = it", test => 'TestCustomGroupDecidesAccessAndLoginCache' },
 { name => "a group's permissions are not read", file => "internal/auth/resolve.go", unit => "./internal/commit",
   from => "		g.Perms[it.Str()] = true", to => "		_ = it", test => 'TestCustomGroupDecidesAccessAndLoginCache' },
 { name => "a group's totp-required is ignored", file => "internal/recon/accounts/accounts.go", unit => "./internal/commit",
   from => "r.Get(\"totp-required\").Bool() || g.TOTPRequired ||", to => "r.Get(\"totp-required\").Bool() ||", test => 'TestCustomGroupDecidesAccessAndLoginCache' },
 { name => "groups are not checked for escalation", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => "	problems = append(problems, e.escalationProblems(latest, p.target, req.Actor, keysOK)...)
", to => "", test => 'TestGroupEscalationIsRefused' },
 { name => "joining a bigger group is allowed", file => "internal/commit/groups.go", unit => "./internal/commit",
   from => "		if found && old.Get(\"group\") == u.Get(\"group\") {", to => "		if true || found && old.Get(\"group\") == u.Get(\"group\") {", test => 'TestGroupEscalationIsRefused' },
 { name => "a revoked sub-path still counts as held", file => "internal/auth/resolve.go", unit => "./internal/auth",
   from => "			if slices.Contains(hr.Verbs, \"!\"+v) {", to => "			if false && slices.Contains(hr.Verbs, \"!\"+v) {", test => 'TestCoversChecksRevocations' },
 { name => "check ignores the rules", file => "internal/commit/groups.go", unit => "./internal/commit",
   from => "		d := grp.Check(path, verb)", to => "		d := auth.Decision{Allowed: true}", test => 'TestGroupCheckAgreesWithRequests' },
 { name => "an unresolved group is a user with rules", file => "internal/commit/users.go", unit => "./internal/commit",
   from => "g, ok := auth.Resolve(cfg, a.Group)", to => "g, ok := auth.Builtin(\"full\")", test => 'TestCustomGroupDecidesAccessAndLoginCache' },
 # Step 3.
 { name => "a secret's name isn't resolved at apply", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => "	c = e.resolveSecretNames(c)
", to => "", test => 'TestNamedSecretResolvesAtApplyAndRollsBack' },
 { name => "usable-by is ignored", file => "internal/commit/namedsecret.go", unit => "./internal/commit",
   from => "	if !allowed {", to => "	if false && !allowed {", test => 'TestNamedSecretUsableBy' },
 { name => "the field's own check is skipped", file => "internal/commit/namedsecret.go", unit => "./internal/commit",
   from => "	if t.Check != nil {
		if err := t.Check(plain)", to => "	if false {
		if err := t.Check(plain)", test => 'TestNamedSecretChecksAndHashedFields' },
 { name => "a password takes a name", file => "internal/commit/namedsecret.go", unit => "./internal/commit",
   from => "	if t.Hash != nil {
		return secretCoded(\"E-SECRET-6\"", to => "	if false {
		return secretCoded(\"E-SECRET-6\"", test => 'TestNamedSecretChecksAndHashedFields' },
 { name => "a secret in use is removed", file => "internal/commit/namedsecret.go", unit => "./internal/commit",
   from => "	if users := view.NamedSecretUsers(reg, name); len(users) > 0 {", to => "	if users := view.NamedSecretUsers(reg, name); false && len(users) > 0 {", test => 'TestNamedSecretRemovalWhileReferenced' },
 { name => "an auto value isn't shown", file => "internal/commit/candidate.go", unit => "./internal/commit",
   from => "			if t.Reveal && rv != nil {", to => "			if false {", test => 'TestAutoSecretIsShownOnce' },
 { name => "the field's name leaks the value in an export", file => "internal/commit/textio.go", unit => "./internal/commit",
   from => "					if schema.ValidSecretName(v.Str()) {", to => "					if false {", test => 'TestNamedSecretValueIsOnlyInShowSecrets' },
 { name => "a read gives a name as a reference", file => "internal/commit/view.go", unit => "./internal/commit",
   from => "		return SecretInfo{IsSet: true, SecretName: n}", to => "		return SecretInfo{IsSet: true, Ref: v.Str()}", test => 'TestNamedSecretValueIsOnlyInShowSecrets' },
 { name => "the preview doesn't list affected fields", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => "	problems = append(problems, e.secretAffected(latest, p.target)...)
", to => "", test => 'TestNamedSecretResolvesAtApplyAndRollsBack' },
 # Step 4.
 { name => "a retired secret still authenticates", file => "internal/commit/token.go", unit => "./internal/commit",
   from => "	if why := e.secrets.RetiredReason(ref); why != \"\" {", to => "	if why := e.secrets.RetiredReason(ref); false && why != \"\" {", test => 'TestTokenRotateAndRevokeSurviveRollback' },
 { name => "revoke retires nothing", file => "internal/commit/token.go", unit => "./internal/commit",
   from => "if err := e.secrets.Retire(old, store.RetiredRevoked); err != nil {", to => "if err := error(nil); err != nil {", test => 'TestTokenRotateAndRevokeSurviveRollback' },
 { name => "a token works from any source", file => "internal/commit/token.go", unit => "./internal/commit",
   from => "	if !system.SourceMatchesWith(src, from, e.zoneResolver()) {", to => "	if false {", test => 'TestTokenRefusalsEachHaveTheirReason' },
 { name => "a link-local entry ignores its zone", file => "internal/schema/system/token.go", unit => "./internal/commit",
   from => "		if zone != \"\" && !(src.Is6()", to => "		if false && zone != \"\" && !(src.Is6()", test => 'TestTokenRefusalsEachHaveTheirReason' },
 { name => "an expired token works", file => "internal/commit/token.go", unit => "./internal/commit",
   from => "err != nil || !now.Before(t) {", to => "err != nil || (false && !now.Before(t)) {", test => 'TestTokenRefusalsEachHaveTheirReason' },
 { name => "a token's scope is not intersected", file => "internal/commit/token.go", unit => "./internal/commit",
   from => "|| !scope.CheckRules(path, verb).Allowed {", to => "|| false {", test => 'TestTokenRightsAreAnIntersection' },
 { name => "shell is allowed on a token", file => "internal/schema/system/token.go", unit => "./internal/commit",
   from => "			if p == auth.PermShell || p == auth.PermDNSRaw {", to => "			if false {", test => 'TestTokenValidation' },
 { name => "a token's scope may exceed its group", file => "internal/schema/system/token.go", unit => "./internal/commit",
   from => "			if ok && !g.Covers(r) {", to => "			if false && ok && !g.Covers(r) {", test => 'TestTokenValidation' },
 { name => "a source can guess for ever", file => "internal/commit/token.go", unit => "./internal/commit",
   from => "		if lo.Threshold > 0 && len(recent) >= lo.Threshold {", to => "		if false {", test => 'TestTokenLockoutPerSource' },
 { name => "a refused use doesn't wait", file => "internal/commit/token.go", unit => "./internal/commit",
   from => "	e.opts.Sleep(time.Second)
	l := e.tokens()", to => "	l := e.tokens()", test => 'TestTokenLockoutPerSource' },
 { name => "every refusal is audited", file => "internal/commit/token.go", unit => "./internal/commit",
   from => "ok && now.Sub(last) < time.Minute {", to => "ok && (false && now.Sub(last) < time.Minute) {", test => 'TestTokenRefusalsAreAuditedAndUseIsRecorded' },
 { name => "anyone may make another's token", file => "internal/commit/token.go", unit => "./internal/commit",
   from => "ok && u.Get(\"name\").Str() == a.User &&", to => "ok && (u.Get(\"name\").Str() == a.User || true) &&", test => 'TestTokenSelfService' },
 { name => "the expiry moves with an edit", file => "internal/commit/token.go", unit => "./internal/commit",
   from => "	if s, ok := out[\"expires\"].(string); ok && s != \"\" && s != \"unlimited\" {", to => "	if s, ok := out[\"expires\"].(string); ok && s != \"\" && s != \"unlimited\" && false {", test => 'TestTokenExpiryIsKeptAsADate' },
 { name => "an IPv4-mapped peer stays mapped", file => "internal/api/bearer.go", unit => "./internal/api",
   from => "	return ap.Addr().Unmap(), nil", to => "	return ap.Addr(), nil", test => 'TestPeerAddrForms' },
 { name => "a token in the query string is taken", file => "internal/api/bearer.go", unit => "./internal/api",
   from => "		if q.Has(\"access_token\") || q.Has(\"token\") || q.Has(\"api_key\") {", to => "		if false && (q.Has(\"access_token\") || q.Has(\"token\") || q.Has(\"api_key\")) {", test => 'TestBearerOnRealSockets' },
 { name => "a client's session header is honoured", file => "internal/api/bearer.go", unit => "./internal/api",
   from => "		r.Header.Del(HeaderSession)
", to => "", test => 'TestBearerOnRealSockets' },
 { name => "the retired set isn't sent to the peer", file => "internal/ha/replica/replica.go", unit => "./internal/ha/replica",
   from => "		return r.RetiredSet()", to => "		_ = r; return nil", test => 'TestRetiredSetTravelsAndMergesByUnion' },
 { name => "a damaged retired set lets secrets through", file => "internal/store/retired.go", unit => "./internal/store",
   from => "		return RetiredRevoked
", to => "		return \"\"
", test => 'TestRetiredSetPersistsAndFailsClosed' },
 # Step 5.
 { name => "the active file is never sealed", file => "internal/store/audit_seg.go", unit => "./internal/store",
   from => "	if fi.Size() < a.segSize {", to => "	if true || fi.Size() < a.segSize {", test => 'TestSegmentsRollAndTheChainHolds' },
 { name => "a cut with no prune record verifies", file => "internal/store/audit.go", unit => "./internal/store",
   from => "	if brk == nil && anchor.Seq > 1 && !pruneAgrees {", to => "	if false && brk == nil && anchor.Seq > 1 && !pruneAgrees {", test => 'TestUnrecordedCutIsABreak' },
 { name => "a prune record doesn't hold the range", file => "internal/store/audit_seg.go", unit => "./internal/store",
   from => "		Old: fmt.Sprintf(\"%d-%d\", first, last.Seq), New: last.Hash,", to => "		Old: \"\", New: \"\",", test => 'TestPruneByRetentionIsRecordedAndVerifies' },
 { name => "a prune forgets the anchor", file => "internal/store/audit_seg.go", unit => "./internal/store",
   from => "	a.anchor = an
", to => "", test => 'TestPruneByRetentionIsRecordedAndVerifies' },
 { name => "pruning takes the active file too", file => "internal/store/audit_seg.go", unit => "./internal/store",
   from => "	for k < len(metas) && maxSize > 0 && total > maxSize {", to => "	for k < len(metas)+1 && k < len(metas) && maxSize > 0 && total >= 0 {", test => 'TestPruneBySizeIsEarly' },
 { name => "a size prune isn't called early", file => "internal/store/audit_seg.go", unit => "./internal/store",
   from => "		early = early || !metas[k].pastExpiry", to => "", test => 'TestPruneBySizeIsEarly' },
 { name => "an interrupted prune isn't finished", file => "internal/store/audit_seg.go", unit => "./internal/store",
   from => "	for len(a.sealed) > 1 && a.sealed[1].first <= a.anchor.Seq {", to => "	for false {", test => 'TestInterruptedPruneFinishesAtOpen' },
 { name => "the path filter matches anywhere", file => "internal/store/audit.go", unit => "./internal/store",
   from => "!strings.HasPrefix(e.Path, f.Path)", to => "!strings.Contains(e.Path, f.Path)", test => 'TestReadFiltered' },
 { name => "an event filter matches part of a name", file => "internal/store/audit.go", unit => "./internal/store",
   from => "e.Event != f.Event && !strings.HasPrefix(e.Event, f.Event+\".\")", to => "!strings.HasPrefix(e.Event, f.Event)", test => 'TestReadFiltered' },
 { name => "print shows entries about unreadable paths", file => "internal/commit/auditlog.go", unit => "./internal/commit",
   from => "		return (keep == nil || keep(en)) && (en.Path == \"\" || a.CanRead(auditObjectPath(en.Path)))", to => "		return keep == nil || keep(en)", test => 'TestAuditPrintFilters' },
 { name => "a forced prune raises no alarm", file => "internal/commit/auditlog.go", unit => "./internal/commit",
   from => "	if res.Early {
		e.raiseAlarm(", to => "	if false {
		e.raiseAlarm(", test => 'TestAuditPruneEarlyRaisesAnAlarm' },
 # Step 6.
 { name => "forwarding sends the whole history", file => "internal/commit/forward.go", unit => "./internal/commit",
   from => "f.st = forwardState{Action: action, Seq: st.LastSeq}", to => "f.st = forwardState{Action: action, Seq: 0}", test => 'TestAuditForwardingSendsEachEntryOnceAndTheChainVerifies' },
 { name => "a failed send counts as sent", file => "internal/commit/forward.go", unit => "./internal/commit",
   from => "	if err := e.opts.ForwardAudit(ctx, action, batch); err != nil {", to => "	if err := e.opts.ForwardAudit(ctx, action, batch); false && err != nil {", test => 'TestAuditForwardingCatchesUpAfterAnOutage' },
 { name => "being behind raises nothing", file => "internal/commit/forward.go", unit => "./internal/commit",
   from => "	case lag > forwardBehindCount || age > forwardBehindAge:", to => "	case false:", test => 'TestAuditForwardingCatchesUpAfterAnOutage' },
 { name => "forwarding state isn't kept", file => "internal/commit/forward.go", unit => "./internal/commit",
   from => "	if err := e.stateDir.Save(forwardStateFile, f.st); err != nil {
		e.log.Error(\"audit forwarding state can't be saved\", \"error\", err)
	}
	e.noteForward(f, st, action)
	return len(batch)", to => "	e.noteForward(f, st, action)
	return len(batch)", test => 'TestAuditForwardingSendsEachEntryOnceAndTheChainVerifies' },
 { name => "a disk action can be the copy", file => "internal/schema/system/audit.go", unit => "./internal/commit",
   from => "			if a.Get(\"target\").Str() != \"remote\" {", to => "			if false {", test => 'TestAuditForwardActionRules' },
 { name => "a UDP copy draws no warning", file => "internal/schema/system/audit.go", unit => "./internal/commit",
   from => "p.IsZero() || p.Str() == \"udp\"", to => "false && (p.IsZero() || p.Str() == \"udp\")", test => 'TestAuditForwardActionRules' },
 # Steps 7 and 8.
 { name => "a rollback over credentials needs no word", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => "	if p.rollback && req.Actor.Via != \"system\" {", to => "	if false {", test => 'TestRollbackOverCredentialsNeedsAnAcknowledgement' },
 { name => "a user's removal isn't listed", file => "internal/commit/credentials.go", unit => "./internal/commit",
   from => "out = append(out, what(prev, was)+\" is removed\")", to => "", test => 'TestRollbackOverCredentialsNeedsAnAcknowledgement' },
 { name => "a key login is held to a password change", file => "internal/commit/passwords.go", unit => "./internal/commit",
   from => "method == login.MethodPublicKey {", to => "false && method == login.MethodPublicKey {", test => 'TestMustChangePassword' },
 { name => "a refused password ends the hold", file => "internal/commit/passwords.go", unit => "./internal/commit",
   from => "			en.Result = \"failed\"
			e.mustAudit(en)
			return nil, passwordPolicyError(err)", to => "			e.guardMu.Lock(); for _, s := range e.sessions { s.MustChange = false }; e.guardMu.Unlock()
			return nil, passwordPolicyError(err)", test => 'TestMustChangePassword' },
 { name => "expire-password needs no permission", file => "internal/commit/passwords.go", unit => "./internal/commit",
   from => "		if !a.Can(PermUserAdmin) {", to => "		if false {", test => 'TestMustChangePassword' },
 { name => "a held session may do anything", file => "internal/api/api.go", unit => "./internal/api",
   from => "s.e.MustChangePassword(a.Session) && !changePasswordAllowed(segs, r.Method) {", to => "false {", test => 'TestSessionHeldToAPasswordChange' },
 { name => "the audit log is replicated", file => "internal/schema/ha/scope.go", unit => "./internal/schema/ha",
   from => "\"/system/logging/audit\": Node,", to => "", test => 'TestEveryObjectReviewedForScope' },
 # Step 2 of the finish: web sessions and the bearer wiring.
 { name => "a web session has every right", file => "internal/commit/users.go", unit => "./internal/commit",
   from => "			return userActor(cfg, name, r)
		}
	}
	return Actor{User: name, Via: \"api\", Perms: map[Perm]bool{}, Allow: func(string, string) bool { return false }}", to => "			return Actor{User: name, Via: \"api\", Perms: AllPerms()}
		}
	}
	return Actor{User: name, Via: \"api\", Perms: map[Perm]bool{}, Allow: func(string, string) bool { return false }}", test => 'TestActorForSessionHasTheGroupsRights' },
 { name => "a name that is nobody's gets rights from a web session", file => "internal/commit/users.go", unit => "./internal/commit",
   from => "	return Actor{User: name, Via: \"api\", Perms: map[Perm]bool{}, Allow: func(string, string) bool { return false }}
}

// userActor", to => "	return Actor{User: name, Via: \"api\", Perms: AllPerms()}
}

// userActor", test => 'TestActorForSessionHasTheGroupsRights' },
 { name => "a disabled user's web session works", file => "internal/commit/users.go", unit => "./internal/commit",
   from => "	if r.Get(\"disabled\").Bool() {
		a.Allow = func(string, string) bool { return false }
		return a
	}
	g, ok := auth.Resolve(cfg, a.Group)", to => "	g, ok := auth.Resolve(cfg, a.Group)", test => 'TestActorForSessionHasTheGroupsRights' },
 # The lab tests on a net VM: these run test/net cases, so set VM=root@<address> (and SSH, SCP, DIR).
 { name => "the API takes no bearer tokens", file => "cmd/flintwalld/web.go",
   from => "		if e != nil {
			o.Bearer = func", to => "		if false {
			o.Bearer = func", test => 'TestAPITokensOverTheAPIService' },
 { name => "the API accepts any bearer token", file => "cmd/flintwalld/web.go",
   from => "return a, err == nil", to => "_ = err; return a, true", test => 'TestAPITokensOverTheAPIService' },
 { name => "audit entries are dropped on the way to logd", file => "cmd/flintwalld/main.go",
   from => "return c.Forward(ctx, action, out, false)", to => "_ = c; return nil", test => 'TestAuditForwardingOverBothFamilies' },
 { name => "forwarding stays one entry behind what it sent", file => "internal/commit/forward.go",
   from => "	f.st.Seq = batch[len(batch)-1].Seq
	if err := e.stateDir.Save", to => "	f.st.Seq = batch[len(batch)-1].Seq - 1
	if err := e.stateDir.Save", test => 'TestAuditForwardingOverBothFamilies' },
 { name => "a rotated token's secret is written to the audit log", file => "internal/commit/token.go",
   from => "		en.Result = \"success\"
		e.mustAudit(en)
		return map[string]any{\"token\": system.TokenString(", to => "		en.Result = \"success\"
		en.Detail += \" \" + string(secret)
		e.mustAudit(en)
		return map[string]any{\"token\": system.TokenString(", test => 'TestNoSecretValueOnAnySurface' },
];
