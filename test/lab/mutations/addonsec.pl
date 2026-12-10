# Break checks for the addon boundary review's fixes (A-793 to A-800). Run with MUTATIONS=addonsec perl test/lab/mutate.pl. The unit ones need no VM;
# the last three run the network suite's lab tests, with VM= and JUMP= as mutate.pl says.
[
 # S-1, A-793
 { name => "an addon writes a reference to another secret", file => "internal/commit/candidate.go", unit => "./internal/commit",
   from => q~			if a.Owner != "" {
				// A managed writer~, to => q~			if false {
				// A managed writer~,
   test => 'TestAddonCantReadASecretByReference' },
 { name => "a reference not issued to the record is served", file => "internal/commit/addon.go", unit => "./internal/commit",
   from => q~r.Issued[field] != v.Str() || ~, to => q~~,
   test => 'TestAddonCantReadASecretByReference' },
 { name => "a plain value written isn't issued", file => "internal/commit/managed.go", unit => "./internal/commit",
   from => q~	rec.issue(entries)
	next := slices.Clone(records)~, to => q~	next := slices.Clone(records)~,
   test => 'TestAddonCantReadASecretByReference' },
 { name => "a frozen value is served", file => "internal/commit/addon.go", unit => "./internal/commit",
   from => q~	c := claimFor(claims, r.Owner, r.Path, r.ID, field)
	return c != nil && !c.Frozen~, to => q~	c := claimFor(claims, r.Owner, r.Path, r.ID, field)
	return c != nil~,
   test => 'TestAddonSecretNeedsItsClaim' },
 # S-2, A-794
 { name => "an addon reaches the box-wide routes", file => "internal/api/api.go", unit => "./internal/addon/apisock",
   from => q~if a.Owner != "" && !s.addonRoute(segs) {~, to => q~if false {~,
   test => 'TestAddonCantReachAnotherSecret' },
 { name => "export holds every object", file => "internal/commit/history.go", unit => "./internal/commit",
   from => q~		if !a.CanRead(path) {
			continue
		}
		raw, err~, to => q~		raw, err~,
   test => 'TestReadScopesHoldBeyondObjects' },
 { name => "a diff holds every path", file => "internal/commit/history.go", unit => "./internal/commit",
   from => q~if a.Allow == nil || d == nil {~, to => q~if true {~,
   test => 'TestReadScopesHoldBeyondObjects' },
 { name => "the audit log holds every path", file => "internal/commit/history.go", unit => "./internal/commit",
   from => q~out = slices.DeleteFunc(out, func(en store.AuditEntry) bool { return en.Path != "" && !a.CanRead(auditObjectPath(en.Path)) })~, to => q~~,
   test => 'TestReadScopesHoldBeyondObjects' },
 { name => "the audit log needs no path rule", file => "internal/commit/history.go", unit => "./internal/commit",
   from => q~a.requirePath(PermRead, auditPath)~, to => q~a.require(PermRead, auditPath)~,
   test => 'TestReadScopesHoldBeyondObjects' },
 { name => "an action ignores path rules", file => "internal/commit/reconcile.go", unit => "./internal/commit",
   from => q~if a.Allow != nil && !a.Allow(path, string(verb)) {~, to => q~if false {~,
   test => 'TestReadScopesHoldBeyondObjects' },
 { name => "a narrow actor takes a backup", file => "internal/commit/backup.go", unit => "./internal/commit",
   from => q~	if !e.readsAll(a) {
		// A backup~, to => q~	if false {
		// A backup~,
   test => 'TestReadScopesHoldBeyondObjects' },
 { name => "a narrow actor exports with secrets", file => "internal/commit/history.go", unit => "./internal/commit",
   from => q~		if !e.readsAll(a) {
			return nil, 0, nil, refuse(~, to => q~		if false {
			return nil, 0, nil, refuse(~,
   test => 'TestReadScopesHoldBeyondObjects' },
 # S-3, A-795
 { name => "a read prefix covering users passes", file => "internal/addon/manifest/manifest.go", unit => "./internal/addon/manifest",
   from => q~strings.HasPrefix(r, never) || under(never, r)~, to => q~strings.HasPrefix(r, never)~,
   test => 'TestManifestRefusals' },
 { name => "CanRead reads users under a wide prefix", file => "internal/addon/manifest/manifest.go", unit => "./internal/addon/manifest",
   from => q~		if strings.HasPrefix(path, never) {
			return false
		}~, to => q~		if strings.HasPrefix(path, never) && false {
			return false
		}~,
   test => 'TestReadScopesNeverCoverSecrets' },
 { name => "CanRead reads other addons under /addon", file => "internal/addon/manifest/manifest.go", unit => "./internal/addon/manifest",
   from => q~	if under(path, addonRoot[:len(addonRoot)-1]) {
		return false
	}~, to => q~~,
   test => 'TestReadScopesNeverCoverSecrets' },
 # S-4, A-800
 { name => "status kept for a row that doesn't exist", file => "internal/addon/apisock/apisock.go", unit => "./internal/addon/apisock",
   from => q~			if !ok {
				http.Error(w, "row-status: no row "~, to => q~			if !ok && false {
				http.Error(w, "row-status: no row "~,
   test => 'TestAddonSeesItsScopesOnly' },
 { name => "row status uncapped", file => "internal/addon/run/run.go", unit => "./internal/addon/run",
   from => q~!ok && len(p.rows) >= MaxRowStatus~, to => q~!ok && false~,
   test => 'TestRowStatusIsCapped' },
 { name => "secret reads unrated", file => "internal/addon/apisock/events.go", unit => "./internal/addon/apisock",
   from => q~	if !s.rate(sk, w, "secret") {
		return
	}~, to => q~~,
   test => 'TestAddonCallsAreRated' },
 { name => "log lines unrated", file => "internal/addon/apisock/apisock.go", unit => "./internal/addon/apisock",
   from => q~			if !s.rate(sk, w, "log") {
				return
			}~, to => q~~,
   test => 'TestAddonCallsAreRated' },
 { name => "an addon logs as the box's error", file => "internal/addon/apisock/apisock.go", unit => "./internal/addon/apisock",
   from => q~"error": slog.LevelWarn~, to => q~"error": slog.LevelError~,
   test => 'TestAddonCallsAreRated' },
 { name => "connections uncapped", file => "internal/addon/apisock/apisock.go", unit => "./internal/addon/apisock",
   from => q~slots: make(chan struct{}, maxConns)~, to => q~slots: nil~,
   test => 'TestAddonConnectionsAreCapped' },
 { name => "frames up to the library's 32 MiB", file => "internal/addon/apisock/events.go", unit => "./internal/addon/apisock",
   from => q~		ws.MaxPayloadBytes = maxFrame~, to => q~~,
   test => 'TestEventConnectionLimits' },
 { name => "a reply's problems uncapped", file => "internal/addon/apisock/events.go", unit => "./internal/addon/apisock",
   from => q~m.Problems[:min(len(m.Problems), maxProblems)]~, to => q~m.Problems~,
   test => 'TestEventConnectionLimits' },
 # S-6, A-797
 { name => "a new signer needs no approval", file => "internal/addon/host/host.go", unit => "./internal/addon/host",
   from => q~		pv.NeedsApproval = true
		pv.Warnings = append(pv.Warnings, "a change of signer~, to => q~		pv.Warnings = append(pv.Warnings, "a change of signer~,
   test => 'TestUpgradeBySomeoneElseNeedsApproval' },
 { name => "the approval binds only the list", file => "internal/addon/host/host.go", unit => "./internal/addon/host",
   from => q~Hash: approvalHash(p), Description:~, to => q~Hash: m.Capabilities.Hash(), Description:~,
   test => 'TestUpgradeBySomeoneElseNeedsApproval' },
 # S-7 and S-10, A-796
 { name => "a manifest holds an escape sequence", file => "internal/addon/manifest/manifest.go", unit => "./internal/addon/manifest",
   from => q~	if err := plainText(data); err != nil {
		return nil, err
	}~, to => q~~,
   test => 'TestManifestRefusals' },
 { name => "the CLI prints the box's text raw", file => "internal/cli/cli.go", unit => "./internal/cli",
   from => q~out: termsafe.Writer{W: o.Stdout}~, to => q~out: o.Stdout~,
   test => 'TestCLIOutputIsCleaned' },
 { name => "an escape passes the writer", file => "internal/termsafe/termsafe.go", unit => "./internal/termsafe",
   from => q~	case r < 0x20 || r == 0x7f~, to => q~	case r < 0x1b || r == 0x7f~,
   test => 'TestWriter' },
 { name => "inspect prints a package raw", file => "cmd/fw-addon/main.go", unit => "./cmd/fw-addon",
   from => q~	out = termsafe.Writer{W: out}~, to => q~	_ = termsafe.Writer{W: out}~,
   test => 'TestInspectEscapesControlCharacters' },
 # S-10, A-798
 { name => "the resolver's TCP port isn't a connect rule", file => "internal/addon/run/netinput.go", unit => "./internal/addon/run",
   from => q~	in.Outbound = append(in.Outbound, "tcp/53")~, to => q~~,
   test => 'TestNetInputReachesTheBoxResolverOverTCP' },
 # S-9, A-798
 { name => "seccomp lets any socket protocol through", file => "internal/addon/sandbox/seccomp.go", unit => "./internal/addon/sandbox",
   from => q~41: socketKind,~, to => q~41: socketFamily,~,
   test => 'TestSeccompArguments' },
 { name => "seccomp lets any ioctl through", file => "internal/addon/sandbox/seccomp.go", unit => "./internal/addon/sandbox",
   from => q~16: ioctlRequest,~, to => q~16: anyArgs,~,
   test => 'TestSeccompArguments' },
 { name => "seccomp lets TCP_ULP through", file => "internal/addon/sandbox/seccomp.go", unit => "./internal/addon/sandbox",
   from => q~	out := slices.Clone(AlwaysRefused)~, to => q~	var out []IfaceOption~,
   test => 'TestSeccompArguments' },
 # S-8, A-798
 { name => "the box's interfaces are readable through /sys", file => "internal/addon/sandbox/spec.go", unit => "./internal/addon/sandbox",
   from => q~,
		"/sys/class/net", "/sys/devices"}~, to => q~}~,
   test => 'TestSysNetIsMasked' },
 # S-5, A-799. A UDP bind taken for some other protocol, so it meets no port check: a mutation the
 # kernel's verifier still loads, as one leaving code unreachable it refuses.
 { name => "the bind hook allows any UDP port", file => "internal/addon/run/bindhook.go", unit => "./internal/addon/run",
   from => q~jeq(2, protoUDP, "udp")~, to => q~jeq(2, 99, "udp")~,
   test => 'TestBindHook' },
 # In the lab: the real kernel's answers.
 { name => "the bind hook allows any UDP port, in the kernel", file => "internal/addon/run/bindhook.go",
   from => q~jeq(2, protoUDP, "udp")~, to => q~jeq(2, 99, "udp")~,
   test => 'TestAddonBindHook' },
 { name => "the box's interfaces are readable through /sys, in the sandbox", file => "internal/addon/sandbox/spec.go",
   from => q~,
		"/sys/class/net", "/sys/devices"}~, to => q~}~,
   test => 'TestAddonSandboxSurface' },
 { name => "seccomp lets MPTCP through, in the sandbox", file => "internal/addon/sandbox/seccomp.go",
   from => q~41: socketKind,~, to => q~41: socketFamily,~,
   test => 'TestAddonSandboxSurface' },
 { name => "an addon reaches export, on its socket", file => "internal/api/api.go",
   from => q~if a.Owner != "" && !s.addonRoute(segs) {~, to => q~if false {~,
   test => 'TestAddonSecretsAndScopes' },
]
