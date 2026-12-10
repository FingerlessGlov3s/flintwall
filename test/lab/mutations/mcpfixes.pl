# Break checks for the real-box MCP fixes: clear-lockouts reaching the token sources, the REST 401 challenge, the
# rate-limited audit for each source of a token, one connection count per service across its sockets, the
# shared-port limits warning and a token's own rate-limit. Run with MUTATIONS=mcpfixes perl test/lab/mutate.pl
[
 { name => "clear-lockouts leaves the token sources locked", file => "internal/commit/token.go", unit => "./internal/commit",
   from => '	l.locked = map[string]time.Time{}
	l.failures = map[string][]time.Time{}', to => '	_ = now',
   test => 'TestClearLockoutsLiftsTokenSources' },
 { name => "clear-lockouts counts no token source", file => "internal/commit/token.go", unit => "./internal/commit",
   from => '	out["cleared-token-sources"] = sources', to => '	out["cleared-token-sources"] = 0',
   test => 'TestClearLockoutsLiftsTokenSources' },
 { name => "clear-lockouts is not run after the action", file => "internal/commit/reconcile.go", unit => "./internal/commit",
   from => '	if err == nil && path == system.UserSettingsPath && name == "clear-lockouts" {', to => '	if false && err == nil && path == system.UserSettingsPath && name == "clear-lockouts" {',
   test => 'TestClearLockoutsLiftsTokenSources' },
 { name => "a 401 carries no challenge", file => "internal/api/errors.go", unit => "./internal/api",
   from => '	if status == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") == "" {', to => '	if false && status == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") == "" {',
   test => 'TestWebSocketMCPMount' },
 { name => "one rate-limited mark for the token, not each source", file => "internal/commit/tokenrate.go", unit => "./internal/commit",
   from => '	key := auditSourceKey(a.Source, e.tokenLockout(cfgOf(e)).IPv6Prefix)', to => '	key := "token"',
   test => 'TestTokenRequestRate' },
 { name => "a service's sockets each count their own connections", file => "internal/web/run.go", unit => "./internal/web",
   from => '		if tables[svc] == nil {', to => '		if true {',
   test => 'TestRunCountsAServiceAcrossItsSockets' },
 { name => "differing limits on a shared port are not warned", file => "internal/schema/system/web.go", unit => "./internal/schema/system",
   from => 'if len(diffs) > 0 {', to => 'if false && len(diffs) > 0 {',
   test => 'TestWebCodes' },
 { name => "a token's own rate-limit is ignored", file => "internal/commit/tokenrate.go", unit => "./internal/commit",
   from => '		if v := row.Get("rate-limit"); !v.IsZero() {', to => '		if v := row.Get("rate-limit"); false && !v.IsZero() {',
   test => 'TestTokenOwnRateLimitOverridesTheService' },
 { name => "none is a rate of none", file => "internal/commit/tokenrate.go", unit => "./internal/commit",
   from => '				rate = 0
', to => '				rate = 1
',
   test => 'TestTokenOwnRateLimitOverridesTheService' },
 { name => "the web filter lets any netlink protocol through", file => "internal/addon/sandbox/seccomp.go", unit => "./internal/addon/sandbox",
   from => '		a.ld(offArg0 + 8)
		a.and(^uint32(sockFlags))
		if pr.NetlinkRawOnly {
			a.jeq(sockRaw, "proto0", "deny")', to => '		a.ld(offArg0 + 8)
		a.and(^uint32(sockFlags))
		if pr.NetlinkRawOnly {
			a.jeq(sockRaw, "allow", "deny")',
   test => 'TestWebProfileAllowsOnlyARawRouteNetlinkSocket' },
 { name => "the web filter lets datagram netlink through", file => "internal/addon/sandbox/seccomp.go", unit => "./internal/addon/sandbox",
   from => 'if pr.NetlinkRawOnly {', to => 'if false {',
   test => 'TestWebProfileAllowsOnlyARawRouteNetlinkSocket' },
 { name => "the web filter refuses netlink again", file => "internal/addon/sandbox/profile_web.go", unit => "./internal/addon/sandbox",
   from => 'Netlink: true, NetlinkRawOnly: true}', to => 'Netlink: false, NetlinkRawOnly: true}',
   test => 'TestWebProfileAllowsOnlyARawRouteNetlinkSocket' },
 { name => "the stacked filter lets any family through", file => "internal/addon/sandbox/profile_web.go", unit => "./internal/addon/sandbox",
   from => 'SkipTrue: 1},
		bpf.RetConstant{Val: RetEPERM},
		bpf.RetConstant{Val: RetAllow},', to => 'SkipTrue: 1},
		bpf.RetConstant{Val: RetAllow},
		bpf.RetConstant{Val: RetAllow},',
   test => 'TestWebProfileAllowsOnlyARawRouteNetlinkSocket' },
]
