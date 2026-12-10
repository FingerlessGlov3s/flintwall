# Break checks for each service's own limits on a shared listener and the per-token request rate (A-1565,
# A-5711). Run with MUTATIONS=mcplimits perl test/lab/mutate.pl
# The unit ones need no VM; the lab ones run TestMCPLimitsOnTheRealStack on a net VM. Each takes one deny out:
# the API's own login-rate count and value, the per-service connection claim on a shared socket, the API-only
# socket's own handshake, the commit's refusal of two handshakes on one port, and the token bucket and the
# calls that apply it.
[
 { name => "bad tokens share the web logins' count", file => "internal/web/server.go", unit => "./internal/web",
   from => 'func apiRateKey(source string) string { return "api " + source }', to => 'func apiRateKey(source string) string { return source }',
   test => 'TestEachServiceItsOwnLoginRate' },
 { name => "bad tokens are held to the web service's login-rate", file => "internal/web/server.go", unit => "./internal/web",
   from => 'if s.Rate.Blocked(key, st.S.API.LoginRate) {', to => 'if s.Rate.Blocked(key, st.S.LoginRate) {',
   test => 'TestEachServiceItsOwnLoginRate' },
 { name => "a request is not held to its service's connections", file => "internal/web/server.go", unit => "./internal/web",
   from => '	if !ok || cl.Claim(svc, s.ConnLimitsFor(svc)) {', to => '	if ok || !ok || cl.Claim(svc, s.ConnLimitsFor(svc)) {',
   test => 'TestHandlerClaimsForTheRequestsService' },
 { name => "a claim is held to the wrong service's limits", file => "internal/web/server.go", unit => "./internal/web",
   from => '	if !ok || cl.Claim(svc, s.ConnLimitsFor(svc)) {', to => '	if !ok || cl.Claim(svc, s.ConnLimitsFor("")) {',
   test => 'TestHandlerClaimsForTheRequestsService' },
 { name => "a claim takes any number of connections", file => "internal/web/limits.go", unit => "./internal/web",
   from => 'if (lim.Max > 0 && l.svcTotal[svc] >= lim.Max) ||', to => 'if (false && l.svcTotal[svc] >= lim.Max) ||',
   test => 'TestSharedSocketClaimsPerService' },
 { name => "a claim takes any number from one source", file => "internal/web/limits.go", unit => "./internal/web",
   from => '|| (lim.PerSource > 0 && l.svcPer[pk] >= lim.PerSource) {', to => '|| (false && l.svcPer[pk] >= lim.PerSource) {',
   test => 'TestSharedSocketClaimsPerService' },
 { name => "a closed connection keeps its claim", file => "internal/web/limits.go", unit => "./internal/web",
   from => '	if c.closed || slices.Contains(c.claims, svc) {', to => '	if slices.Contains(c.claims, svc) {',
   test => 'TestSharedSocketClaimsPerService' },
 { name => "a request is counted for the web service whatever it is", file => "internal/web/server.go", unit => "./internal/web",
   from => '	case r.URL.Path == MCPPath || strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "):
		return "api"', to => '	case false:
		return "api"',
   test => 'TestHandlerClaimsForTheRequestsService|TestRequestLogPerService' },
 { name => "the API's request-log is the web service's", file => "internal/web/core.go", unit => "./internal/web",
   from => 'func (s Settings) Values(svc string) ServiceValues {', to => 'func (s Settings) Values(svc string) ServiceValues {
	svc = "web"',
   test => 'TestRequestLogPerService' },
 { name => "an API-only socket makes the web service's handshake", file => "internal/web/run.go", unit => "./internal/web",
   from => '			svc, tlsFor = "api", r.apiTLS.Load', to => '			svc, tlsFor = "api", r.tlsCfg.Load',
   test => 'TestEachSocketItsOwnHandshake' },
 { name => "two handshakes on one port are taken", file => "internal/schema/system/web.go", unit => "./internal/schema/system",
   from => '			if !same {
				c.Error("E-WEB-13"', to => '			if false && !same {
				c.Error("E-WEB-13"',
   test => 'TestWebCodes|TestWebSharedHandshakeNamesBothValues' },
 { name => "the API is given the web service's values", file => "internal/recon/web/web.go", unit => "./internal/recon/web",
   from => 'LoginRate: int(ar.Get("login-rate").Int())', to => 'LoginRate: int(r.Get("login-rate").Int())',
   test => 'TestEachServiceGetsItsOwnValues' },
 { name => "the token bucket never empties", file => "internal/commit/tokenrate.go", unit => "./internal/commit",
   from => '	if b.tokens >= 1 {
		b.tokens--', to => '	if true {
		b.tokens--',
   test => 'TestTokenRequestRate' },
 { name => "all tokens share one bucket", file => "internal/commit/tokenrate.go", unit => "./internal/commit",
   from => '	b := t.b[a.TokenID]', to => '	a.TokenID = "one"
	b := t.b[a.TokenID]',
   test => 'TestTokenRequestRate' },
 { name => "a rate refusal is audited every time", file => "internal/commit/tokenrate.go", unit => "./internal/commit",
   from => 'audit := b.auditedAt.IsZero() || now.Sub(b.auditedAt) >= time.Minute', to => 'audit := true',
   test => 'TestTokenRequestRate' },
 { name => "REST is not held to the token rate", file => "internal/api/websock.go", unit => "./internal/api",
   from => '		if !h.tokenRate(w, act) {', to => '		if false && !h.tokenRate(w, act) {',
   test => 'TestWebSocketTokenRate' },
 { name => "/mcp is not held to the token rate", file => "internal/api/websock.go", unit => "./internal/api",
   from => '	if !h.tokenRate(w, a) {', to => '	if false && !h.tokenRate(w, a) {',
   test => 'TestWebSocketTokenRate' },
 { name => "the token-rate refusal has no Retry-After", file => "internal/api/websock.go", unit => "./internal/api",
   from => '	w.Header().Set("Retry-After", strconv.Itoa(max(1, int(wait.Seconds()))))', to => '	_ = strconv.Itoa(max(1, int(wait.Seconds())))',
   test => 'TestWebSocketTokenRate' },
 { name => "on the real stack, bad tokens are held to the web service's login-rate", file => "internal/web/server.go",
   from => 'if s.Rate.Blocked(key, st.S.API.LoginRate) {', to => 'if s.Rate.Blocked(key, st.S.LoginRate) {',
   test => 'TestMCPLimitsOnTheRealStack' },
 { name => "on the real stack, bad tokens share the web logins' count", file => "internal/web/server.go",
   from => 'func apiRateKey(source string) string { return "api " + source }', to => 'func apiRateKey(source string) string { return source }',
   test => 'TestMCPLimitsOnTheRealStack' },
 { name => "on the real stack, all tokens share one bucket", file => "internal/commit/tokenrate.go",
   from => '	b := t.b[a.TokenID]', to => '	a.TokenID = "one"
	b := t.b[a.TokenID]',
   test => 'TestMCPLimitsOnTheRealStack' },
 { name => "on the real stack, /mcp is not held to the token rate", file => "internal/api/websock.go",
   from => '	if !h.tokenRate(w, a) {', to => '	if false && !h.tokenRate(w, a) {',
   test => 'TestMCPLimitsOnTheRealStack' },
 { name => "on the real stack, an API-only socket makes the web service's handshake", file => "internal/web/run.go",
   from => '			svc, tlsFor = "api", r.apiTLS.Load', to => '			svc, tlsFor = "api", r.tlsCfg.Load',
   test => 'TestMCPLimitsOnTheRealStack' },
 { name => "on the real stack, two handshakes on one port are taken", file => "internal/schema/system/web.go",
   from => '			if !same {
				c.Error("E-WEB-13"', to => '			if false && !same {
				c.Error("E-WEB-13"',
   test => 'TestMCPLimitsOnTheRealStack' },
];
