# Break checks for the MCP endpoint on the real stack. Run with
#   VM=root@<net VM> SSH=... SCP=... MUTATIONS=mcp perl test/lab/mutate.pl
# Each runs TestMCPOnTheRealStack on a net VM, with one deny taken out: the off-by-default 404 at the /mcp
# mount, the bearer token's actor being the REST API's own (its checks, its rights, its token name), and
# the request's source being the one the web process vouches for.
[
 { name => "mcp off still serves the path", file => "internal/web/server.go",
   from => 'if isMCP && (!st.S.MCPEnabled || !st.S.APIEnabled || webOnly) {',
   to => 'if isMCP && (false || !st.S.APIEnabled || webOnly) {',
   test => 'TestMCPOnTheRealStack' },
 { name => "the MCP mount takes any bearer token as a full actor", file => "internal/api/websock.go",
   from => 'a, ok := h.bearerActor(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")',
   to => 'a, ok := commit.Actor{User: "alice", Via: "api", Perms: commit.AllPerms()}, true
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")',
   test => 'TestMCPOnTheRealStack' },
 { name => "the MCP mount gives a read-only token every right", file => "internal/api/websock.go",
   from => '	h.o.MCP(w, r, a)', to => '	a.Allow, a.Scope, a.Perms = nil, nil, commit.AllPerms()
	h.o.MCP(w, r, a)',
   test => 'TestMCPOnTheRealStack' },
 { name => "the MCP mount forgets which token it served", file => "internal/api/websock.go",
   from => '	h.o.MCP(w, r, a)', to => '	a.Token = ""
	h.o.MCP(w, r, a)',
   test => 'TestMCPOnTheRealStack' },
 { name => "the MCP mount forgets the channel", file => "internal/api/websock.go",
   from => '	h.o.MCP(w, r, a)', to => '	a.Via = "web"
	h.o.MCP(w, r, a)',
   test => 'TestMCPOnTheRealStack' },
 { name => "the web process's rate limit is not applied to /mcp", file => "internal/web/server.go",
   from => 'if s.Rate.Blocked(key, st.S.API.LoginRate) {', to => 'if !mcp && s.Rate.Blocked(key, st.S.API.LoginRate) {',
   test => 'TestMCPOnTheRealStack' },
];
