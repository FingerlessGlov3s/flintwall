package mcp_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/mcp"
	"flintwall.org/flintwall/internal/mcp/catalog"
	"flintwall.org/flintwall/internal/mcp/proto"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// These tests drive the endpoint the way production does: a POST to the core's web socket with the
// bearer token flintwall-web vouches for, checked by the engine's own TokenActor, into the hook, into
// the protocol handler, into a tool, into the REST API as that token. Expected results come from the
// tokens' own scopes and permissions, set up here, not from the MCP code.

const webUID = 990

type box struct {
	*testbox.Box
	t     *testing.T
	root  commit.Actor
	web   http.Handler
	be    *mcp.Backend
	token map[string]string
	// probe, when set, is called at each of the engine's probe points: a test's hook inside a commit.
	probe atomic.Pointer[func(point string)]
}

func newBox(t *testing.T) *box {
	t.Helper()
	x := &box{t: t, token: map[string]string{}}
	b := testbox.New(t, func(o *commit.Options) {
		o.Probe = func(point string) {
			if h := x.probe.Load(); h != nil {
				(*h)(point)
			}
		}
	})
	x.Box, x.root = b, b.Session("root")
	c := b.Candidate(x.root)
	b.Add(x.root, c, system.GroupPath, testbox.F{"name": "ops",
		"path-rules":     []any{"/test:read,write", "/system/allocation:read,write"},
		"permissions":    []any{"commit", "rollback", "safe-mode"},
		"login-channels": []any{"ssh", "api"}})
	b.MustApply(x.root, c)
	c = b.Candidate(x.root)
	b.Add(x.root, c, system.UserPath, testbox.F{"name": "olga", "group": "ops", "allowed-address": []any{"192.0.2.0/24", "2001:db8::/32"}})
	b.MustApply(x.root, c)
	// full: write on /test and /system/allocation, commit and rollback. ro: read only. nocommit: write
	// but no commit. linkonly: write on /test/link only.
	x.addToken("full", []any{"/test:read,write", "/system/allocation:read,write"}, []any{"commit", "rollback"})
	x.addToken("ro", []any{"/test:read"}, nil)
	x.addToken("nocommit", []any{"/test:read,write"}, nil)
	x.addToken("linkonly", []any{"/test/link:read,write", "/test:read"}, []any{"commit"})
	x.addToken("all", []any{"/test:read,write", "/system/allocation:read,write"}, []any{"commit", "rollback", "safe-mode"})

	srv, err := api.New(b.Engine, func(*http.Request) (commit.Actor, error) {
		return commit.Actor{}, fmt.Errorf("local socket not used here")
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	x.be, err = mcp.New(srv, mcp.Options{Build: "test", Now: b.Clock.Now, Logf: func(f string, a ...any) { t.Errorf("mcp: "+f, a...) }})
	if err != nil {
		t.Fatal(err)
	}
	x.web = srv.WebHandler(api.WebOptions{UID: webUID, PeerUID: func(*http.Request) (int, bool) { return webUID, true },
		Bearer: func(tok string, src netip.Addr, local string) (commit.Actor, bool) {
			a, err := b.Engine.TokenActor(tok, src.String(), local)
			return a, err == nil
		}, MCP: x.be.Serve})
	return x
}

func (x *box) addToken(name string, scope, perms []any) {
	x.t.Helper()
	f := testbox.F{"name": name, "user": "olga", "scope": scope, "allowed-from": []any{"192.0.2.0/24", "2001:db8::/48"}}
	if perms != nil {
		f["permissions"] = perms
	}
	c := x.Candidate(x.root)
	_, info, err := x.Engine.Add(x.root, c, system.TokenPath, f, commit.Placement{})
	if err != nil {
		x.t.Fatalf("token %s: %v", name, err)
	}
	x.MustApply(x.root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-TOKEN-1", "W-TOKEN-2"} })
	x.token[name] = info.Revealed[0].Value
}

func (x *box) running() int {
	rev, _ := x.Engine.Running()
	return rev
}

// client is one MCP client: a token, the address it comes from, and whether it can ask its user.
type client struct {
	x      *box
	token  string
	src    string
	elicit bool
}

func (x *box) client(token, src string, elicit bool) *client {
	return &client{x: x, token: x.token[token], src: src, elicit: elicit}
}

// rpc sends one request and returns the HTTP status and the decoded reply.
func (c *client) rpc(method string, params map[string]any) (int, map[string]any) {
	c.x.t.Helper()
	if params == nil {
		params = map[string]any{}
	}
	caps := map[string]any{}
	if c.elicit {
		caps["elicitation"] = map[string]any{}
	}
	params["_meta"] = map[string]any{proto.MetaProtocolVersion: proto.Version, proto.MetaClientCapacities: caps}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	r := httptest.NewRequest("POST", "http://core/mcp", bytes.NewReader(body))
	r.Header.Set(api.HeaderWebBearer, c.token)
	r.Header.Set(api.HeaderWebSource, c.src)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("MCP-Protocol-Version", proto.Version)
	r.Header.Set("Mcp-Method", method)
	switch method {
	case "tools/call", "prompts/get":
		r.Header.Set("Mcp-Name", "=?base64?"+base64.StdEncoding.EncodeToString([]byte(params["name"].(string)))+"?=")
	case "resources/read":
		r.Header.Set("Mcp-Name", "=?base64?"+base64.StdEncoding.EncodeToString([]byte(params["uri"].(string)))+"?=")
	}
	rec := httptest.NewRecorder()
	c.x.web.ServeHTTP(rec, r)
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		c.x.t.Fatalf("%s: not JSON (%d): %s", method, rec.Code, rec.Body.String())
	}
	return rec.Code, m
}

// call runs a tool and returns its result, failing on a JSON-RPC error.
func (c *client) call(name string, args map[string]any, extra ...map[string]any) map[string]any {
	c.x.t.Helper()
	res, rpcErr := c.callRaw(name, args, extra...)
	if rpcErr != nil {
		c.x.t.Fatalf("%s: JSON-RPC error %v", name, rpcErr)
	}
	return res
}

func (c *client) callRaw(name string, args map[string]any, extra ...map[string]any) (result, rpcErr map[string]any) {
	c.x.t.Helper()
	p := map[string]any{"name": name, "arguments": args}
	for _, e := range extra {
		for k, v := range e {
			p[k] = v
		}
	}
	_, m := c.rpc("tools/call", p)
	if e, ok := m["error"].(map[string]any); ok {
		return nil, e
	}
	return m["result"].(map[string]any), nil
}

func isError(r map[string]any) bool { b, _ := r["isError"].(bool); return b }

func structured(t *testing.T, r map[string]any) map[string]any {
	t.Helper()
	s, ok := r["structuredContent"].(map[string]any)
	if !ok {
		t.Fatalf("no structuredContent: %v", r)
	}
	return s
}

func text(r map[string]any) string {
	var b strings.Builder
	cs, _ := r["content"].([]any)
	for _, c := range cs {
		m, _ := c.(map[string]any)
		s, _ := m["text"].(string)
		b.WriteString(s)
	}
	return b.String()
}

func firstCode(t *testing.T, r map[string]any) string {
	t.Helper()
	ps, _ := structured(t, r)["problems"].([]any)
	if len(ps) == 0 {
		t.Fatalf("no problems in %v", r)
	}
	return ps[0].(map[string]any)["code"].(string)
}

func toolNames(t *testing.T, c *client) map[string]bool {
	t.Helper()
	_, m := c.rpc("tools/list", nil)
	res, ok := m["result"].(map[string]any)
	if !ok {
		t.Fatalf("tools/list: %v", m)
	}
	out := map[string]bool{}
	for _, raw := range res["tools"].([]any) {
		out[raw.(map[string]any)["name"].(string)] = true
	}
	return out
}

// sources are the two address families every flow runs from.
var sources = []string{"192.0.2.10", "2001:db8::10"}

func (c *client) newCandidate() string {
	c.x.t.Helper()
	r := c.call("fw_candidate_create", map[string]any{})
	if isError(r) {
		c.x.t.Fatalf("candidate: %s", text(r))
	}
	return structured(c.x.t, r)["id"].(string)
}

func TestReadTools(t *testing.T) {
	x := newBox(t)
	c0 := x.Candidate(x.root)
	x.Add(x.root, c0, "/test/link", testbox.F{"name": "lan0", "mtu": testbox.Num(1400)})
	x.MustApply(x.root, c0)
	for _, src := range sources {
		c := x.client("ro", src, false)
		_, m := c.rpc("server/discover", nil)
		res := m["result"].(map[string]any)
		if !strings.Contains(res["instructions"].(string), "fw_schema") {
			t.Errorf("%s: discover instructions: %v", src, res["instructions"])
		}
		if res["serverInfo"].(map[string]any)["version"] != "test" {
			t.Errorf("%s: serverInfo %v", src, res["serverInfo"])
		}
		st := c.call("fw_status", map[string]any{})
		if isError(st) || structured(t, st)["running"] == nil {
			t.Errorf("%s: fw_status: %v", src, st)
		}
		got := c.call("fw_get", map[string]any{"path": "/test/link", "selector": "lan0"})
		if isError(got) || fmt.Sprint(structured(t, got)["mtu"]) != "1400" {
			t.Errorf("%s: fw_get lan0: %v", src, got)
		}
		list := c.call("fw_get", map[string]any{"path": "/test/link", "limit": 1})
		if rows, _ := structured(t, list)["rows"].([]any); len(rows) != 1 {
			t.Errorf("%s: fw_get list: %v", src, list)
		}
		sch := c.call("fw_schema", map[string]any{"path": "/test/link"})
		obj, _ := structured(t, sch)["object"].(map[string]any)
		acts, _ := obj["actions"].([]any)
		if len(acts) != 1 || acts[0].(map[string]any)["mcp-hints"] == nil {
			t.Errorf("%s: fw_schema /test/link actions: %v", src, acts)
		}
		idx := c.call("fw_schema", map[string]any{"search": "tunnel on a link"})
		if objs, _ := structured(t, idx)["objects"].([]any); len(objs) != 1 || objs[0].(map[string]any)["path"] != "/test/tunnel" {
			t.Errorf("%s: fw_schema search: %v", src, idx)
		}
		exp := c.call("fw_export", map[string]any{"path": "/test/link"})
		if isError(exp) || !strings.Contains(text(exp), "lan0") {
			t.Errorf("%s: fw_export: %v", src, exp)
		}
		// Resources and prompts.
		_, rr := c.rpc("resources/read", map[string]any{"uri": "flintwall://config/test/link/lan0"})
		if s := fmt.Sprint(rr["result"]); !strings.Contains(s, "1400") {
			t.Errorf("%s: config resource: %v", src, rr)
		}
		_, pr := c.rpc("prompts/get", map[string]any{"name": "add-firewall-rule", "arguments": map[string]any{"description": "allow ssh from 192.0.2.0/24"}})
		if s := fmt.Sprint(pr["result"]); !strings.Contains(s, "fw_schema") || !strings.Contains(s, "dry-run") {
			t.Errorf("%s: prompt: %v", src, pr)
		}
	}
}

// A read the token's scope does not cover is refused by the REST API, with its code; the control is
// a read inside the scope by the same token. The config resource is held to the same scope.
func TestScopeHoldsReadsAndResources(t *testing.T) {
	x := newBox(t)
	for _, src := range sources {
		c := x.client("ro", src, false)
		if r := c.call("fw_get", map[string]any{"path": "/test/link"}); isError(r) {
			t.Errorf("%s: control read: %v", src, r)
		}
		r := c.call("fw_get", map[string]any{"path": "/system/allocation"})
		if !isError(r) || firstCode(t, r) != "E-PERM" {
			t.Errorf("%s: read outside scope: %v", src, r)
		}
		_, rr := c.rpc("resources/read", map[string]any{"uri": "flintwall://config/system/allocation"})
		if e, _ := rr["error"].(map[string]any); e == nil || e["code"] != float64(proto.CodeInvalidParams) {
			t.Errorf("%s: config resource outside scope: %v", src, rr)
		}
		_, rr = c.rpc("resources/read", map[string]any{"uri": "flintwall://config/test/link"})
		if rr["error"] != nil {
			t.Errorf("%s: config resource control: %v", src, rr)
		}
	}
}

func TestWriteNeedsCandidate(t *testing.T) {
	x := newBox(t)
	c := x.client("full", sources[0], true)
	r := c.call("fw_add", map[string]any{"path": "/test/link", "fields": map[string]any{"name": "wan0"}})
	if !isError(r) || firstCode(t, r) != "E-CANDIDATE" || !strings.Contains(text(r), "fw_candidate_create") {
		t.Errorf("no candidate: %v", r)
	}
	// Control: the same with a candidate stages it.
	id := c.newCandidate()
	r = c.call("fw_add", map[string]any{"candidate": id, "path": "/test/link", "fields": map[string]any{"name": "wan0"}})
	if isError(r) {
		t.Fatalf("with a candidate: %v", r)
	}
	info := c.call("fw_candidates", map[string]any{"candidate": id})
	if fmt.Sprint(structured(t, info)["pending"]) != "1" {
		t.Errorf("pending: %v", info)
	}
	// A misspelt argument is refused, not ignored.
	r = c.call("fw_set", map[string]any{"candidate": id, "path": "/test/link", "selector": "wan0", "feilds": map[string]any{"mtu": 1400}})
	if !isError(r) || firstCode(t, r) != "E-UNKNOWN" {
		t.Errorf("misspelt argument: %v", r)
	}
}

func TestPermissionMatrix(t *testing.T) {
	x := newBox(t)
	writeTools := []string{"fw_candidate_create", "fw_set", "fw_add", "fw_delete", "fw_move", "fw_discard", "fw_diff"}
	commitTools := []string{"fw_commit", "fw_commit_confirm", "fw_validate"}
	for _, src := range sources {
		full, ro, nocommit := toolNames(t, x.client("full", src, true)), toolNames(t, x.client("ro", src, true)), toolNames(t, x.client("nocommit", src, true))
		for _, n := range append(append([]string{}, writeTools...), commitTools...) {
			if !full[n] {
				t.Errorf("%s: control: full token does not list %s", src, n)
			}
			if ro[n] {
				t.Errorf("%s: read-only token lists %s", src, n)
			}
		}
		for _, n := range writeTools {
			if !nocommit[n] {
				t.Errorf("%s: write token does not list %s", src, n)
			}
		}
		for _, n := range commitTools {
			if nocommit[n] {
				t.Errorf("%s: token without commit lists %s", src, n)
			}
		}
		if !ro["fw_get"] || !ro["fw_schema"] || full["fw_safe_mode"] {
			t.Errorf("%s: read tools for ro, and fw_safe_mode hidden from a token without safe-mode: ro %v full %v", src, ro, full)
		}
		// A hidden tool cannot be called either.
		if _, e := x.client("ro", src, true).callRaw("fw_set", map[string]any{"candidate": "x", "path": "/test/link", "selector": "a", "fields": map[string]any{}}); e == nil {
			t.Errorf("%s: read-only token called fw_set", src)
		}
		nc := x.client("nocommit", src, true)
		id := nc.newCandidate()
		if r := nc.call("fw_add", map[string]any{"candidate": id, "path": "/test/link", "fields": map[string]any{"name": "n1"}}); isError(r) {
			t.Errorf("%s: control: write token stages: %v", src, r)
		}
		if _, e := nc.callRaw("fw_commit", map[string]any{"candidate": id}); e == nil {
			t.Errorf("%s: token without commit called fw_commit", src)
		}
		// The REST API's own path rules: a token whose scope is /test/link can't write /test/daemon; the
		// control is /test/link.
		lo := x.client("linkonly", src, true)
		lid := lo.newCandidate()
		if r := lo.call("fw_add", map[string]any{"candidate": lid, "path": "/test/link", "fields": map[string]any{"name": "l1"}}); isError(r) {
			t.Errorf("%s: control: scoped write: %v", src, r)
		}
		r := lo.call("fw_set", map[string]any{"candidate": lid, "path": "/test/daemon", "fields": map[string]any{"log-level": "debug"}})
		if !isError(r) || firstCode(t, r) != "E-PERM" {
			t.Errorf("%s: write outside scope: %v", src, r)
		}
	}
}

func inputRequired(t *testing.T, r map[string]any) (state, message string) {
	t.Helper()
	if r["resultType"] != "input_required" {
		t.Fatalf("want input_required, got %v", r)
	}
	ir := r["inputRequests"].(map[string]any)["confirm"].(map[string]any)
	return r["requestState"].(string), ir["params"].(map[string]any)["message"].(string)
}

func answer(state, action string, confirm bool) map[string]any {
	return map[string]any{"requestState": state, "inputResponses": map[string]any{"confirm": map[string]any{"action": action, "content": map[string]any{"confirm": confirm}}}}
}

func TestCommitConfirmFlow(t *testing.T) {
	for _, src := range sources {
		t.Run(src, func(t *testing.T) {
			x := newBox(t)
			c := x.client("full", src, true)
			id := c.newCandidate()
			if r := c.call("fw_add", map[string]any{"candidate": id, "path": "/test/link", "fields": map[string]any{"name": "wan0", "mtu": 1400}}); isError(r) {
				t.Fatal(text(r))
			}
			args := map[string]any{"candidate": id, "message": "add wan0"}
			before := x.running()

			// First call: a question, and nothing applied.
			st, msg := inputRequired(t, c.call("fw_commit", args))
			if !strings.Contains(msg, "/test/link") || !strings.Contains(msg, "wan0") || !strings.Contains(msg, "the most it disturbs is live") {
				t.Errorf("summary: %q", msg)
			}
			if x.running() != before {
				t.Fatal("applied before the user answered")
			}
			// Declined: nothing applied, the candidate kept.
			r := c.call("fw_commit", args, answer(st, "decline", false))
			if !isError(r) || structured(t, r)["outcome"] != "not-confirmed" || x.running() != before {
				t.Errorf("decline: %v", r)
			}
			if info := c.call("fw_candidates", map[string]any{"candidate": id}); fmt.Sprint(structured(t, info)["pending"]) != "1" {
				t.Errorf("candidate after decline: %v", info)
			}
			// Accepted without the box ticked: nothing applied.
			st, _ = inputRequired(t, c.call("fw_commit", args))
			if r := c.call("fw_commit", args, answer(st, "accept", false)); !isError(r) || x.running() != before {
				t.Errorf("accept without confirm: %v", r)
			}
			// The candidate changes after the question: the answer no longer counts.
			st, _ = inputRequired(t, c.call("fw_commit", args))
			if r := c.call("fw_set", map[string]any{"candidate": id, "path": "/test/link", "selector": "wan0", "fields": map[string]any{"mtu": 1300}}); isError(r) {
				t.Fatal(text(r))
			}
			if r := c.call("fw_commit", args, answer(st, "accept", true)); !isError(r) || structured(t, r)["outcome"] != "changed" || x.running() != before {
				t.Errorf("changed candidate: %v", r)
			}
			// A tampered state is refused by the protocol layer.
			st, _ = inputRequired(t, c.call("fw_commit", args))
			if _, e := c.callRaw("fw_commit", args, answer(st[:len(st)-2]+"AA", "accept", true)); e == nil || x.running() != before {
				t.Errorf("tampered state accepted: %v", e)
			}
			// The state for other arguments is refused too.
			other := map[string]any{"candidate": id, "message": "something else"}
			if _, e := c.callRaw("fw_commit", other, answer(st, "accept", true)); e == nil || x.running() != before {
				t.Errorf("state moved to other arguments: %v", e)
			}
			// Accepted and confirmed: applied, and audited under the token, by the api channel.
			r = c.call("fw_commit", args, answer(st, "accept", true))
			if isError(r) || structured(t, r)["status"] != commit.StatusApplied {
				t.Fatalf("confirmed commit: %v", r)
			}
			after := x.running()
			if after != before+1 {
				t.Fatalf("running %d, want %d", after, before+1)
			}
			found := false
			for _, e := range x.Audit() {
				if e.Commit == after && e.Token == "olga/full" && e.Via == "api" && e.Source == src {
					found = true
				}
			}
			if !found {
				t.Errorf("no audit record of revision %d naming olga/full, api, %s", after, src)
			}
			// Replayed: refused, and nothing more applied.
			if _, e := c.callRaw("fw_commit", args, answer(st, "accept", true)); e == nil || !strings.Contains(fmt.Sprint(e["message"]), "already used") {
				t.Errorf("replay: %v", e)
			}
			if x.running() != after {
				t.Errorf("replay applied something")
			}
		})
	}
}

// A client that cannot ask its user never commits: the change stays staged. A dry run, which needs no
// confirmation, is the control.
func TestNoElicitationStagesOnly(t *testing.T) {
	for _, src := range sources {
		x := newBox(t)
		c0 := x.Candidate(x.root)
		x.Add(x.root, c0, "/test/link", testbox.F{"name": "r0"})
		x.MustApply(x.root, c0)
		c := x.client("full", src, false)
		id := c.newCandidate()
		if r := c.call("fw_add", map[string]any{"candidate": id, "path": "/test/link", "fields": map[string]any{"name": "wan0"}}); isError(r) {
			t.Fatal(text(r))
		}
		before := x.running()
		dry := c.call("fw_commit", map[string]any{"candidate": id, "dry-run": true})
		if isError(dry) || structured(t, dry)["status"] != commit.StatusOK {
			t.Errorf("%s: control dry run: %v", src, dry)
		}
		r := c.call("fw_commit", map[string]any{"candidate": id})
		if !isError(r) || structured(t, r)["outcome"] != "needs-user" || structured(t, r)["candidate"] != id || !strings.Contains(text(r), "web UI") {
			t.Errorf("%s: no elicitation: %v", src, r)
		}
		if x.running() != before {
			t.Errorf("%s: committed without the user", src)
		}
		if info := c.call("fw_candidates", map[string]any{"candidate": id}); fmt.Sprint(structured(t, info)["pending"]) != "1" {
			t.Errorf("%s: the change is not left staged: %v", src, info)
		}
		// Removing a row only stages it, so it goes ahead; the commit is where the user comes in.
		if r := c.call("fw_delete", map[string]any{"candidate": id, "path": "/test/link", "selector": "wan0"}); isError(r) {
			t.Errorf("%s: staged delete: %v", src, r)
		}
		// Rollback and a destructive action are refused outright.
		if r := c.call("fw_rollback", map[string]any{"to": before - 1}); !isError(r) || structured(t, r)["outcome"] != "needs-user" || x.running() != before {
			t.Errorf("%s: rollback without the user: %v", src, r)
		}
		if r := c.call("fw_action", map[string]any{"path": "/system/allocation", "action": "purge", "args": map[string]any{"pool": "routing-mark"}}); !isError(r) || structured(t, r)["outcome"] != "needs-user" {
			t.Errorf("%s: destructive action without the user: %v", src, r)
		}
	}
}

func TestDeleteAndRollbackConfirm(t *testing.T) {
	x := newBox(t)
	c0 := x.Candidate(x.root)
	x.Add(x.root, c0, "/test/link", testbox.F{"name": "old0"})
	x.MustApply(x.root, c0)
	start := x.running()
	c := x.client("full", sources[1], true)
	id := c.newCandidate()
	args := map[string]any{"candidate": id, "path": "/test/link", "selector": "old0"}
	st, msg := inputRequired(t, c.call("fw_delete", args))
	if !strings.Contains(msg, "old0") {
		t.Errorf("delete summary: %q", msg)
	}
	if info := c.call("fw_candidates", map[string]any{"candidate": id}); fmt.Sprint(structured(t, info)["pending"]) != "0" {
		t.Errorf("staged before the answer: %v", info)
	}
	if r := c.call("fw_delete", args, answer(st, "accept", true)); isError(r) {
		t.Fatalf("delete: %v", r)
	}
	if info := c.call("fw_candidates", map[string]any{"candidate": id}); fmt.Sprint(structured(t, info)["pending"]) != "1" {
		t.Errorf("not staged after the answer: %v", info)
	}
	// Rollback: a dry run goes at once; the real one asks, and runs on the answer.
	if r := c.call("fw_rollback", map[string]any{"to": start - 1, "dry-run": true}); isError(r) || x.running() != start {
		t.Errorf("rollback dry run: %v", r)
	}
	rb := map[string]any{"to": start - 1, "message": "undo old0"}
	st, _ = inputRequired(t, c.call("fw_rollback", rb))
	if x.running() != start {
		t.Fatal("rolled back before the answer")
	}
	if r := c.call("fw_rollback", rb, answer(st, "accept", true)); isError(r) || x.running() != start+1 {
		t.Errorf("rollback: %v (running %d)", r, x.running())
	}
}

// An action that destroys asks first; one with no declared impact runs at once (the control).
func TestActionConfirm(t *testing.T) {
	x := newBox(t)
	c := x.client("full", sources[0], true)
	args := map[string]any{"path": "/system/allocation", "action": "purge", "args": map[string]any{"pool": "routing-mark"}}
	st, msg := inputRequired(t, c.call("fw_action", args))
	if !strings.Contains(msg, "destroys data") {
		t.Errorf("summary: %q", msg)
	}
	// The action's own answer (what it purged and kept) is the sign it ran.
	r := c.call("fw_action", args, answer(st, "decline", false))
	if !isError(r) || structured(t, r)["outcome"] != "not-confirmed" || structured(t, r)["purged"] != nil {
		t.Errorf("decline: %v", r)
	}
	st, _ = inputRequired(t, c.call("fw_action", args))
	r = c.call("fw_action", args, answer(st, "accept", true))
	if isError(r) || structured(t, r)["purged"] == nil {
		t.Errorf("accepted purge did not run: %v", r)
	}
	c0 := x.Candidate(x.root)
	x.Add(x.root, c0, "/test/link", testbox.F{"name": "b0"})
	x.MustApply(x.root, c0)
	if r := c.call("fw_action", map[string]any{"path": "/test/link", "selector": "b0", "action": "bounce"}); r["resultType"] == "input_required" {
		t.Errorf("an action with no impact asked: %v", r)
	}
}

func TestErrorMapping(t *testing.T) {
	x := newBox(t)
	c := x.client("full", sources[0], true)
	id := c.newCandidate()
	r := c.call("fw_add", map[string]any{"candidate": id, "path": "/test/link", "fields": map[string]any{"name": "x0", "mtu": 99999}})
	if !isError(r) {
		t.Fatalf("out of range accepted: %v", r)
	}
	p := structured(t, r)["problems"].([]any)[0].(map[string]any)
	if !strings.HasPrefix(p["code"].(string), "E-") || p["field"] != "mtu" || p["path"] != "/test/link" || p["severity"] != "error" || p["message"] == "" {
		t.Errorf("problem: %v", p)
	}
	if !strings.Contains(text(r), p["code"].(string)) || !strings.Contains(text(r), "mtu") {
		t.Errorf("text: %q", text(r))
	}
	if r := c.call("fw_get", map[string]any{"path": "/no/such"}); !isError(r) || firstCode(t, r) != "E-PATH" || !strings.Contains(text(r), "fw_schema") {
		t.Errorf("unknown path: %v", r)
	}
	// Control: the same row in range is staged.
	if r := c.call("fw_add", map[string]any{"candidate": id, "path": "/test/link", "fields": map[string]any{"name": "x0", "mtu": 9000}}); isError(r) {
		t.Errorf("control: %v", r)
	}
}

// Without a hook the path doesn't exist; with it, a bad token is a 401 that asks for a bearer token
// and a good one is served (the control), from both families.
func TestBearerOnTheHook(t *testing.T) {
	x := newBox(t)
	for _, src := range sources {
		bad := &client{x: x, token: "fwt_nope_nope", src: src}
		if code, _ := bad.rpc("tools/list", nil); code != http.StatusUnauthorized {
			t.Errorf("%s: bad token: %d", src, code)
		}
		if code, m := x.client("ro", src, false).rpc("tools/list", nil); code != 200 || m["result"] == nil {
			t.Errorf("%s: control: %d %v", src, code, m)
		}
		// A source outside the token's allowed-from is refused by the engine.
		out := map[string]string{"192.0.2.10": "198.51.100.10", "2001:db8::10": "2001:db8:1::10"}[src]
		if code, _ := x.client("ro", out, false).rpc("tools/list", nil); code != http.StatusUnauthorized {
			t.Errorf("%s: outside allowed-from: %d", out, code)
		}
	}
}

// toolSet is every tool there is. Adding or removing one is a decision, made here as well as in the
// catalogue, with its routes in the catalogue and its page regenerated.
var toolSet = []string{"fw_action", "fw_add", "fw_alarms", "fw_audit", "fw_candidate_create", "fw_candidates", "fw_commit",
	"fw_commit_confirm", "fw_delete", "fw_diff", "fw_discard", "fw_export", "fw_get", "fw_history", "fw_import", "fw_job",
	"fw_job_cancel", "fw_move", "fw_rebase", "fw_rollback", "fw_safe_mode", "fw_schema", "fw_set", "fw_status", "fw_traffic",
	"fw_undo", "fw_validate", "fw_whoami"}

// What tools/list serves is the catalogue regenerated from the registry, byte for byte, in name order,
// for a token that holds every permission a tool needs; and it is the tool set above.
func TestToolsListMatchesCatalogue(t *testing.T) {
	x := newBox(t)
	_, m := x.client("all", sources[0], true).rpc("tools/list", nil)
	res := m["result"].(map[string]any)
	if res["cacheScope"] != "private" {
		t.Errorf("cacheScope %v", res["cacheScope"])
	}
	got, _ := json.Marshal(res["tools"])
	var want []proto.Tool
	for _, s := range catalog.Tools(x.Registry) {
		want = append(want, s.Tool)
	}
	wantJSON, _ := json.Marshal(want)
	var a, b any
	json.Unmarshal(got, &a)
	json.Unmarshal(wantJSON, &b)
	if fmt.Sprint(a) != fmt.Sprint(b) {
		t.Errorf("tools/list differs from the catalogue:\n got %s\nwant %s", got, wantJSON)
	}
	var names []string
	for _, tl := range want {
		names = append(names, tl.Name)
	}
	if strings.Join(names, " ") != strings.Join(toolSet, " ") {
		t.Errorf("tools %v, want %v", names, toolSet)
	}
	// Twice is the same: the list is deterministic.
	_, m2 := x.client("all", sources[1], true).rpc("tools/list", nil)
	again, _ := json.Marshal(m2["result"].(map[string]any)["tools"])
	if string(again) != string(got) {
		t.Errorf("tools/list is not stable")
	}
}
