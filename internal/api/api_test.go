package api_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/daemon"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// box is a whole daemon's worth of engine, served on a real Unix socket. Every response
// and every log line is kept, so secret tests can search them all.
type box struct {
	*testbox.Box
	t      *testing.T
	client *http.Client
	mu     sync.Mutex
	seen   bytes.Buffer
	logs   *bytes.Buffer
}

type safeBuffer struct {
	mu sync.Mutex
	b  *bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func newBox(t *testing.T) *box { return newBoxWith(t, testbox.With{}) }

func newBoxWith(t *testing.T, w testbox.With, tune ...func(*commit.Options)) *box {
	t.Helper()
	logs := &bytes.Buffer{}
	sb := &safeBuffer{b: logs}
	logger := slog.New(slog.NewTextHandler(sb, &slog.HandlerOptions{Level: slog.LevelDebug}))
	b := testbox.NewWith(t, w, append([]func(*commit.Options){func(o *commit.Options) { o.Log = logger }}, tune...)...)

	// The one place tests differ from the real socket: who a request is from comes
	// from a header here, and from the kernel there.
	identify := func(r *http.Request) (commit.Actor, error) {
		user := r.Header.Get("X-Test-User")
		if user == "" {
			user = "alice"
		}
		a := commit.Actor{User: user, Via: "api", Perms: commit.AllPerms()}
		if uid := r.Header.Get("X-Test-Peer-UID"); uid != "" {
			// A local socket's peer, whose rights the engine decides (ActorFor).
			n, _ := strconv.Atoi(uid)
			a = commit.Actor{User: user, Via: "api", Peer: true, UID: n, Perms: map[commit.Perm]bool{commit.PermRead: true}}
		}
		if p := r.Header.Get("X-Test-Deny-Path"); p != "" {
			a.Allow = func(path, _ string) bool { return path != p }
		}
		if o := r.Header.Get("X-Test-Owner"); o != "" {
			a.Owner = o
		}
		return a, nil
	}
	srv, err := api.New(b.Engine, identify, logger)
	if err != nil {
		t.Fatal(err)
	}
	// Under the OS temp directory, as a Unix socket's path has a short length limit.
	dir, err := os.MkdirTemp("", "fw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := daemon.ListenUnix(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- api.Serve(ctx, l, srv.Handler()) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return &box{Box: b, t: t, logs: logs, client: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
		DisableKeepAlives: true,
	}}}
}

type resp struct {
	status int
	body   []byte
	header http.Header
}

func (r resp) json(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatalf("not JSON: %v: %s", err, r.body)
	}
	return m
}

type hdr map[string]string

func (b *box) call(method, path string, body any, headers hdr) resp {
	b.t.Helper()
	var rd io.Reader
	switch v := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(v)
	default:
		data, err := json.Marshal(v)
		if err != nil {
			b.t.Fatal(err)
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, "http://flintwall"+path, rd)
	if err != nil {
		b.t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := b.client.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	b.mu.Lock()
	b.seen.Write(data)
	b.seen.WriteByte('\n')
	b.mu.Unlock()
	return resp{status: res.StatusCode, body: data, header: res.Header}
}

func (b *box) candidate(user string) string {
	b.t.Helper()
	r := b.call("POST", "/rest/candidate", map[string]any{}, hdr{"X-Test-User": user})
	if r.status != http.StatusCreated {
		b.t.Fatalf("%d %s", r.status, r.body)
	}
	return r.json(b.t)["id"].(string)
}

func ch(id string) hdr { return hdr{api.HeaderCandidate: id} }

func (b *box) commit(id string) resp {
	b.t.Helper()
	r := b.call("POST", "/rest/commit", map[string]any{"message": "t"}, ch(id))
	if r.status != http.StatusOK {
		b.t.Fatalf("commit: %d %s", r.status, r.body)
	}
	return r
}

func esc(s string) string { return url.PathEscape(s) }

// baseConfig is a link, a tunnel and an IPv6 route, by REST.
func (b *box) baseConfig() {
	b.t.Helper()
	c := b.candidate("alice")
	for _, step := range []struct {
		path string
		body map[string]any
	}{
		{"/rest/test/link", map[string]any{"name": "wan0"}},
		{"/rest/test/tunnel", map[string]any{"name": "tun0", "parent": "wan0"}},
		{"/rest/test/route", map[string]any{"dst": "2001:DB8:1::/48", "via": "tun0"}},
	} {
		if r := b.call("POST", step.path, step.body, ch(c)); r.status != http.StatusCreated {
			b.t.Fatalf("%s: %d %s", step.path, r.status, r.body)
		}
	}
	b.commit(c)
}

// Writes without a candidate are refused: changes are always staged (D-05).
func TestWritesNeedACandidate(t *testing.T) {
	b := newBox(t)
	for _, c := range []struct{ method, path string }{
		{"POST", "/rest/test/link"}, {"PATCH", "/rest/system/identity"}, {"PUT", "/rest/system/identity"},
		{"POST", "/rest/commit"}, {"GET", "/rest/diff"}, {"POST", "/rest/discard"}, {"POST", "/rest/import"},
	} {
		r := b.call(c.method, c.path, `{}`, nil)
		if r.status != http.StatusBadRequest || r.json(t)["rule"] != "candidate-required" {
			t.Errorf("%s %s: %d %s", c.method, c.path, r.status, r.body)
		}
	}
}

func TestErrorsAreProblemJSONNamingPathFieldAndRule(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	c := b.candidate("alice")
	r := b.call("PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 99999}, ch(c))
	if r.status != http.StatusBadRequest {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if ct := r.header.Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("content type: %s", ct)
	}
	m := r.json(t)
	for k, want := range map[string]any{"status": float64(400), "path": "/test/link", "field": "mtu", "rule": "type", "title": "Bad Request"} {
		if m[k] != want {
			t.Errorf("%s: %v, want %v", k, m[k], want)
		}
	}
	if d := m["detail"].(string); !strings.Contains(d, "/test/link") || !strings.Contains(d, "mtu=99999") || !strings.Contains(d, "must be between 68 and 9000") {
		t.Errorf("detail: %s", d)
	}
	if !strings.HasPrefix(m["type"].(string), "urn:flintwall:problem:") {
		t.Errorf("type: %v", m["type"])
	}
	// No such path, no such row, and a wrong method get the same form.
	for _, c := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/rest/no/such", 404}, {"GET", "/nothing", 404}, {"GET", "/rest/test/link/none", 404}, {"PATCH", "/rest/schema", 404},
		{"DELETE", "/rest/system/identity", 405}, {"POST", "/rest/system/identity", 405},
	} {
		r := b.call(c.method, c.path, nil, nil)
		if r.status != c.status || r.header.Get("Content-Type") != "application/problem+json" {
			t.Errorf("%s %s: %d %s", c.method, c.path, r.status, r.header.Get("Content-Type"))
		}
	}
}

// T-SCHEMA-1 on REST: unknown fields are errors in row writes, in every control request,
// and for repeated keys, which encoding/json would otherwise quietly settle.
func TestUnknownFieldsAreRefusedEverywhere(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	c := b.candidate("alice")
	for _, body := range []string{
		`{"mut":1400}`,
		`{"mtu":1400,"mut":1400}`,
		`{"mtu":1400,"mtu":1401}`,
		`{"id":"not-this-row"}`,
		`{"pos":"z"}`,
		`[1,2]`,
		`{"mtu":1400} {"x":1}`,
		`{bad json`,
	} {
		if r := b.call("PATCH", "/rest/test/link/wan0", body, ch(c)); r.status != http.StatusBadRequest {
			t.Errorf("PATCH %s: %d %s", body, r.status, r.body)
		}
		if r := b.call("PUT", "/rest/test/link/wan0", body, ch(c)); r.status != http.StatusBadRequest {
			t.Errorf("PUT %s: %d %s", body, r.status, r.body)
		}
	}
	if r := b.call("POST", "/rest/test/link", `{"name":"x","bogus":1}`, ch(c)); r.status != http.StatusBadRequest || r.json(t)["field"] != "bogus" {
		t.Errorf("POST: %d %s", r.status, r.body)
	}
	for _, path := range []string{"/rest/commit", "/rest/rollback", "/rest/safe-mode", "/rest/commit/confirm", "/rest/session", "/rest/candidate", "/rest/safe-mode/heartbeat", "/rest/export", "/rest/import"} {
		if r := b.call("POST", path, `{"bogus":true}`, ch(c)); r.status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", path, r.status, r.body)
		}
	}
	// A misspelt acknowledge must not read as no acknowledge.
	if r := b.call("POST", "/rest/commit", `{"acknowledg":["L-1"]}`, ch(c)); r.status != http.StatusBadRequest {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := b.call("GET", "/rest/test/link/wan0", nil, ch(c)); r.status != http.StatusOK {
		t.Fatalf("%d", r.status)
	}
	if d := b.call("GET", "/rest/diff", nil, ch(c)).json(t); d["pending"] != float64(0) {
		t.Errorf("a refused write changed the candidate: %v", d)
	}
}

// T-SCHEMA-1 on import and restore.
func TestUnknownFieldsAreRefusedOnImport(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	c := b.candidate("alice")
	good := b.call("POST", "/rest/export", map[string]any{"format": "json"}, nil).body
	if r := b.call("POST", "/rest/import", map[string]any{"doc": json.RawMessage(good)}, ch(c)); r.status != http.StatusOK {
		t.Fatalf("control: %d %s", r.status, r.body)
	}
	// Spoil a valid document, one way at a time.
	var doc map[string]any
	if err := json.Unmarshal(good, &doc); err != nil {
		t.Fatal(err)
	}
	spoil := func(f func(map[string]any)) json.RawMessage {
		var d map[string]any
		json.Unmarshal(good, &d)
		f(d)
		out, _ := json.Marshal(d)
		return out
	}
	rows := func(d map[string]any) []any { return d["objects"].(map[string]any)["/test/link"].([]any) }
	cases := map[string]json.RawMessage{
		"unknown top-level key": spoil(func(d map[string]any) { d["extra"] = true }),
		"unknown object":        spoil(func(d map[string]any) { d["objects"].(map[string]any)["/no/such"] = []any{} }),
		"unknown row key":       spoil(func(d map[string]any) { rows(d)[0].(map[string]any)["extra"] = 1 }),
		"unknown field":         spoil(func(d map[string]any) { rows(d)[0].(map[string]any)["fields"].(map[string]any)["bogus"] = 1 }),
		"bad value":             spoil(func(d map[string]any) { rows(d)[0].(map[string]any)["fields"].(map[string]any)["mtu"] = 1 }),
		"wrong format":          spoil(func(d map[string]any) { d["format"] = "something-else" }),
		"newer schema":          spoil(func(d map[string]any) { d["schema-version"] = 99 }),
		"bad row id":            spoil(func(d map[string]any) { rows(d)[0].(map[string]any)["id"] = "nope" }),
		"plaintext secret": spoil(func(d map[string]any) {
			d["objects"].(map[string]any)["/test/tunnel"].([]any)[0].(map[string]any)["fields"].(map[string]any)["peer-key"] = "a plain secret"
		}),
	}
	for name, body := range cases {
		c2 := b.candidate("alice")
		r := b.call("POST", "/rest/import", map[string]any{"doc": body}, ch(c2))
		if r.status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
		if d := b.call("GET", "/rest/diff", nil, ch(c2)).json(t); d["pending"] != float64(0) {
			t.Errorf("%s: a refused import staged something", name)
		}
	}
}

// R-04 through the real API: read a row, send it straight back.
func TestFormRoundTripMakesNoDiff(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	c := b.candidate("alice")
	if r := b.call("PATCH", "/rest/test/tunnel/tun0", map[string]any{"peer-key": "a real secret value", "peer-endpoint": "[2001:db8::2]:51820"}, ch(c)); r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.body)
	}
	b.commit(c)

	c2 := b.candidate("alice")
	for _, path := range []string{"/rest/test/link/wan0", "/rest/test/tunnel/tun0", "/rest/test/route/" + esc("2001:db8:1::/48"), "/rest/system/identity", "/rest/test/daemon"} {
		row := b.call("GET", path, nil, nil).body
		for _, method := range []string{"PATCH", "PUT"} {
			r := b.call(method, path, json.RawMessage(row), ch(c2))
			if r.status != http.StatusOK {
				t.Fatalf("%s %s: %d %s", method, path, r.status, r.body)
			}
			if r.json(t)["changed"] != false {
				t.Errorf("%s of what was read from %s counted as a change: %s", method, path, r.body)
			}
		}
	}
	if d := b.call("GET", "/rest/diff", nil, ch(c2)).json(t); d["pending"] != float64(0) {
		t.Errorf("no real change should mean no diff: %v", d)
	}
	r := b.commit(c2)
	if r.json(t)["status"] != commit.StatusNoChange {
		t.Errorf("%s", r.body)
	}
	// Positive control: the same path with a real change is one.
	c3 := b.candidate("alice")
	if r := b.call("PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1400}, ch(c3)); r.json(t)["changed"] != true {
		t.Errorf("%s", r.body)
	}
}

// Candidates through the socket: they outlive the connection that made them, and
// reads through one see the merged view.
func TestCandidateViewsAndReattach(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	c := b.candidate("alice")
	b.call("PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1400}, ch(c))
	if got := b.call("GET", "/rest/test/link/wan0", nil, nil).json(t); got["mtu"] != nil {
		t.Errorf("reads default to running, and this has a pending value: %v", got)
	}
	if got := b.call("GET", "/rest/test/link/wan0", nil, ch(c)).json(t); got["mtu"] != float64(1400) {
		t.Errorf("a candidate read should show the pending value: %v", got)
	}
	list := b.call("GET", "/rest/candidate", nil, nil).json(t)["candidates"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["id"] != c {
		t.Errorf("%v", list)
	}
	if list := b.call("GET", "/rest/candidate", nil, hdr{"X-Test-User": "bob"}).json(t)["candidates"].([]any); len(list) != 0 {
		t.Errorf("another user sees it: %v", list)
	}
	if r := b.call("GET", "/rest/test/link/wan0", nil, hdr{"X-Test-User": "bob", api.HeaderCandidate: c}); r.status != http.StatusNotFound {
		t.Errorf("another user reads through it: %d", r.status)
	}
	if r := b.call("POST", "/rest/commit", map[string]any{}, hdr{"X-Test-User": "bob", api.HeaderCandidate: c}); r.status != http.StatusNotFound {
		t.Errorf("another user commits it: %d %s", r.status, r.body)
	}
}

func TestEffectiveViewShowsProvenance(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	c := b.candidate("alice")
	b.call("POST", "/rest/test/grant", map[string]any{"name": "g", "owner": "vpn", "tunnel": "tun0", "fields": []string{"address"}}, ch(c))
	b.call("PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1400}, ch(c))
	b.commit(c)
	r := b.call("PATCH", "/rest/managed/test/tunnel/tun0", map[string]any{"address": "2001:DB8::5/64"}, hdr{"X-Test-Owner": "vpn"})
	if r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.body)
	}
	link := b.call("GET", "/rest/test/link/wan0?view=effective", nil, nil).json(t)["fields"].(map[string]any)
	if f := link["mtu"].(map[string]any); f["value"] != float64(1400) || f["provenance"] != "config" {
		t.Errorf("%v", f)
	}
	if f := link["speed"].(map[string]any); f["value"] != "auto" || f["provenance"] != "default" {
		t.Errorf("%v", f)
	}
	tun := b.call("GET", "/rest/test/tunnel/tun0?view=effective", nil, nil).json(t)["fields"].(map[string]any)
	if f := tun["address"].(map[string]any); f["value"] != "2001:db8::5/64" || f["provenance"] != "managed:vpn" {
		t.Errorf("%v", f)
	}
	if f := tun["parent"].(map[string]any); f["shown"] != "wan0" {
		t.Errorf("a reference is stored by id and shown by name: %v", f)
	}
	// A managed write needs an owner, and a claim.
	if r := b.call("PATCH", "/rest/managed/test/tunnel/tun0", map[string]any{"address": "2001:db8::6/64"}, nil); r.status != http.StatusForbidden {
		t.Errorf("%d", r.status)
	}
	if r := b.call("PATCH", "/rest/managed/test/tunnel/tun0", map[string]any{"bogus": 1}, hdr{"X-Test-Owner": "vpn"}); r.status != http.StatusBadRequest {
		t.Errorf("%d", r.status)
	}
}

// IPv6 addresses in the path: colons and an escaped slash, any spelling.
func TestIPv6Selectors(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	for _, sel := range []string{"2001:db8:1::/48", "2001:DB8:1::/48", "2001:0db8:0001:0::/48"} {
		r := b.call("GET", "/rest/test/route/"+esc(sel), nil, nil)
		if r.status != http.StatusOK || r.json(t)["dst"] != "2001:db8:1::/48" {
			t.Errorf("%s: %d %s", sel, r.status, r.body)
		}
		if st := b.call("GET", "/rest/test/route/"+esc(sel)+"/status", nil, nil); st.status != http.StatusOK || st.json(t)["active"] != true {
			t.Errorf("status %s: %d %s", sel, st.status, st.body)
		}
	}
	if r := b.call("GET", "/rest/test/route/"+esc("2001:db8:2::/48"), nil, nil); r.status != http.StatusNotFound {
		t.Errorf("control: another prefix: %d", r.status)
	}
	// A respelt write is no change, and a zone is refused here, and accepted where allowed.
	c := b.candidate("alice")
	sel := esc("2001:DB8:1::/48")
	if r := b.call("PATCH", "/rest/test/route/"+sel, map[string]any{"dst": "2001:0DB8:1:0::/48"}, ch(c)); r.status != 200 || r.json(t)["changed"] != false {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := b.call("PATCH", "/rest/test/route/"+sel, map[string]any{"dst": "fe80::%eth0/64"}, ch(c)); r.status != 400 {
		t.Errorf("a zone in a prefix: %d %s", r.status, r.body)
	}
	if r := b.call("PATCH", "/rest/test/route/"+sel, map[string]any{"gateway": "FE80::1%eth0"}, ch(c)); r.status != 200 {
		t.Errorf("a zone in a next hop: %d %s", r.status, r.body)
	}
	if r := b.call("PATCH", "/rest/test/tunnel/tun0", map[string]any{"peer-endpoint": "2001:db8::1:51820"}, ch(c)); r.status != 400 {
		t.Errorf("an unbracketed IPv6 endpoint: %d %s", r.status, r.body)
	}
	if r := b.call("PATCH", "/rest/test/tunnel/tun0", map[string]any{"peer-endpoint": "[2001:DB8::1]:51820"}, ch(c)); r.status != 200 {
		t.Errorf("%d %s", r.status, r.body)
	}
	b.commit(c)
	if o, _ := b.Kernel.Object("tunnel/tun0"); o.Attrs["endpoint"] != "[2001:db8::1]:51820" {
		t.Errorf("the kernel got %q", o.Attrs["endpoint"])
	}
	if o, _ := b.Kernel.Object("route/2001:db8:1::/48"); o.Attrs["gateway"] != "fe80::1%eth0" {
		t.Errorf("the kernel got %q", o.Attrs["gateway"])
	}
	// Removing by another spelling works, too.
	c2 := b.candidate("alice")
	if r := b.call("DELETE", "/rest/test/route/"+esc("2001:0db8:1::/48"), nil, ch(c2)); r.status != 200 {
		t.Errorf("%d %s", r.status, r.body)
	}
	b.commit(c2)
	if _, ok := b.Kernel.Object("route/2001:db8:1::/48"); ok {
		t.Error("the route should be gone")
	}
}

// Export then import, on the same box and on a new one, with IPv6 throughout.
func TestExportImportRoundTrip(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	c := b.candidate("alice")
	b.call("PATCH", "/rest/test/tunnel/tun0", map[string]any{
		"peer-endpoint": "[2001:DB8::2]:51820",
		"address":       "2001:DB8:0::1/64",
		"dns":           []string{"2001:DB8::53", "192.0.2.53"},
	}, ch(c))
	b.call("POST", "/rest/test/policy", map[string]any{"name": "p", "action": "drop", "source-range": "2001:DB8::1-2001:db8:0::ff"}, ch(c))
	b.commit(c)
	doc := b.call("GET", "/rest/export?format=json", nil, nil).body

	// The same box: nothing to do.
	c2 := b.candidate("alice")
	if r := b.call("POST", "/rest/import", map[string]any{"doc": json.RawMessage(doc)}, ch(c2)); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if d := b.call("GET", "/rest/diff", nil, ch(c2)).json(t); d["pending"] != float64(0) {
		t.Errorf("importing what's running should change nothing: %v", d)
	}

	// A new box: it arrives, and after committing, the export is byte for byte the same.
	other := newBox(t)
	c3 := other.candidate("alice")
	if r := other.call("POST", "/rest/import", map[string]any{"doc": json.RawMessage(doc)}, ch(c3)); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	other.commit(c3)
	if again := other.call("GET", "/rest/export?format=json", nil, nil).body; !bytes.Equal(doc, again) {
		t.Errorf("the round trip changed something\n was %s\n now %s", doc, again)
	}
	if o, ok := other.Kernel.Object("tunnel/tun0"); !ok || o.Attrs["endpoint"] != "[2001:db8::2]:51820" {
		t.Errorf("%+v", o)
	}

	// The text form: canonical addresses, brackets, references by name, dependency order.
	text := string(b.call("GET", "/rest/export?format=cli", nil, nil).body)
	for _, want := range []string{
		"/test/route add dst=2001:db8:1::/48 via=tun0",
		"peer-endpoint=[2001:db8::2]:51820",
		"address=2001:db8::1/64",
		"dns=2001:db8::53,192.0.2.53",
		"source-range=2001:db8::1-2001:db8::ff",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the text export lacks %q:\n%s", want, text)
		}
	}
	if strings.Index(text, "/test/link add") > strings.Index(text, "/test/tunnel add") || strings.Index(text, "/test/tunnel add") > strings.Index(text, "/test/route add") {
		t.Errorf("the text export isn't in dependency order:\n%s", text)
	}
	if strings.Contains(strings.ToLower(text), "2001:db8:0") {
		t.Errorf("a non-canonical address leaked into the export:\n%s", text)
	}
}

func TestImportKeepsLocalNodeSpecificFields(t *testing.T) {
	src := newBox(t)
	c := src.candidate("alice")
	src.call("PATCH", "/rest/system/identity", map[string]any{"name": "box-a"}, ch(c))
	src.call("PATCH", "/rest/test/daemon", map[string]any{"node-id": "a", "log-level": "debug"}, ch(c))
	src.commit(c)
	doc := src.call("GET", "/rest/export?format=json", nil, nil).body

	dst := newBox(t)
	c2 := dst.candidate("alice")
	dst.call("PATCH", "/rest/system/identity", map[string]any{"name": "box-b"}, ch(c2))
	dst.call("PATCH", "/rest/test/daemon", map[string]any{"node-id": "b"}, ch(c2))
	dst.commit(c2)

	c3 := dst.candidate("alice")
	r := dst.call("POST", "/rest/import", map[string]any{"doc": json.RawMessage(doc), "keep-node-specific": true}, ch(c3))
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	dst.commit(c3)
	if got := dst.call("GET", "/rest/system/identity", nil, nil).json(t)["name"]; got != "box-b" {
		t.Errorf("this box's own name should stay: %v", got)
	}
	d := dst.call("GET", "/rest/test/daemon", nil, nil).json(t)
	if d["node-id"] != "b" {
		t.Errorf("node-id: %v", d["node-id"])
	}
	if d["log-level"] != "debug" {
		t.Errorf("control: ordinary fields should come across: %v", d)
	}
}

// T-SCHEMA-2: every object has working REST endpoints, generated and exercised.
func TestEveryObjectHasWorkingEndpoints(t *testing.T) {
	b := newBox(t)
	var meta struct {
		Objects []struct {
			Path string `json:"path"`
			Kind string `json:"kind"`
			Key  string `json:"key"`
		} `json:"objects"`
	}
	if err := json.Unmarshal(b.call("GET", "/rest/schema", nil, nil).body, &meta); err != nil {
		t.Fatal(err)
	}
	if len(meta.Objects) < 2 {
		t.Fatalf("%+v", meta)
	}
	reg := b.Registry
	for _, m := range meta.Objects {
		o := reg.Object(m.Path)
		t.Run(m.Path, func(t *testing.T) {
			// A fresh box each, as examples would otherwise collide on their keys.
			b := newBox(t)
			base := "/rest" + m.Path
			if r := b.call("GET", base, nil, nil); r.status != 200 {
				t.Fatalf("GET: %d %s", r.status, r.body)
			}
			if o.View {
				// A view has no rows of its own to write: a write is refused, and reading is
				// all there is.
				if r := b.call("POST", base, map[string]any{}, ch(b.candidate("alice"))); r.status != 400 {
					t.Errorf("POST to a view: %d", r.status)
				}
				return
			}
			if o.Personal {
				// The user's own, in effect when written: no candidate, and nothing to commit.
				f, v, ok := exampleChange(reg, m.Path)
				if !ok {
					t.Fatal("no example change")
				}
				if r := b.call("PATCH", base, map[string]any{f: json.RawMessage(v)}, nil); r.status != 200 || !strings.Contains(string(r.body), f) {
					t.Errorf("PATCH: %d %s", r.status, r.body)
				}
				if r := b.call("GET", base, nil, nil); !strings.Contains(string(r.body), f) {
					t.Errorf("GET after: %s", r.body)
				}
				if r := b.call("POST", base, map[string]any{}, ch(b.candidate("alice"))); r.status == 200 || r.status == 201 {
					t.Errorf("POST: %d", r.status)
				}
				return
			}
			c := b.candidate("alice")
			if m.Path == system.UserPath {
				// Removing the last administrator is refused, so another one stays.
				b.call("POST", base, map[string]any{"name": "keeper", "group": "full", "allowed-address": []any{"192.0.2.0/24"}}, ch(c))
			}
			if m.Kind == "singleton" {
				if r := b.call("GET", base+"/status", nil, nil); r.status != 200 {
					t.Errorf("status: %d", r.status)
				}
				if r := b.call("POST", base, map[string]any{}, ch(c)); r.status != 405 {
					t.Errorf("POST: %d", r.status)
				}
				if r := b.call("DELETE", base, nil, ch(c)); r.status != 405 {
					t.Errorf("DELETE: %d", r.status)
				}
				if f, v, ok := exampleChange(reg, m.Path); ok {
					if r := b.call("PATCH", base, map[string]any{f: json.RawMessage(v)}, ch(c)); r.status != 200 {
						t.Errorf("PATCH: %d %s", r.status, r.body)
					}
					if r := b.call("PUT", base, map[string]any{f: json.RawMessage(v)}, ch(c)); r.status != 200 {
						t.Errorf("PUT: %d %s", r.status, r.body)
					}
					r := b.call("POST", "/rest/commit", map[string]any{"message": "t"}, ch(c))
					if m.Path == system.SSHServicePath {
						// A-128: this changes how management is reached, so it needs a confirm,
						// and the same commit with one is the control.
						if r.status != 409 || !strings.Contains(string(r.body), "E-CONFIRM-1") {
							t.Fatalf("an ssh change without a confirm: %d %s", r.status, r.body)
						}
						r = b.call("POST", "/rest/commit", map[string]any{"message": "t", "confirm": "5m"}, ch(c))
						if r.status == 200 {
							b.call("POST", "/rest/commit/confirm", map[string]any{}, nil)
						}
					}
					if r.json(t)["status"] != commit.StatusApplied {
						t.Errorf("%s", r.body)
					}
				}
				return
			}
			body := exampleBody(t, b, reg, o.Path, c)
			r := b.call("POST", base, body, ch(c))
			if r.status != 201 {
				t.Fatalf("POST: %d %s", r.status, r.body)
			}
			id := r.json(t)["id"].(string)
			if r := b.call("GET", base+"/"+id, nil, ch(c)); r.status != 200 {
				t.Errorf("GET through the candidate: %d", r.status)
			}
			if r := b.commit(c); r.json(t)["status"] != commit.StatusApplied {
				t.Fatalf("%s", r.body)
			}
			if r := b.call("GET", base+"/"+id, nil, nil); r.status != 200 {
				t.Errorf("GET after commit: %d", r.status)
			}
			if r := b.call("GET", base+"/"+id+"?view=effective", nil, nil); r.status != 200 {
				t.Errorf("GET effective: %d", r.status)
			}
			st := b.call("GET", base+"/"+id+"/status", nil, nil)
			if st.status != 200 {
				t.Errorf("status: %d", st.status)
			}
			// Status reports only fields the schema declares, so generated surfaces
			// and trigger conditions can rely on the list.
			for name := range st.json(t) {
				if !slices.ContainsFunc(o.Status, func(f schema.StatusField) bool { return f.Name == name }) {
					t.Errorf("status field %s isn't declared", name)
				}
			}
			for _, f := range o.Status {
				// A typed value that is not known is left out, and its help says so (A-3462).
				if _, ok := st.json(t)[f.Name]; !ok && !strings.Contains(strings.ToLower(f.Help), "left out") {
					t.Errorf("status field %s is declared and wasn't reported", f.Name)
				}
			}
			c2 := b.candidate("alice")
			if f, v, ok := exampleChange(reg, m.Path); ok {
				if r := b.call("PATCH", base+"/"+id, map[string]any{f: json.RawMessage(v)}, ch(c2)); r.status != 200 {
					t.Errorf("PATCH: %d %s", r.status, r.body)
				}
			}
			if r := b.call("PUT", base+"/"+id, body, ch(c2)); r.status != 200 {
				t.Errorf("PUT: %d %s", r.status, r.body)
			}
			if m.Kind == "ordered" {
				if r := b.call("POST", base+"/"+id+"/move", map[string]any{}, ch(c2)); r.status != 200 {
					t.Errorf("move: %d %s", r.status, r.body)
				}
			} else if r := b.call("POST", base+"/"+id+"/move", map[string]any{}, ch(c2)); r.status != 404 {
				t.Errorf("move on an unordered object: %d", r.status)
			}
			if r := b.call("DELETE", base+"/"+id, nil, ch(c2)); r.status != 200 {
				t.Errorf("DELETE: %d %s", r.status, r.body)
			}
			if r := b.commit(c2); r.status != 200 {
				t.Errorf("%s", r.body)
			}
			if r := b.call("GET", base+"/"+id, nil, nil); r.status != 404 {
				t.Errorf("the row should be gone: %d", r.status)
			}
		})
	}
}

func exampleChange(reg *registry, path string) (string, []byte, bool) {
	f, v, ok := schema.ExampleChange(reg.Object(path))
	if !ok {
		return "", nil, false
	}
	return f.Name, []byte(v.String()), true
}

// T-SCHEMA-4: OpenAPI is served by the box, and its examples work against the box. This
// reads only the served document, so it tests what a real client would see.
func TestOpenAPIIsServedAndItsExamplesWork(t *testing.T) {
	b := newBox(t)
	var d map[string]any
	r := b.call("GET", "/rest/openapi.json", nil, nil)
	if r.status != 200 {
		t.Fatalf("%d", r.status)
	}
	if err := json.Unmarshal(r.body, &d); err != nil {
		t.Fatal(err)
	}
	if v := d["openapi"]; v != "3.1.0" {
		t.Errorf("version: %v", v)
	}
	paths := d["paths"].(map[string]any)
	schemas := d["components"].(map[string]any)["schemas"].(map[string]any)

	// Structure: every $ref resolves, every path parameter is declared, and operation
	// ids are unique, so a generator can consume it.
	checkRefs(t, d, d)
	seen := map[string]bool{}
	for p, item := range paths {
		for method, raw := range item.(map[string]any) {
			if method == "parameters" {
				continue
			}
			op := raw.(map[string]any)
			id, _ := op["operationId"].(string)
			if id == "" || seen[id] {
				t.Errorf("%s %s: operationId %q missing or repeated", method, p, id)
			}
			seen[id] = true
			if op["responses"] == nil {
				t.Errorf("%s %s has no responses", method, p)
			}
			var declared []string
			collect := func(list any) {
				for _, q := range asList(list) {
					if m := q.(map[string]any); m["in"] == "path" {
						declared = append(declared, m["name"].(string))
					}
				}
			}
			collect(op["parameters"])
			collect(item.(map[string]any)["parameters"])
			for _, name := range regexp.MustCompile(`\{(\w+)\}`).FindAllStringSubmatch(p, -1) {
				if !slices.Contains(declared, name[1]) {
					t.Errorf("%s %s: path parameter %s isn't declared", method, p, name[1])
				}
			}
		}
	}

	// Every object in the schema has its paths, and strict bodies.
	for _, want := range []string{"/rest/system/identity", "/rest/test/link", "/rest/test/link/{selector}", "/rest/test/link/{selector}/status", "/rest/test/policy/{selector}/move", "/rest/commit", "/rest/safe-mode", "/rest/history", "/rest/openapi.json"} {
		if paths[want] == nil {
			t.Errorf("%s isn't in the document", want)
		}
	}
	if s := schemas["SystemIdentity"].(map[string]any); s["additionalProperties"] != false {
		t.Errorf("unknown fields are errors, and the document should say so: %v", s)
	}
	name := schemas["SystemIdentity"].(map[string]any)["properties"].(map[string]any)["name"].(map[string]any)
	if name["default"] != "flintwall" || name["x-flintwall-impact"] != "live" || name["x-flintwall-node-specific"] != true {
		t.Errorf("field metadata: %v", name)
	}
	mtu := schemas["TestLink"].(map[string]any)["properties"].(map[string]any)["mtu"].(map[string]any)
	if mtu["minimum"] != float64(68) || mtu["maximum"] != float64(9000) || mtu["x-flintwall-unit"] != "bytes" {
		t.Errorf("field metadata: %v", mtu)
	}
	if st := paths["/rest/test/link/{selector}/status"].(map[string]any)["get"].(map[string]any)["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)["properties"].(map[string]any); st["running"].(map[string]any)["x-flintwall-watchable"] != true {
		t.Errorf("watchable status: %v", st)
	}

	// Run the examples, in an order that makes references resolve: for each collection,
	// the rows its reference fields need are made first, from their own examples.
	made := map[string]string{}
	var ensure func(p string) string
	exampleOf := func(p string) map[string]any {
		op := paths["/rest"+p].(map[string]any)["post"].(map[string]any)
		ex := op["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["example"]
		return ex.(map[string]any)
	}
	objectSchema := func(p string) map[string]any {
		return schemas[schemaNameOf(p)].(map[string]any)
	}
	substitute := func(p string, body map[string]any) map[string]any {
		props := objectSchema(p)["properties"].(map[string]any)
		out := map[string]any{}
		for k, v := range body {
			out[k] = v
			if target, ok := props[k].(map[string]any)["x-flintwall-ref"].(string); ok {
				out[k] = ensure(target)
			}
		}
		return out
	}
	ensure = func(p string) string {
		if id, ok := made[p]; ok {
			return id
		}
		body := substitute(p, exampleOf(p))
		c := b.candidate("alice")
		r := b.call("POST", "/rest"+p, body, ch(c))
		if r.status != 201 {
			t.Fatalf("the POST example for %s: %d %s", p, r.status, r.body)
		}
		id := r.json(t)["id"].(string)
		if cr := b.call("POST", "/rest/commit", map[string]any{}, ch(c)); cr.status != 200 {
			t.Fatalf("the POST example for %s doesn't commit: %d %s", p, cr.status, cr.body)
		}
		made[p] = id
		return id
	}
	ran := 0
	for p, item := range paths {
		rest, ok := strings.CutPrefix(p, "/rest")
		if !ok || strings.Contains(p, "{") || schemas[schemaNameOf(rest)] == nil {
			continue
		}
		m := item.(map[string]any)
		if m["post"] != nil {
			ensure(rest)
			ran++
			if get := b.call("GET", p, nil, nil); get.status != 200 {
				t.Errorf("GET %s: %d", p, get.status)
			}
			// PATCH example, on the row just made.
			rowPath := p + "/{selector}"
			ex := paths[rowPath].(map[string]any)["patch"].(map[string]any)["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["example"]
			c := b.candidate("alice")
			if r := b.call("PATCH", p+"/"+made[rest], substitute(rest, ex.(map[string]any)), ch(c)); r.status != 200 {
				t.Errorf("the PATCH example for %s: %d %s", p, r.status, r.body)
			}
			if r := b.call("POST", "/rest/commit", map[string]any{}, ch(c)); r.status != 200 {
				t.Errorf("the PATCH example for %s doesn't commit: %d %s", p, r.status, r.body)
			}
			ran++
		} else if m["patch"] != nil {
			ex := m["patch"].(map[string]any)["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["example"]
			c := b.candidate("alice")
			if r := b.call("PATCH", p, ex, ch(c)); r.status != 200 {
				t.Errorf("the PATCH example for %s: %d %s", p, r.status, r.body)
			}
			body := map[string]any{}
			if rest == system.SSHServicePath {
				// A-128: it changes how management is reached, so it commits with a confirm.
				body["confirm"] = "5m"
			}
			if r := b.call("POST", "/rest/commit", body, ch(c)); r.status != 200 {
				t.Errorf("the PATCH example for %s doesn't commit: %d %s", p, r.status, r.body)
			}
			if body["confirm"] != nil {
				// The example change is the first field now, which may not be one that changes how management is
				// reached: then nothing waits for a confirm, and that is no fault.
				if r := b.call("POST", "/rest/commit/confirm", map[string]any{}, nil); r.status != 200 && r.status != 409 {
					t.Errorf("confirm: %d %s", r.status, r.body)
				}
			}
			ran++
		}
	}
	if ran < 6 {
		t.Errorf("only %d examples ran: this test isn't testing them", ran)
	}
	// The control endpoints' examples, too.
	c := b.candidate("alice")
	commitEx := paths["/rest/commit"].(map[string]any)["post"].(map[string]any)["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["example"]
	if r := b.call("POST", "/rest/commit", commitEx, ch(c)); r.status != 200 {
		t.Errorf("the commit example: %d %s", r.status, r.body)
	}
	rollbackEx := paths["/rest/rollback"].(map[string]any)["post"].(map[string]any)["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["example"]
	// The example box has users and keys in it by now, so the rollback to the start changes who can log
	// in: it stops for the acknowledgement (W-USER-2), which is itself checked, then goes with it.
	if r := b.call("POST", "/rest/rollback", rollbackEx, nil); r.status != http.StatusConflict || !strings.Contains(string(r.body), "W-USER-2") {
		t.Errorf("the rollback example over users: %d %s", r.status, r.body)
	}
	acked := map[string]any{}
	for k, v := range rollbackEx.(map[string]any) {
		acked[k] = v
	}
	acked["acknowledge"] = []any{"W-USER-2"}
	if r := b.call("POST", "/rest/rollback", acked, nil); r.status != 200 {
		t.Errorf("the rollback example: %d %s", r.status, r.body)
	}
}

func schemaNameOf(path string) string {
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '-' })
	for i, p := range parts {
		parts[i] = strings.ToUpper(p[:1]) + p[1:]
	}
	return strings.Join(parts, "")
}

func asList(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return nil
}

func checkRefs(t *testing.T, root, node any) {
	t.Helper()
	switch n := node.(type) {
	case map[string]any:
		if ref, ok := n["$ref"].(string); ok {
			cur := root
			for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
				m, ok := cur.(map[string]any)
				if !ok || m[part] == nil {
					t.Errorf("$ref %s doesn't resolve", ref)
					return
				}
				cur = m[part]
			}
		}
		for _, v := range n {
			checkRefs(t, root, v)
		}
	case []any:
		for _, v := range n {
			checkRefs(t, root, v)
		}
	}
}

const planted = "PLANTED-s3cr3t-value-7f3a91"

func planted2(n int) string { return fmt.Sprintf("%s-%d", planted, n) }

// allForms is what a leak could look like.
func allForms(s string) [][]byte {
	return [][]byte{
		[]byte(s),
		[]byte(base64.StdEncoding.EncodeToString([]byte(s))),
		[]byte(base64.RawStdEncoding.EncodeToString([]byte(s))),
		[]byte(base64.URLEncoding.EncodeToString([]byte(s))),
		[]byte(hex.EncodeToString([]byte(s))),
		[]byte(strings.ToUpper(hex.EncodeToString([]byte(s)))),
		[]byte(reverse(s)),
	}
}

func reverse(s string) string {
	b := []byte(s)
	slices.Reverse(b)
	return string(b)
}

func searchFiles(t *testing.T, root, needle string) []string {
	t.Helper()
	var hits []string
	forms := allForms(needle)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, f := range forms {
			if bytes.Contains(data, f) {
				hits = append(hits, p)
				break
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hits
}

func searchBytes(data []byte, needle string) bool {
	for _, f := range allForms(needle) {
		if bytes.Contains(data, f) {
			return true
		}
	}
	return false
}

// T-SECRET-1: plant dummy secrets through every surface, then search everything written
// to disk, every API response and all logging. Zero hits.
func TestPlantedSecretsAppearNowhere(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	var values []string

	// The normal set command.
	c := b.candidate("alice")
	values = append(values, planted2(1))
	r := b.call("PATCH", "/rest/test/tunnel/tun0", map[string]any{"peer-key": planted2(1)}, ch(c))
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	// Diff, preview, and the commit itself.
	b.call("GET", "/rest/diff", nil, ch(c))
	b.call("POST", "/rest/commit", map[string]any{"dry-run": true}, ch(c))
	b.commit(c)

	// A new row carrying one, with an IPv6 endpoint beside it.
	c = b.candidate("alice")
	values = append(values, planted2(2))
	if r := b.call("POST", "/rest/test/tunnel", map[string]any{"name": "tun1", "parent": "wan0", "peer-endpoint": "[2001:db8::2]:1", "peer-key": planted2(2)}, ch(c)); r.status != 201 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	b.commit(c)

	// Replacing one: both old and new must stay out of everything.
	c = b.candidate("alice")
	values = append(values, planted2(3))
	b.call("PATCH", "/rest/test/tunnel/tun0", map[string]any{"peer-key": planted2(3)}, ch(c))
	b.commit(c)

	// A value in a candidate that's never committed, then discarded.
	c = b.candidate("alice")
	values = append(values, planted2(4))
	b.call("PATCH", "/rest/test/tunnel/tun1", map[string]any{"peer-key": planted2(4)}, ch(c))
	b.call("GET", "/rest/test/tunnel/tun1", nil, ch(c))
	b.call("POST", "/rest/discard", map[string]any{}, ch(c))

	// Mistakes: a misspelt field, a secret in the wrong field, a bad type, bad JSON. These
	// are where values leak in error messages.
	c = b.candidate("alice")
	for _, mistake := range []map[string]any{
		{"peer-kee": planted2(5)},
		{"peer-endpoint": planted2(6)},
		{"address": planted2(7)},
		{"dns": []string{planted2(8)}},
		{"parent": planted2(9)},
		{"peer-key": map[string]any{"secret-ref": planted2(10)}},
		{"peer-key": 12345, "name": planted2(11)},
	} {
		for _, v := range mistake {
			switch x := v.(type) {
			case string:
				values = append(values, x)
			}
		}
		if r := b.call("PATCH", "/rest/test/tunnel/tun0", mistake, ch(c)); r.status < 400 {
			t.Errorf("%v should be refused: %d %s", mistake, r.status, r.body)
		}
	}
	values = append(values, planted2(12))
	b.call("PATCH", "/rest/test/tunnel/tun0", `{"peer-key": "`+planted2(12)+`"`, ch(c))
	values = append(values, planted2(13))
	b.call("POST", "/rest/commit", `{"message": 5, "bogus": "`+planted2(13)+`"}`, ch(c))

	// The managed layer.
	c = b.candidate("alice")
	b.call("POST", "/rest/test/grant", map[string]any{"name": "g", "owner": "vpn", "tunnel": "tun1", "fields": []string{"peer-key"}}, ch(c))
	b.commit(c)
	values = append(values, planted2(14))
	if r := b.call("PATCH", "/rest/managed/test/tunnel/tun1", map[string]any{"peer-key": planted2(14)}, hdr{"X-Test-Owner": "vpn"}); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}

	// Rollback, safe mode, history, status, exports.
	rev := int(b.call("GET", "/rest/status", nil, nil).json(t)["running"].(float64))
	b.call("POST", "/rest/rollback", map[string]any{"to": rev - 1}, nil)
	sess := b.call("POST", "/rest/session", map[string]any{}, nil).json(t)["id"].(string)
	sh := hdr{api.HeaderSession: sess}
	b.call("POST", "/rest/safe-mode", map[string]any{"action": "on"}, sh)
	c = b.candidate("alice")
	sc := hdr{api.HeaderSession: sess, api.HeaderCandidate: c}
	values = append(values, planted2(15))
	b.call("PATCH", "/rest/test/tunnel/tun0", map[string]any{"peer-key": planted2(15)}, sc)
	b.call("POST", "/rest/commit", map[string]any{}, sc)
	b.call("POST", "/rest/safe-mode", map[string]any{"action": "discard"}, sh)

	// With a passphrase, an export carries the secrets, encrypted.
	const passphrase = "a long export passphrase"
	sealed := b.call("POST", "/rest/export", map[string]any{"format": "json", "passphrase": passphrase}, nil)
	if sealed.status != 200 {
		t.Fatalf("%d %s", sealed.status, sealed.body)
	}
	// Restoring that on another box must work, and leave nothing there in the clear.
	other := newBox(t)
	oc := other.candidate("alice")
	if r := other.call("POST", "/rest/import", map[string]any{"doc": json.RawMessage(sealed.body)}, ch(oc)); r.status == 200 {
		t.Error("a sealed export should refuse to load with no passphrase")
	}
	if r := other.call("POST", "/rest/import", map[string]any{"doc": json.RawMessage(sealed.body), "passphrase": "the wrong passphrase"}, ch(oc)); r.status == 200 {
		t.Error("a sealed export should refuse the wrong passphrase")
	}
	if r := other.call("POST", "/rest/import", map[string]any{"doc": json.RawMessage(sealed.body), "passphrase": passphrase}, ch(oc)); r.status != 200 {
		t.Fatalf("restore: %d %s", r.status, r.body)
	}
	other.commit(oc)
	o, ok := other.Kernel.Object("tunnel/tun0")
	if !ok || o.Attrs["key-ref"] == "" {
		t.Fatalf("the restored tunnel has no key: %+v", o)
	}

	// T-SECRET-2: every read endpoint in the OpenAPI document, on the live box.
	sweepEndpoints(t, b)

	// Positive controls: the secrets really are stored, and the search really finds things.
	tun, _ := b.Kernel.Object("tunnel/tun0")
	if tun.Attrs["key-hash"] == "" {
		t.Error("control: the kernel should have received a key")
	}
	if got, err := b.Engine.Secrets().Get(tun.Attrs["key-ref"]); err != nil || !strings.HasPrefix(string(got), planted) {
		t.Errorf("control: the store should hold the planted value: %v %q", err, got)
	}
	canary := filepath.Join(b.Dir, "canary")
	if err := os.WriteFile(canary, []byte(base64.StdEncoding.EncodeToString([]byte(planted))), 0o600); err != nil {
		t.Fatal(err)
	}
	if hits := searchFiles(t, b.Dir, planted); len(hits) != 1 {
		t.Errorf("control: the search should find the canary: %v", hits)
	}
	os.Remove(canary)
	if !searchBytes([]byte("x"+planted+"x"), planted) {
		t.Error("control: searchBytes is broken")
	}

	// The search itself.
	for _, v := range values {
		for _, box := range []*box{b, other} {
			if hits := searchFiles(t, box.Dir, v); len(hits) != 0 {
				t.Errorf("%s is on disk in %v", v, hits)
			}
			if searchBytes(box.seen.Bytes(), v) {
				i := bytes.Index(box.seen.Bytes(), []byte(v))
				start := max(i-200, 0)
				t.Errorf("%s is in an API response: ...%s", v, box.seen.Bytes()[start:min(i+80, box.seen.Len())])
			}
			if searchBytes(box.logs.Bytes(), v) {
				t.Errorf("%s is in the logs", v)
			}
			for _, e := range box.Audit() {
				data, _ := json.Marshal(e)
				if searchBytes(data, v) {
					t.Errorf("%s is in the audit log: %s", v, data)
				}
			}
		}
	}
	// And the passphrase, which is a secret too.
	for _, box := range []*box{b, other} {
		if hits := searchFiles(t, box.Dir, passphrase); len(hits) != 0 {
			t.Errorf("the passphrase is on disk in %v", hits)
		}
		if searchBytes(box.seen.Bytes(), passphrase) {
			t.Error("the passphrase is in an API response")
		}
		if searchBytes(box.logs.Bytes(), passphrase) {
			t.Error("the passphrase is in the logs")
		}
	}
}

// sweepEndpoints GETs every path in the served document, so a new endpoint is covered as
// soon as it exists (T-SECRET-2). Every response goes into what's searched.
func sweepEndpoints(t *testing.T, b *box) {
	t.Helper()
	var d map[string]any
	if err := json.Unmarshal(b.call("GET", "/rest/openapi.json", nil, nil).body, &d); err != nil {
		t.Fatal(err)
	}
	rows := func(path string) []string {
		var out []string
		r := b.call("GET", path, nil, nil)
		if r.status != 200 {
			return nil
		}
		list, _ := r.json(t)["rows"].([]any)
		for _, x := range list {
			out = append(out, x.(map[string]any)["id"].(string))
		}
		return out
	}
	c := b.candidate("alice")
	b.call("PATCH", "/rest/test/tunnel/tun0", map[string]any{"peer-key": "another value entirely"}, ch(c))
	hc := ch(c)
	paths := d["paths"].(map[string]any)
	var names []string
	for p := range paths {
		names = append(names, p)
	}
	sort.Strings(names)
	count := 0
	for _, p := range names {
		if _, ok := paths[p].(map[string]any)["get"]; !ok {
			continue
		}
		if p == "/rest/session/attach" {
			continue // stays open by design, and holds nothing but a greeting
		}
		targets := []string{p}
		switch {
		case strings.Contains(p, "{selector}"):
			base, _, _ := strings.Cut(p, "/{selector}")
			targets = nil
			for _, id := range rows(base) {
				targets = append(targets, strings.Replace(p, "{selector}", id, 1))
			}
		case strings.Contains(p, "{rev}"):
			targets = nil
			for rev := 1; rev <= 8; rev++ {
				targets = append(targets, strings.Replace(p, "{rev}", fmt.Sprint(rev), 1))
			}
		case strings.Contains(p, "{id}"):
			targets = []string{strings.Replace(p, "{id}", c, 1)}
		case p == "/rest/history/diff":
			targets = []string{p + "?from=1&to=4"}
		}
		for _, target := range targets {
			for _, extra := range []string{"", "?view=effective"} {
				if extra != "" && strings.Contains(target, "?") {
					continue
				}
				r := b.call("GET", target+extra, nil, hc)
				if r.status >= 500 {
					t.Errorf("GET %s: %d %s", target+extra, r.status, r.body)
				}
				count++
			}
		}
	}
	if count < 30 {
		t.Errorf("the sweep made only %d requests: it isn't covering the API", count)
	}
}

func TestSecretsAreWriteOnlyOnReads(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	c := b.candidate("alice")
	b.call("PATCH", "/rest/test/tunnel/tun0", map[string]any{"peer-key": planted}, ch(c))
	b.commit(c)
	row := b.call("GET", "/rest/test/tunnel/tun0", nil, nil).json(t)
	key := row["peer-key"].(map[string]any)
	if key["is-set"] != true || !strings.HasPrefix(key["ref"].(string), "secret:") {
		t.Errorf("%v", key)
	}
	if !strings.HasPrefix(key["fingerprint"].(string), "pub:") {
		t.Errorf("a declared safe fingerprint should show: %v", key)
	}
	// An unset one says so, as there's no value to show.
	row2 := b.call("GET", "/rest/test/tunnel/tun0?view=effective", nil, nil).json(t)["fields"].(map[string]any)
	if row2["peer-key"].(map[string]any)["value"].(map[string]any)["is-set"] != true {
		t.Errorf("%v", row2)
	}
}

func TestSecretEqualToCurrentIsNoChange(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	c := b.candidate("alice")
	b.call("PATCH", "/rest/test/tunnel/tun0", map[string]any{"peer-key": planted}, ch(c))
	b.commit(c)
	c2 := b.candidate("alice")
	if r := b.call("PATCH", "/rest/test/tunnel/tun0", map[string]any{"peer-key": planted}, ch(c2)); r.json(t)["changed"] != false {
		t.Errorf("re-sending the same secret is no change: %s", r.body)
	}
	// Positive control.
	if r := b.call("PATCH", "/rest/test/tunnel/tun0", map[string]any{"peer-key": planted + "x"}, ch(c2)); r.json(t)["changed"] != true {
		t.Errorf("a different secret is a change: %s", r.body)
	}
}

func TestExportWithSecretsNeedsPermissionAndALongPassphrase(t *testing.T) {
	b := newBox(t)
	if r := b.call("POST", "/rest/export", map[string]any{"format": "json", "passphrase": "short"}, nil); r.status != 400 {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := b.call("POST", "/rest/export", map[string]any{"format": "cli", "passphrase": "long enough passphrase"}, nil); r.status != 400 {
		t.Errorf("the CLI format never carries secrets: %d", r.status)
	}
	a := testbox.Admin("alice")
	delete(a.Perms, commit.PermSecrets)
	if _, err := b.Engine.Export(a, "long enough passphrase"); err == nil {
		t.Error("exported secrets with no permission")
	} else {
		var ce *commit.Error
		if !errors.As(err, &ce) || ce.Kind != commit.ErrForbidden {
			t.Errorf("%v", err)
		}
	}
}

func TestSafeModeOverTheAPI(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	alice := b.call("POST", "/rest/session", map[string]any{}, nil).json(t)["id"].(string)
	bob := b.call("POST", "/rest/session", map[string]any{}, hdr{"X-Test-User": "bob"}).json(t)["id"].(string)
	ah, bh := hdr{api.HeaderSession: alice}, hdr{"X-Test-User": "bob", api.HeaderSession: bob}

	// A session belongs to its user.
	if r := b.call("POST", "/rest/safe-mode/heartbeat", map[string]any{}, hdr{"X-Test-User": "bob", api.HeaderSession: alice}); r.status != 401 {
		t.Errorf("someone else's session id: %d", r.status)
	}
	// No session, no safe mode.
	if r := b.call("POST", "/rest/safe-mode", map[string]any{"action": "on"}, nil); r.status != 400 {
		t.Errorf("%d", r.status)
	}
	if r := b.call("POST", "/rest/safe-mode", map[string]any{"action": "on", "timeout": "soon"}, ah); r.status != 400 {
		t.Errorf("%d", r.status)
	}
	if r := b.call("POST", "/rest/safe-mode", map[string]any{"action": "on"}, ah); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if st := b.call("GET", "/rest/safe-mode", nil, nil).json(t)["safe-mode"].(map[string]any); st["owner"] != "alice" || st["checkpoint"] != float64(1) {
		t.Errorf("%v", st)
	}
	if r := b.call("POST", "/rest/safe-mode/heartbeat", map[string]any{}, bh); r.status != 403 {
		t.Errorf("another session's heartbeat: %d", r.status)
	}
	if r := b.call("POST", "/rest/safe-mode/heartbeat", map[string]any{}, ah); r.status != 200 {
		t.Errorf("%d", r.status)
	}
	c := b.candidate("bob")
	b.call("PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1400}, hdr{"X-Test-User": "bob", api.HeaderCandidate: c})
	r := b.call("POST", "/rest/commit", map[string]any{}, hdr{"X-Test-User": "bob", api.HeaderCandidate: c, api.HeaderSession: bob})
	if r.status != 409 || !strings.Contains(string(r.body), "held by alice") {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := b.call("POST", "/rest/safe-mode", map[string]any{"action": "takeover"}, bh); r.status != 200 || r.json(t)["owner"] != "bob" {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := b.call("POST", "/rest/safe-mode", map[string]any{"action": "off"}, ah); r.status != 403 {
		t.Errorf("the old owner turning it off: %d", r.status)
	}
	if r := b.call("POST", "/rest/safe-mode", map[string]any{"action": "off"}, bh); r.status != 200 {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := b.call("POST", "/rest/safe-mode", map[string]any{"action": "explode"}, bh); r.status != 400 {
		t.Errorf("%d", r.status)
	}
}

// Holding an attach connection open, then closing it, drives the guard: the mechanism
// the CLI and UI rely on.
func TestAttachConnectionDrivesTheGuard(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	sess := b.call("POST", "/rest/session", map[string]any{}, nil).json(t)["id"].(string)
	ah := hdr{api.HeaderSession: sess}
	if r := b.call("POST", "/rest/safe-mode", map[string]any{"action": "on"}, ah); r.status != 200 {
		t.Fatalf("%s", r.body)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://flintwall/rest/session/attach", nil)
	req.Header.Set(api.HeaderSession, sess)
	res, err := b.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	buf := make([]byte, 64)
	if n, _ := res.Body.Read(buf); !strings.Contains(string(buf[:n]), "attached") {
		t.Fatalf("%q", buf[:n])
	}
	b.Clock.Advance(24 * time.Hour)
	b.Engine.Tick(context.Background())
	if b.Engine.SafeModeStatus() == nil {
		t.Fatal("an open connection should hold the guard")
	}
	cancel()
	// The server sees the close shortly after. Move time and tick until it reverts.
	deadline := time.Now().Add(15 * time.Second)
	for b.Engine.SafeModeStatus() != nil && time.Now().Before(deadline) {
		b.Clock.Advance(time.Minute)
		b.Engine.Tick(context.Background())
		time.Sleep(time.Millisecond)
	}
	if b.Engine.SafeModeStatus() != nil {
		t.Fatal("closing the connection should end in a revert")
	}
}

func TestHistoryAndAuditEndpoints(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	c := b.candidate("alice")
	b.call("PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1400}, ch(c))
	b.commit(c)
	h := b.call("GET", "/rest/history?limit=1", nil, nil).json(t)["commits"].([]any)
	if len(h) != 1 || h[0].(map[string]any)["rev"] != float64(2) {
		t.Errorf("%v", h)
	}
	if one := b.call("GET", "/rest/history/2", nil, nil).json(t); one["status"] != "applied" || one["diff"] == nil {
		t.Errorf("%v", one)
	}
	if b.call("GET", "/rest/history/99", nil, nil).status != 404 {
		t.Error("a missing revision")
	}
	if b.call("GET", "/rest/history/notanumber", nil, nil).status != 400 {
		t.Error("a bad revision")
	}
	if d := b.call("GET", "/rest/history/diff?from=1&to=2", nil, nil).json(t)["rows"].([]any); len(d) != 1 {
		t.Errorf("%v", d)
	}
	if v := b.call("GET", "/rest/history/verify", nil, nil).json(t); v["ok"] != true {
		t.Errorf("%v", v)
	}
	if v := b.call("GET", "/rest/audit/verify", nil, nil).json(t); v["ok"] != true {
		t.Errorf("%v", v)
	}
	if es := b.call("GET", "/rest/audit?after=1&limit=2", nil, nil).json(t)["entries"].([]any); len(es) != 2 {
		t.Errorf("%v", es)
	}
	if st := b.call("GET", "/rest/status", nil, nil).json(t); st["running"] != float64(2) {
		t.Errorf("%v", st)
	}
	if a := b.call("GET", "/rest/alarm", nil, nil).json(t); len(a["alarms"].([]any)) != 0 {
		t.Errorf("%v", a)
	}
	// Rollback, by REST.
	r := b.call("POST", "/rest/rollback", map[string]any{"to": 1}, nil)
	if r.status != 200 || r.json(t)["status"] != commit.StatusApplied {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := b.call("POST", "/rest/rollback", map[string]any{}, nil); r.status != 400 || r.json(t)["field"] != "to" {
		t.Errorf("%d %s", r.status, r.body)
	}
}

// Failed commits answer with a status that can't be mistaken for success.
func TestCommitStatusCodes(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	// Rejected.
	c := b.candidate("alice")
	b.call("POST", "/rest/test/tunnel", map[string]any{"name": "x"}, ch(c))
	if r := b.call("POST", "/rest/commit", map[string]any{}, ch(c)); r.status != 422 {
		t.Errorf("%d %s", r.status, r.body)
	}
	// Needs acknowledging.
	c = b.candidate("alice")
	b.call("PATCH", "/rest/test/link/wan0", map[string]any{"disabled": true}, ch(c))
	if r := b.call("POST", "/rest/commit", map[string]any{}, ch(c)); r.status != 409 || r.json(t)["status"] != commit.StatusNeedsAck {
		t.Errorf("%d %s", r.status, r.body)
	}
	if err := b.Engine.Discard(testbox.Admin("alice"), c); err != nil {
		t.Fatal(err)
	}
	// Reverted.
	b.Kernel.Inject(fake.Fault{Kind: fake.FailApply, KeyPrefix: "link/wan0", Times: 1})
	c = b.candidate("alice")
	b.call("PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1400}, ch(c))
	if r := b.call("POST", "/rest/commit", map[string]any{}, ch(c)); r.status != 500 || r.json(t)["status"] != commit.StatusReverted {
		t.Errorf("%d %s", r.status, r.body)
	}
}

func TestRebaseAndMoveEndpoints(t *testing.T) {
	b := newBox(t)
	c0 := b.candidate("alice")
	var ids []string
	for _, n := range []string{"a", "b"} {
		ids = append(ids, b.call("POST", "/rest/test/policy", map[string]any{"name": n, "action": "drop"}, ch(c0)).json(t)["id"].(string))
	}
	b.commit(c0)
	c := b.candidate("alice")
	if r := b.call("POST", "/rest/test/policy/b/move", map[string]any{"before": "a"}, ch(c)); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if r := b.call("POST", "/rest/test/policy?before=a", map[string]any{"name": "first", "action": "drop"}, ch(c)); r.status != 201 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	b.commit(c)
	got := b.call("GET", "/rest/test/policy", nil, nil).json(t)["rows"].([]any)
	var names []string
	for _, r := range got {
		names = append(names, r.(map[string]any)["name"].(string))
	}
	if !slices.Equal(names, []string{"b", "first", "a"}) {
		t.Errorf("the order on screen is the evaluation order: %v", names)
	}
	_ = ids

	c1, c2 := b.candidate("alice"), b.candidate("alice")
	b.call("PATCH", "/rest/test/policy/a", map[string]any{"action": "lookup"}, ch(c1))
	b.call("PATCH", "/rest/test/policy/b", map[string]any{"comment": "x"}, ch(c2))
	b.commit(c1)
	if r := b.call("POST", "/rest/candidate/"+c2+"/rebase", map[string]any{}, nil); r.status != 200 {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := b.call("POST", "/rest/candidate/"+c2+"/rebase", map[string]any{"resolve": "maybe"}, nil); r.status != 400 {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := b.call("DELETE", "/rest/candidate/"+c2, nil, nil); r.status != 200 {
		t.Errorf("%d", r.status)
	}
	if r := b.call("GET", "/rest/candidate/"+c2, nil, nil); r.status != 404 {
		t.Errorf("%d", r.status)
	}
}

// The verify routes need the audit log's path, report a break to someone who has it, and raise
// no alarm from a GET. Control: the permitted user gets the answer, and the break is real.
func TestVerifyRoutesNeedTheAuditPathAndRaiseNothing(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	c := b.candidate("alice")
	b.call("PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1400}, ch(c))
	b.commit(c)
	files, _ := filepath.Glob(filepath.Join(b.Dir, "config", "commits", "*.commit.json"))
	if len(files) == 0 {
		t.Fatal("no commit records")
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(files[0], []byte(strings.Replace(string(data), "alice", "mallo", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	denied := hdr{"X-Test-Deny-Path": "/system/logging/audit"}
	for _, route := range []string{"/rest/history/verify", "/rest/audit/verify"} {
		if r := b.call("GET", route, nil, denied); r.status != 403 || strings.Contains(string(r.body), "line") {
			t.Errorf("%s for a user denied the audit path: %d %s", route, r.status, r.body)
		}
	}
	if r := b.call("GET", "/rest/history/verify", nil, nil); r.status != 200 || r.json(t)["ok"] != false {
		t.Errorf("control: the permitted user should see the break: %d %s", r.status, r.body)
	}
	if al := b.Engine.Alarms(); len(al) != 0 {
		t.Errorf("a GET raised alarms: %+v", al)
	}
}

// The channel of a session with no login record comes from the connection, not from the
// request body: a client saying "ssh" gets the API's own channel. Control: the session is made,
// and the API's own channel, "api", is what it shows.
func TestSessionViaIsNotTakenFromTheClient(t *testing.T) {
	b := newBox(t)
	for _, via := range []string{"ssh", "console", "web", ""} {
		r := b.call("POST", "/rest/session", map[string]any{"via": via, "source": "192.0.2.77"}, nil)
		if r.status != http.StatusCreated {
			t.Fatalf("%q: %d %s", via, r.status, r.body)
		}
		if got := r.json(t)["via"]; got != "api" {
			t.Errorf("a client saying via=%q got a session via=%v", via, got)
		}
	}
}

// A query parameter that doesn't parse is a 400, not the default. Controls: the same route
// with a good value answers 200 and honours it, and a limit over the maximum is clamped, not refused.
func TestAuditAndHistoryQueryParametersAreChecked(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	c := b.candidate("alice")
	b.call("PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1400}, ch(c))
	b.commit(c)
	for _, q := range []string{"/rest/audit?after=abc", "/rest/audit?after=-1", "/rest/audit?limit=x", "/rest/audit?limit=-1",
		"/rest/audit?limit=1.5", "/rest/history?limit=-3"} {
		r := b.call("GET", q, nil, nil)
		if r.status != http.StatusBadRequest || !strings.Contains(string(r.body), "E-TYPE") {
			t.Errorf("%s: %d %s", q, r.status, r.body)
		}
	}
	if r := b.call("GET", "/rest/audit?after=1&limit=2", nil, nil); r.status != 200 || len(r.json(t)["entries"].([]any)) != 2 {
		t.Errorf("control: a good audit query: %d %s", r.status, r.body)
	}
	if r := b.call("GET", "/rest/history?limit=1", nil, nil); r.status != 200 || len(r.json(t)["commits"].([]any)) != 1 {
		t.Errorf("control: a good history query: %d %s", r.status, r.body)
	}
	if r := b.call("GET", "/rest/audit?limit=99999999", nil, nil); r.status != 200 {
		t.Errorf("a large limit should be clamped: %d %s", r.status, r.body)
	}
}

// REST-DOCS-1: a client can ask for one object's schema, and the OpenAPI document types each write's
// body by the object's own schema (a patch by the same fields with none required), so a generator gets
// typed bodies and not `object`.
func TestOneObjectsSchemaAndTypedBodies(t *testing.T) {
	b := newBox(t)
	var one struct {
		Version int `json:"schema-version"`
		Object  struct {
			Path   string `json:"path"`
			Fields []struct {
				Name string `json:"name"`
			} `json:"fields"`
		} `json:"object"`
	}
	r := b.call("GET", "/rest/schema/test/link", nil, nil)
	if r.status != 200 {
		t.Fatalf("GET /rest/schema/test/link: %d %s", r.status, r.body)
	}
	if err := json.Unmarshal(r.body, &one); err != nil || one.Object.Path != "/test/link" || len(one.Object.Fields) == 0 {
		t.Fatalf("one object: %v %+v", err, one)
	}
	// Control: the whole schema holds the same object, so the part is not made up.
	var all struct {
		Objects []struct {
			Path   string            `json:"path"`
			Fields []json.RawMessage `json:"fields"`
		} `json:"objects"`
	}
	json.Unmarshal(b.call("GET", "/rest/schema", nil, nil).body, &all)
	found := false
	for _, o := range all.Objects {
		if o.Path == "/test/link" {
			found = len(o.Fields) == len(one.Object.Fields)
		}
	}
	if !found {
		t.Errorf("the part and the whole disagree")
	}
	if r := b.call("GET", "/rest/schema/no/such", nil, nil); r.status != 404 {
		t.Errorf("an unknown object: %d", r.status)
	}

	var d map[string]any
	if err := json.Unmarshal(b.call("GET", "/rest/openapi.json", nil, nil).body, &d); err != nil {
		t.Fatal(err)
	}
	paths := d["paths"].(map[string]any)
	schemas := d["components"].(map[string]any)["schemas"].(map[string]any)
	ref := func(path, method string) string {
		op := paths[path].(map[string]any)[method].(map[string]any)
		sch := op["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		s, _ := sch["$ref"].(string)
		return s
	}
	for path, want := range map[string]map[string]string{
		"/rest/test/link":            {"post": "#/components/schemas/TestLink"},
		"/rest/test/link/{selector}": {"put": "#/components/schemas/TestLink", "patch": "#/components/schemas/TestLinkPatch"},
		"/rest/system/identity":      {"put": "#/components/schemas/SystemIdentity", "patch": "#/components/schemas/SystemIdentityPatch"},
	} {
		for method, w := range want {
			if got := ref(path, method); got != w {
				t.Errorf("%s %s body is %q, want %q", method, path, got, w)
			}
		}
	}
	// The patch schema is the same fields with none required; the whole one still requires its own.
	full, patch := schemas["TestLink"].(map[string]any), schemas["TestLinkPatch"].(map[string]any)
	if full["required"] == nil {
		t.Errorf("control: the full schema requires nothing")
	}
	if patch["required"] != nil || len(patch["properties"].(map[string]any)) != len(full["properties"].(map[string]any)) {
		t.Errorf("the patch schema: %v", patch)
	}
}

// REST-DOCS-2: staging checks one field at a time, so a row missing a required field is staged and
// only a check of the whole candidate says so. GET /rest/validate is that check with nothing applied.
// The control is a whole candidate, which passes and applies nothing either.
func TestValidateChecksTheWholeCandidate(t *testing.T) {
	b := newBox(t)
	b.baseConfig()
	c := b.candidate("alice")
	if r := b.call("POST", "/rest/test/tunnel", map[string]any{"name": "tun1"}, ch(c)); r.status != 201 {
		t.Fatalf("staging a half-built row: %d %s", r.status, r.body)
	}
	r := b.call("GET", "/rest/validate", nil, ch(c))
	if r.status != 422 || !strings.Contains(string(r.body), "E-REQUIRED") {
		t.Fatalf("a half-built candidate: %d %s", r.status, r.body)
	}
	before := b.call("GET", "/rest/status", nil, nil).body
	if r := b.call("POST", "/rest/test/tunnel", map[string]any{"name": "tun2"}, ch(b.candidate("alice"))); r.status != 201 {
		t.Fatalf("%d", r.status)
	}
	if r := b.call("GET", "/rest/validate", nil, nil); r.status != 400 {
		t.Errorf("no candidate: %d", r.status)
	}
	if r := b.call("POST", "/rest/validate", nil, ch(c)); r.status != 405 {
		t.Errorf("POST: %d", r.status)
	}
	c2 := b.candidate("alice")
	if r := b.call("PATCH", "/rest/test/tunnel/tun0", map[string]any{"peer-key": planted2(9)}, ch(c2)); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if r := b.call("GET", "/rest/validate", nil, ch(c2)); r.status != 200 {
		t.Errorf("a whole candidate: %d %s", r.status, r.body)
	}
	if after := b.call("GET", "/rest/status", nil, nil).body; string(after) != string(before) {
		t.Errorf("validate changed the running config:\n%s\n%s", before, after)
	}
}

// A-2921: a commit body may carry current-password, for a web session that changes its own user's SSH keys,
// and the commit still goes through for a request that needs none. The control is an unknown field, which is
// refused as before.
func TestCommitBodyTakesCurrentPassword(t *testing.T) {
	b := newBox(t)
	c := b.candidate("ann")
	if r := b.call("POST", "/rest/commit", map[string]any{"current-password": "not-checked"}, hdr{"X-Test-User": "ann", api.HeaderCandidate: c}); r.status != http.StatusOK {
		t.Errorf("commit with current-password: %d %s", r.status, r.body)
	}
	c = b.candidate("ann")
	if r := b.call("POST", "/rest/commit", map[string]any{"current-passwor": "x"}, hdr{"X-Test-User": "ann", api.HeaderCandidate: c}); r.status != http.StatusBadRequest {
		t.Errorf("control: an unknown field: %d, want 400", r.status)
	}
}
