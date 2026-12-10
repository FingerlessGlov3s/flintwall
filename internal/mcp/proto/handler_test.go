package proto

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- fake backend ----

type fakeBackend struct{}

func (fakeBackend) ServerInfo() Implementation { return Implementation{Name: "test", Version: "1.2.3"} }
func (fakeBackend) Instructions(context.Context) string {
	return "read the schema first"
}
func (fakeBackend) Identify(r *http.Request) (Caller, error) {
	switch r.Header.Get("Authorization") {
	case "Bearer alice":
		return "alice", nil
	case "Bearer bob":
		return "bob", nil
	case "Bearer nope":
		return nil, ErrForbidden
	}
	return nil, errors.New("bad token")
}
func (fakeBackend) PrincipalID(c Caller) string { return c.(string) }

var objSchema = json.RawMessage(`{"type":"object","properties":{"x":{"type":"integer"}}}`)

func (fakeBackend) Tools(_ context.Context, c Caller) []Tool {
	return []Tool{
		{Name: "zeta", InputSchema: objSchema, Annotations: &Annotations{ReadOnlyHint: Bool(true)}},
		{Name: "echo", Title: "Echo", Description: "echoes", InputSchema: objSchema},
		{Name: "fail", InputSchema: objSchema},
		{Name: "danger", InputSchema: objSchema, Annotations: &Annotations{DestructiveHint: Bool(true)}},
		{Name: "bad name!", InputSchema: objSchema},                      // dropped: invalid name
		{Name: "noschema", InputSchema: json.RawMessage(`{"type":"x"}`)}, // dropped: not an object schema
	}
}

func (fakeBackend) CallTool(_ context.Context, _ Caller, name string, args json.RawMessage, in *InputState) ToolResult {
	switch name {
	case "echo":
		var v any
		_ = json.Unmarshal(args, &v)
		return StructuredResult(map[string]any{"echo": v})
	case "fail":
		return ErrorResult("it broke")
	case "danger":
		if in.State == nil {
			return NeedInput("Really do it?", nil, State{Context: "ctx1"})
		}
		if in.State.Context != "ctx1" {
			return ErrorResult("lost context")
		}
		if in.Action == "decline" {
			return ErrorResult("declined")
		}
		if in.Accepted && in.Content["confirm"] == true {
			return TextResult("done")
		}
		return ErrorResult("not confirmed")
	}
	return TextResult("ok")
}

func (fakeBackend) Resources(context.Context, Caller) []Resource {
	return []Resource{{URI: "flintwall://schema/x", Name: "x"}}
}
func (fakeBackend) ResourceTemplates(context.Context, Caller) []ResourceTemplate {
	return []ResourceTemplate{{URITemplate: "flintwall://schema/{path}", Name: "schema"}}
}
func (fakeBackend) ReadResource(_ context.Context, _ Caller, uri string) ([]ResourceContents, error) {
	if uri == "flintwall://schema/x" {
		return []ResourceContents{{URI: uri, Text: "body"}}, nil
	}
	return nil, ErrNotFound
}
func (fakeBackend) Prompts(context.Context, Caller) []Prompt { return []Prompt{{Name: "review"}} }
func (fakeBackend) GetPrompt(_ context.Context, _ Caller, name string, _ map[string]string) (PromptResult, error) {
	if name != "review" {
		return PromptResult{}, ErrNotFound
	}
	return PromptResult{Messages: []PromptMessage{{Role: "user", Content: Text("go")}}}, nil
}

// ---- helpers ----

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)} }

func newTestHandler(t *testing.T, o Options) (*Handler, *clock) {
	t.Helper()
	clk := newClock()
	if o.Signer == nil {
		s, err := NewSigner(bytes.Repeat([]byte{7}, 32), SignerOptions{Now: clk.Now})
		if err != nil {
			t.Fatal(err)
		}
		o.Signer = s
	}
	return NewHandler(fakeBackend{}, o), clk
}

type req struct {
	headers map[string]string // overrides; value "-" deletes
	method  string
	body    string
}

func rpc(method, id string, params string) string {
	return `{"jsonrpc":"2.0","id":` + id + `,"method":"` + method + `","params":` + params + `}`
}

func meta(extraCaps string) string {
	caps := `{}`
	if extraCaps != "" {
		caps = extraCaps
	}
	return `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + caps + `}`
}

func okHeaders(method, name string) map[string]string {
	h := map[string]string{
		"Authorization":        "Bearer alice",
		"Content-Type":         "application/json",
		"Accept":               "application/json, text/event-stream",
		"MCP-Protocol-Version": "2026-07-28",
		"Mcp-Method":           method,
	}
	if name != "" {
		h["Mcp-Name"] = name
	}
	return h
}

func do(h http.Handler, r req) *httptest.ResponseRecorder {
	m := r.method
	if m == "" {
		m = http.MethodPost
	}
	hr := httptest.NewRequest(m, "http://fw.example/mcp", strings.NewReader(r.body))
	for k, v := range r.headers {
		if v == "-" {
			continue
		}
		hr.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, hr)
	return w
}

func with(h map[string]string, k, v string) map[string]string {
	o := map[string]string{}
	for a, b := range h {
		o[a] = b
	}
	o[k] = v
	return o
}

func decode(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("body is not JSON: %v: %q", err, w.Body.String())
	}
	return m
}

func resultOf(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if w.Code != 200 {
		t.Fatalf("status %d body %s", w.Code, w.Body.String())
	}
	m := decode(t, w)
	r, ok := m["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %s", w.Body.String())
	}
	return r
}

func errOf(t *testing.T, w *httptest.ResponseRecorder, status, code int) map[string]any {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status %d want %d body %s", w.Code, status, w.Body.String())
	}
	m := decode(t, w)
	e, ok := m["error"].(map[string]any)
	if !ok {
		t.Fatalf("no error: %s", w.Body.String())
	}
	if int(e["code"].(float64)) != code {
		t.Fatalf("code %v want %d: %s", e["code"], code, w.Body.String())
	}
	return e
}

func jsonEq(t *testing.T, got any, want string) {
	t.Helper()
	var w any
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, w) {
		g, _ := json.MarshalIndent(got, "", " ")
		t.Fatalf("got\n%s\nwant\n%s", g, want)
	}
}

// ---- protocol tests ----

func TestDiscoverGolden(t *testing.T) {
	h, _ := newTestHandler(t, Options{})
	w := do(h, req{okHeaders("server/discover", ""), "", rpc("server/discover", "1", `{`+meta("")+`}`)})
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content type %q", ct)
	}
	jsonEq(t, decode(t, w), `{"jsonrpc":"2.0","id":1,"result":{
	  "resultType":"complete",
	  "supportedVersions":["2026-07-28"],
	  "capabilities":{"tools":{"listChanged":false},"resources":{},"prompts":{"listChanged":false}},
	  "serverInfo":{"name":"test","version":"1.2.3"},
	  "instructions":"read the schema first",
	  "ttlMs":30000,"cacheScope":"private",
	  "_meta":{"io.modelcontextprotocol/serverInfo":{"name":"test","version":"1.2.3"}}}}`)
}

func TestListsGolden(t *testing.T) {
	h, _ := newTestHandler(t, Options{})
	srv := `"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"test","version":"1.2.3"}}`
	cases := []struct{ method, want string }{
		{"tools/list", `{"jsonrpc":"2.0","id":"a","result":{"resultType":"complete","ttlMs":30000,"cacheScope":"private",` + srv + `,
		 "tools":[
		  {"name":"danger","inputSchema":{"type":"object","properties":{"x":{"type":"integer"}}},"annotations":{"destructiveHint":true}},
		  {"name":"echo","title":"Echo","description":"echoes","inputSchema":{"type":"object","properties":{"x":{"type":"integer"}}}},
		  {"name":"fail","inputSchema":{"type":"object","properties":{"x":{"type":"integer"}}}},
		  {"name":"zeta","inputSchema":{"type":"object","properties":{"x":{"type":"integer"}}},"annotations":{"readOnlyHint":true}}]}}`},
		{"resources/list", `{"jsonrpc":"2.0","id":"a","result":{"resultType":"complete","ttlMs":30000,"cacheScope":"private",` + srv + `,
		 "resources":[{"uri":"flintwall://schema/x","name":"x"}]}}`},
		{"resources/templates/list", `{"jsonrpc":"2.0","id":"a","result":{"resultType":"complete","ttlMs":30000,"cacheScope":"private",` + srv + `,
		 "resourceTemplates":[{"uriTemplate":"flintwall://schema/{path}","name":"schema"}]}}`},
		{"prompts/list", `{"jsonrpc":"2.0","id":"a","result":{"resultType":"complete","ttlMs":30000,"cacheScope":"private",` + srv + `,
		 "prompts":[{"name":"review"}]}}`},
	}
	for _, c := range cases {
		t.Run(c.method, func(t *testing.T) {
			w := do(h, req{okHeaders(c.method, ""), "", rpc(c.method, `"a"`, `{`+meta("")+`}`)})
			if w.Code != 200 {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			jsonEq(t, decode(t, w), c.want)
		})
	}
}

func TestCallOKAndIsError(t *testing.T) {
	h, _ := newTestHandler(t, Options{})
	srv := `"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"test","version":"1.2.3"}}`
	w := do(h, req{okHeaders("tools/call", "echo"), "", rpc("tools/call", "2", `{"name":"echo","arguments":{"x":5},`+meta("")+`}`)})
	jsonEq(t, decode(t, w), `{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete",`+srv+`,
	  "content":[{"type":"text","text":"{\"echo\":{\"x\":5}}"}],"structuredContent":{"echo":{"x":5}},"isError":false}}`)

	w = do(h, req{okHeaders("tools/call", "fail"), "", rpc("tools/call", "3", `{"name":"fail",`+meta("")+`}`)})
	jsonEq(t, decode(t, w), `{"jsonrpc":"2.0","id":3,"result":{"resultType":"complete",`+srv+`,
	  "content":[{"type":"text","text":"it broke"}],"isError":true}}`)
}

func TestUnknownToolAndMalformedCall(t *testing.T) {
	h, _ := newTestHandler(t, Options{})
	for name, body := range map[string]string{
		"unknown":        `{"name":"nosuch",` + meta("") + `}`,
		"hidden-invalid": `{"name":"bad name!",` + meta("") + `}`,
		"args-array":     `{"name":"echo","arguments":[1],` + meta("") + `}`,
		"name-number":    `{"name":5,` + meta("") + `}`,
	} {
		t.Run(name, func(t *testing.T) {
			hd := okHeaders("tools/call", "nosuch")
			if name == "args-array" {
				hd = okHeaders("tools/call", "echo")
			}
			if name == "hidden-invalid" {
				hd = okHeaders("tools/call", "bad name!")
			}
			errOf(t, do(h, req{hd, "", rpc("tools/call", "1", body)}), 200, CodeInvalidParams)
		})
	}
}

func TestResourcesAndPrompts(t *testing.T) {
	h, _ := newTestHandler(t, Options{})
	r := resultOf(t, do(h, req{okHeaders("resources/read", "flintwall://schema/x"), "", rpc("resources/read", "1", `{"uri":"flintwall://schema/x",`+meta("")+`}`)}))
	jsonEq(t, r["contents"], `[{"uri":"flintwall://schema/x","text":"body"}]`)
	if r["cacheScope"] != "private" || r["resultType"] != "complete" {
		t.Fatalf("%v", r)
	}
	errOf(t, do(h, req{okHeaders("resources/read", "flintwall://nope"), "", rpc("resources/read", "1", `{"uri":"flintwall://nope",`+meta("")+`}`)}), 200, CodeInvalidParams)
	r = resultOf(t, do(h, req{okHeaders("prompts/get", "review"), "", rpc("prompts/get", "1", `{"name":"review",`+meta("")+`}`)}))
	jsonEq(t, r["messages"], `[{"role":"user","content":{"type":"text","text":"go"}}]`)
	errOf(t, do(h, req{okHeaders("prompts/get", "zzz"), "", rpc("prompts/get", "1", `{"name":"zzz",`+meta("")+`}`)}), 200, CodeInvalidParams)
}

func TestUnknownMethod(t *testing.T) {
	h, _ := newTestHandler(t, Options{})
	errOf(t, do(h, req{okHeaders("tasks/get", ""), "", rpc("tasks/get", "1", `{`+meta("")+`}`)}), 404, CodeMethodNotFound)
	// Positive control: a known method with the same shape works.
	resultOf(t, do(h, req{okHeaders("tools/list", ""), "", rpc("tools/list", "1", `{`+meta("")+`}`)}))
}

func TestHeaderMismatches(t *testing.T) {
	h, _ := newTestHandler(t, Options{})
	callBody := rpc("tools/call", "1", `{"name":"echo","arguments":{},`+meta("")+`}`)
	good := okHeaders("tools/call", "echo")
	// Positive control: the unmodified request succeeds.
	resultOf(t, do(h, req{good, "", callBody}))

	for _, c := range []struct {
		name string
		hdr  map[string]string
	}{
		{"missing-version", with(good, "MCP-Protocol-Version", "-")},
		{"version-differs", with(good, "MCP-Protocol-Version", "2025-11-25")},
		{"missing-method", with(good, "Mcp-Method", "-")},
		{"method-differs", with(good, "Mcp-Method", "tools/list")},
		{"missing-name", with(good, "Mcp-Name", "-")},
		{"name-differs", with(good, "Mcp-Name", "fail")},
		{"bad-base64", with(good, "Mcp-Name", "=?base64?!!!?=")},
		{"base64-wrong-value", with(good, "Mcp-Name", "=?base64?"+base64.StdEncoding.EncodeToString([]byte("fail"))+"?=")},
	} {
		t.Run(c.name, func(t *testing.T) {
			errOf(t, do(h, req{c.hdr, "", callBody}), 400, CodeHeaderMismatch)
		})
	}

	// resources/read and prompts/get need Mcp-Name too.
	rr := rpc("resources/read", "1", `{"uri":"flintwall://schema/x",`+meta("")+`}`)
	resultOf(t, do(h, req{okHeaders("resources/read", "flintwall://schema/x"), "", rr}))
	errOf(t, do(h, req{okHeaders("resources/read", ""), "", rr}), 400, CodeHeaderMismatch)
	errOf(t, do(h, req{okHeaders("resources/read", "flintwall://schema/y"), "", rr}), 400, CodeHeaderMismatch)
	pg := rpc("prompts/get", "1", `{"name":"review",`+meta("")+`}`)
	resultOf(t, do(h, req{okHeaders("prompts/get", "review"), "", pg}))
	errOf(t, do(h, req{okHeaders("prompts/get", "other"), "", pg}), 400, CodeHeaderMismatch)

	// tools/list does not need Mcp-Name.
	resultOf(t, do(h, req{okHeaders("tools/list", ""), "", rpc("tools/list", "1", `{`+meta("")+`}`)}))
}

func TestBase64Sentinel(t *testing.T) {
	h, _ := newTestHandler(t, Options{})
	// A resource URI with non-ASCII must be sent in the sentinel form.
	uri := "flintwall://schema/café"
	body := rpc("resources/read", "1", `{"uri":"`+uri+`",`+meta("")+`}`)
	enc := "=?base64?" + base64.StdEncoding.EncodeToString([]byte(uri)) + "?="
	// Positive: decoded value equals the body; the backend then says not found
	// (-32602), proving the header check passed.
	errOf(t, do(h, req{okHeaders("resources/read", enc), "", body}), 200, CodeInvalidParams)
	// Negative: the raw (undecoded) non-matching literal is a mismatch.
	errOf(t, do(h, req{okHeaders("resources/read", "flintwall://schema/cafe"), "", body}), 400, CodeHeaderMismatch)
	// Sentinel wrapping a plain name matches too (tool echo).
	enc2 := "=?base64?" + base64.StdEncoding.EncodeToString([]byte("echo")) + "?="
	resultOf(t, do(h, req{okHeaders("tools/call", enc2), "", rpc("tools/call", "1", `{"name":"echo",`+meta("")+`}`)}))
}

func TestMetaValidation(t *testing.T) {
	h, _ := newTestHandler(t, Options{})
	hd := okHeaders("tools/list", "")
	resultOf(t, do(h, req{hd, "", rpc("tools/list", "1", `{`+meta("")+`}`)})) // control
	for name, params := range map[string]string{
		"no-params-meta":  `{}`,
		"no-version":      `{"_meta":{"io.modelcontextprotocol/clientCapabilities":{}}}`,
		"no-capabilities": `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`,
		"caps-not-object": `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":[]}}`,
		"version-not-str": `{"_meta":{"io.modelcontextprotocol/protocolVersion":5,"io.modelcontextprotocol/clientCapabilities":{}}}`,
		"meta-not-object": `{"_meta":5}`,
	} {
		t.Run(name, func(t *testing.T) {
			errOf(t, do(h, req{hd, "", rpc("tools/list", "1", params)}), 400, CodeInvalidParams)
		})
	}
	t.Run("absent-params", func(t *testing.T) {
		errOf(t, do(h, req{hd, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`}), 400, CodeInvalidParams)
	})
}

func TestUnsupportedVersion(t *testing.T) {
	h, _ := newTestHandler(t, Options{})
	hd := with(okHeaders("tools/list", ""), "MCP-Protocol-Version", "1900-01-01")
	body := rpc("tools/list", "1", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"1900-01-01","io.modelcontextprotocol/clientCapabilities":{}}}`)
	e := errOf(t, do(h, req{hd, "", body}), 400, CodeUnsupportedVersion)
	jsonEq(t, e["data"], `{"supported":["2026-07-28"],"requested":"1900-01-01"}`)
}

func TestMethodsAndNotification(t *testing.T) {
	h, _ := newTestHandler(t, Options{})
	for _, m := range []string{http.MethodGet, http.MethodDelete, http.MethodPut} {
		w := do(h, req{map[string]string{"Authorization": "Bearer alice", "Mcp-Session-Id": "abc", "Last-Event-ID": "1"}, m, ""})
		errOf(t, w, 405, CodeInvalidRequest)
		if w.Header().Get("Allow") != "POST" {
			t.Fatalf("%s: Allow = %q", m, w.Header().Get("Allow"))
		}
	}
	// Session headers on a POST are ignored and not echoed.
	w := do(h, req{with(okHeaders("tools/list", ""), "Mcp-Session-Id", "abc"), "", rpc("tools/list", "1", `{`+meta("")+`}`)})
	resultOf(t, w)
	if w.Header().Get("Mcp-Session-Id") != "" {
		t.Fatal("session id echoed")
	}
	// Notification: 202 and no body.
	w = do(h, req{okHeaders("notifications/initialized", ""), "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`})
	if w.Code != 202 || w.Body.Len() != 0 {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
}

func TestContentAndAcceptHeaders(t *testing.T) {
	h, _ := newTestHandler(t, Options{})
	body := rpc("tools/list", "1", `{`+meta("")+`}`)
	// Positive control: the same request with both headers right is served, including with a charset
	// parameter, a wildcard and a quality value.
	for _, accept := range []string{"application/json, text/event-stream", "*/*", "application/json;q=0.9"} {
		resultOf(t, do(h, req{with(okHeaders("tools/list", ""), "Accept", accept), "", body}))
	}
	resultOf(t, do(h, req{with(okHeaders("tools/list", ""), "Content-Type", "application/json; charset=utf-8"), "", body}))
	for _, ct := range []string{"text/plain", "application/x-www-form-urlencoded", "-", "application/jsonx"} {
		errOf(t, do(h, req{with(okHeaders("tools/list", ""), "Content-Type", ct), "", body}), 415, CodeInvalidRequest)
	}
	for _, accept := range []string{"text/event-stream", "text/html", "-", "application/json;q=0"} {
		errOf(t, do(h, req{with(okHeaders("tools/list", ""), "Accept", accept), "", body}), 406, CodeInvalidRequest)
	}
	// Authentication comes first: no credential and a wrong Content-Type is still a 401.
	errOf(t, do(h, req{with(with(okHeaders("tools/list", ""), "Content-Type", "text/plain"), "Authorization", "-"), "", body}), 401, CodeInvalidRequest)
}

func TestBodyShape(t *testing.T) {
	h, _ := newTestHandler(t, Options{})
	hd := okHeaders("tools/list", "")
	ok := rpc("tools/list", "1", `{`+meta("")+`}`)
	resultOf(t, do(h, req{hd, "", ok})) // control; integer id also works below
	resultOf(t, do(h, req{hd, "", strings.Replace(ok, `"id":1`, `"id":"str"`, 1)}))
	for name, body := range map[string]string{
		"null-id":   strings.Replace(ok, `"id":1`, `"id":null`, 1),
		"float-id":  strings.Replace(ok, `"id":1`, `"id":1.5`, 1),
		"object-id": strings.Replace(ok, `"id":1`, `"id":{}`, 1),
		"batch":     "[" + ok + "]",
		"two":       ok + ok,
		"garbage":   `{nope`,
		"bad-ver":   strings.Replace(ok, `"2.0"`, `"1.0"`, 1),
		"response":  `{"jsonrpc":"2.0","id":1,"result":{}}`,
	} {
		t.Run(name, func(t *testing.T) {
			w := do(h, req{hd, "", body})
			if w.Code != 400 {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			if _, ok := decode(t, w)["error"]; !ok {
				t.Fatalf("no error: %s", w.Body)
			}
		})
	}
}

func TestBodyTooLarge(t *testing.T) {
	h, _ := newTestHandler(t, Options{MaxBodyBytes: 512})
	hd := okHeaders("tools/call", "echo")
	small := rpc("tools/call", "1", `{"name":"echo","arguments":{"x":1},`+meta("")+`}`)
	resultOf(t, do(h, req{hd, "", small}))
	big := rpc("tools/call", "1", `{"name":"echo","arguments":{"x":"`+strings.Repeat("a", 1024)+`"},`+meta("")+`}`)
	errOf(t, do(h, req{hd, "", big}), 413, CodeInvalidRequest)
	// Default limit is 1 MiB.
	h2, _ := newTestHandler(t, Options{})
	big2 := rpc("tools/call", "1", `{"name":"echo","arguments":{"x":"`+strings.Repeat("a", 1<<20)+`"},`+meta("")+`}`)
	errOf(t, do(h2, req{hd, "", big2}), 413, CodeInvalidRequest)
}

func TestOrigin(t *testing.T) {
	body := rpc("tools/list", "1", `{`+meta("")+`}`)
	hd := okHeaders("tools/list", "")
	h, _ := newTestHandler(t, Options{})
	resultOf(t, do(h, req{hd, "", body})) // no Origin
	resultOf(t, do(h, req{with(hd, "Origin", "http://fw.example"), "", body}))
	resultOf(t, do(h, req{with(hd, "Origin", "https://FW.example"), "", body}))
	for _, o := range []string{"http://evil.example", "null", "http://fw.example:8080", "::bad"} {
		errOf(t, do(h, req{with(hd, "Origin", o), "", body}), 403, CodeInvalidRequest)
	}
	// Embedder policy.
	h2, _ := newTestHandler(t, Options{AllowOrigin: func(o string) bool { return o == "https://ui.example" }})
	resultOf(t, do(h2, req{with(hd, "Origin", "https://ui.example"), "", body}))
	errOf(t, do(h2, req{with(hd, "Origin", "http://fw.example"), "", body}), 403, CodeInvalidRequest)
	// 405 vs Origin: a bad Origin on GET is still 403.
	errOf(t, do(h, req{map[string]string{"Origin": "http://evil.example"}, "GET", ""}), 403, CodeInvalidRequest)
}

func TestIdentify(t *testing.T) {
	h, _ := newTestHandler(t, Options{})
	body := rpc("tools/list", "1", `{`+meta("")+`}`)
	resultOf(t, do(h, req{okHeaders("tools/list", ""), "", body})) // control
	for _, a := range []string{"-", "Bearer wrong"} {
		w := do(h, req{with(okHeaders("tools/list", ""), "Authorization", a), "", body})
		errOf(t, w, 401, CodeInvalidRequest)
		if w.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("WWW-Authenticate = %q", w.Header().Get("WWW-Authenticate"))
		}
	}
	w := do(h, req{with(okHeaders("tools/list", ""), "Authorization", "Bearer nope"), "", body})
	errOf(t, w, 403, CodeInvalidRequest)
	if w.Header().Get("WWW-Authenticate") != "" {
		t.Fatal("403 must not challenge")
	}
	// Auth runs before body handling: bad token + garbage body is still 401.
	errOf(t, do(h, req{with(okHeaders("tools/list", ""), "Authorization", "-"), "", "{garbage"}), 401, CodeInvalidRequest)
}

func TestToolValidation(t *testing.T) {
	for _, n := range []string{"a", "a.b-c_D9", strings.Repeat("x", 128)} {
		if err := ValidateTool(Tool{Name: n, InputSchema: objSchema}); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	}
	for _, n := range []string{"", "a b", "a/b", strings.Repeat("x", 129), "café"} {
		if ValidateTool(Tool{Name: n, InputSchema: objSchema}) == nil {
			t.Errorf("%q accepted", n)
		}
	}
	for _, s := range []string{``, `[]`, `{"type":"string"}`, `{}`} {
		if ValidateTool(Tool{Name: "ok", InputSchema: json.RawMessage(s)}) == nil {
			t.Errorf("schema %q accepted", s)
		}
	}
	if ValidateTool(Tool{Name: "ok", InputSchema: objSchema, OutputSchema: json.RawMessage(`{"type":"string"}`)}) == nil {
		t.Error("bad outputSchema accepted")
	}
}

// ---- MRTR ----

const elicitCaps = `{"elicitation":{"form":{}}}`

type mrtrClient struct {
	t    *testing.T
	h    http.Handler
	auth string
}

func (c mrtrClient) call(caps string, extra string, args string) *httptest.ResponseRecorder {
	hd := with(okHeaders("tools/call", "danger"), "Authorization", c.auth)
	return do(c.h, req{hd, "", rpc("tools/call", "1", `{"name":"danger","arguments":`+args+`,`+extra+meta(caps)+`}`)})
}

func firstRound(t *testing.T, c mrtrClient, args string) (state string, result map[string]any) {
	t.Helper()
	r := resultOf(t, c.call(elicitCaps, "", args))
	if r["resultType"] != "input_required" {
		t.Fatalf("not input_required: %v", r)
	}
	st, _ := r["requestState"].(string)
	if st == "" {
		t.Fatal("no requestState")
	}
	return st, r
}

func respond(state, action string, confirm bool) string {
	b, _ := json.Marshal(state)
	conf := "false"
	if confirm {
		conf = "true"
	}
	return `"requestState":` + string(b) + `,"inputResponses":{"confirm":{"action":"` + action + `","content":{"confirm":` + conf + `}}},`
}

func TestMRTRRoundTrip(t *testing.T) {
	h, _ := newTestHandler(t, Options{})
	c := mrtrClient{t, h, "Bearer alice"}
	state, r := firstRound(t, c, `{"x":1}`)
	jsonEq(t, r["inputRequests"], `{"confirm":{"method":"elicitation/create","params":{"mode":"form","message":"Really do it?",
	  "requestedSchema":{"type":"object","properties":{"confirm":{"type":"boolean","title":"Confirm"}},"required":["confirm"]}}}}`)
	if _, has := r["content"]; has {
		t.Fatal("input_required must not carry content")
	}
	// Retry with the same arguments in a different key order/spacing.
	r2 := resultOf(t, c.call(elicitCaps, respond(state, "accept", true), `{ "x" : 1 }`))
	if r2["resultType"] != "complete" || r2["isError"] != false {
		t.Fatalf("%v", r2)
	}
	jsonEq(t, r2["content"], `[{"type":"text","text":"done"}]`)
}

func TestMRTRDeclineAndNotConfirmed(t *testing.T) {
	h, _ := newTestHandler(t, Options{})
	c := mrtrClient{t, h, "Bearer alice"}
	state, _ := firstRound(t, c, `{}`)
	r := resultOf(t, c.call(elicitCaps, respond(state, "decline", false), `{}`))
	jsonEq(t, r["content"], `[{"type":"text","text":"declined"}]`)
	if r["isError"] != true {
		t.Fatal("decline must not succeed")
	}
	state, _ = firstRound(t, c, `{}`)
	r = resultOf(t, c.call(elicitCaps, respond(state, "accept", false), `{}`))
	if r["isError"] != true {
		t.Fatal("accept with confirm=false must not succeed")
	}
	// State without inputResponses: backend sees a verified state but no action.
	state, _ = firstRound(t, c, `{}`)
	b, _ := json.Marshal(state)
	r = resultOf(t, c.call(elicitCaps, `"requestState":`+string(b)+`,`, `{}`))
	if r["isError"] != true {
		t.Fatal("no response must not succeed")
	}
	// Bad action value.
	state, _ = firstRound(t, c, `{}`)
	errOf(t, c.call(elicitCaps, respond(state, "maybe", true), `{}`), 200, CodeInvalidParams)
}

func TestMRTRRejections(t *testing.T) {
	h, clk := newTestHandler(t, Options{})
	alice := mrtrClient{t, h, "Bearer alice"}
	bob := mrtrClient{t, h, "Bearer bob"}

	// Positive control for each case below: the untouched state works.
	state, _ := firstRound(t, alice, `{"x":1}`)
	if r := resultOf(t, alice.call(elicitCaps, respond(state, "accept", true), `{"x":1}`)); r["isError"] != false {
		t.Fatalf("control failed: %v", r)
	}
	// Replay of the same, already used state.
	errOf(t, alice.call(elicitCaps, respond(state, "accept", true), `{"x":1}`), 200, CodeInvalidParams)

	tamper := func(s string) string {
		p, sig, _ := strings.Cut(s, ".")
		raw, _ := base64.RawURLEncoding.DecodeString(p)
		raw = bytes.Replace(raw, []byte(`"t":"danger"`), []byte(`"t":"dangeX"`), 1)
		return base64.RawURLEncoding.EncodeToString(raw) + "." + sig
	}

	t.Run("tampered-payload", func(t *testing.T) {
		st, _ := firstRound(t, alice, `{"x":1}`)
		errOf(t, alice.call(elicitCaps, respond(tamper(st), "accept", true), `{"x":1}`), 200, CodeInvalidParams)
		// The untampered state is still good (a rejected attempt does not burn it).
		resultOf(t, alice.call(elicitCaps, respond(st, "accept", true), `{"x":1}`))
	})
	t.Run("tampered-signature", func(t *testing.T) {
		st, _ := firstRound(t, alice, `{"x":1}`)
		p, sig, _ := strings.Cut(st, ".")
		flipped := p + "." + sig[:len(sig)-2] + map[bool]string{true: "AA", false: "BB"}[!strings.HasSuffix(sig, "AA")]
		errOf(t, alice.call(elicitCaps, respond(flipped, "accept", true), `{"x":1}`), 200, CodeInvalidParams)
	})
	t.Run("garbage", func(t *testing.T) {
		for _, s := range []string{"x", "a.b", "..", "e30.e30"} {
			errOf(t, alice.call(elicitCaps, respond(s, "accept", true), `{"x":1}`), 200, CodeInvalidParams)
		}
	})
	t.Run("wrong-args", func(t *testing.T) {
		st, _ := firstRound(t, alice, `{"x":1}`)
		errOf(t, alice.call(elicitCaps, respond(st, "accept", true), `{"x":2}`), 200, CodeInvalidParams)
		resultOf(t, alice.call(elicitCaps, respond(st, "accept", true), `{"x":1}`))
	})
	t.Run("wrong-principal", func(t *testing.T) {
		st, _ := firstRound(t, alice, `{"x":1}`)
		errOf(t, bob.call(elicitCaps, respond(st, "accept", true), `{"x":1}`), 200, CodeInvalidParams)
		resultOf(t, alice.call(elicitCaps, respond(st, "accept", true), `{"x":1}`))
	})
	t.Run("wrong-tool", func(t *testing.T) {
		st, _ := firstRound(t, alice, `{"x":1}`)
		b, _ := json.Marshal(st)
		hd := okHeaders("tools/call", "echo")
		w := do(h, req{hd, "", rpc("tools/call", "1", `{"name":"echo","arguments":{"x":1},"requestState":`+string(b)+`,`+meta(elicitCaps)+`}`)})
		errOf(t, w, 200, CodeInvalidParams)
		resultOf(t, alice.call(elicitCaps, respond(st, "accept", true), `{"x":1}`))
	})
	t.Run("expired", func(t *testing.T) {
		st, _ := firstRound(t, alice, `{"x":1}`)
		clk.Add(5*time.Minute - time.Second)
		resultOf(t, alice.call(elicitCaps, respond(st, "accept", true), `{"x":1}`)) // still valid just before expiry
		st, _ = firstRound(t, alice, `{"x":1}`)
		clk.Add(5*time.Minute + time.Second)
		errOf(t, alice.call(elicitCaps, respond(st, "accept", true), `{"x":1}`), 200, CodeInvalidParams)
	})
	t.Run("other-key", func(t *testing.T) {
		s2, _ := NewSigner(bytes.Repeat([]byte{9}, 32), SignerOptions{Now: clk.Now})
		h2, _ := newTestHandler(t, Options{Signer: s2})
		st, _ := firstRound(t, alice, `{"x":1}`)
		errOf(t, mrtrClient{t, h2, "Bearer alice"}.call(elicitCaps, respond(st, "accept", true), `{"x":1}`), 200, CodeInvalidParams)
	})
	t.Run("inputResponses-without-state-are-ignored", func(t *testing.T) {
		// Unverified responses never reach the backend as accepted.
		r := resultOf(t, alice.call(elicitCaps, `"inputResponses":{"confirm":{"action":"accept","content":{"confirm":true}}},`, `{"x":1}`))
		if r["resultType"] != "input_required" {
			t.Fatalf("unverified accept was honoured: %v", r)
		}
	})
}

func TestSignerReplayConcurrent(t *testing.T) {
	clk := newClock()
	s, _ := NewSigner(bytes.Repeat([]byte{1}, 32), SignerOptions{Now: clk.Now})
	b := Binding{"p", "t", "d"}
	tok, _ := s.Seal(State{Principal: "p", Tool: "t", ArgsDigest: "d"})
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Open(tok, b); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d opens succeeded", wins)
	}
}

func TestSignerBoundedNonces(t *testing.T) {
	clk := newClock()
	s, _ := NewSigner(bytes.Repeat([]byte{1}, 32), SignerOptions{Now: clk.Now, MaxNonces: 2})
	b := Binding{"p", "t", "d"}
	seal := func() string { tok, _ := s.Seal(State{Principal: "p", Tool: "t", ArgsDigest: "d"}); return tok }
	t1, t2, t3 := seal(), seal(), seal()
	for _, tk := range []string{t1, t2} {
		if _, err := s.Open(tk, b); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Open(t3, b); !errors.Is(err, ErrStateBusy) {
		t.Fatalf("want busy, got %v", err)
	}
	clk.Add(6 * time.Minute) // used nonces expire and are purged; t3 itself expired too
	if _, err := s.Open(seal(), b); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
	if _, err := NewSigner(make([]byte, 16), SignerOptions{}); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestNoElicitationClient(t *testing.T) {
	h, _ := newTestHandler(t, Options{})
	c := mrtrClient{t, h, "Bearer alice"}
	// Positive control: an eliciting client gets input_required.
	if r := resultOf(t, c.call(elicitCaps, "", `{}`)); r["resultType"] != "input_required" {
		t.Fatalf("%v", r)
	}
	// A client without the capability must never be sent inputRequests.
	r := resultOf(t, c.call(`{}`, "", `{}`))
	if r["resultType"] != "complete" || r["isError"] != true {
		t.Fatalf("%v", r)
	}
	if _, has := r["inputRequests"]; has {
		t.Fatal("inputRequests sent to a client without elicitation")
	}
	if _, has := r["requestState"]; has {
		t.Fatal("requestState sent to a client without elicitation")
	}
}

// capBackend reports what InputState it saw, to prove the backend gets the
// capability flag even on a first call.
type capBackend struct{ fakeBackend }

func (capBackend) CallTool(_ context.Context, _ Caller, name string, _ json.RawMessage, in *InputState) ToolResult {
	return StructuredResult(map[string]any{"hasElicitation": in.HasElicitation, "verified": in.State != nil})
}

func TestInputStateCapabilityVisible(t *testing.T) {
	h := NewHandler(capBackend{}, Options{})
	for caps, want := range map[string]string{elicitCaps: "true", `{}`: "false", `{"sampling":{}}`: "false"} {
		w := do(h, req{okHeaders("tools/call", "echo"), "", rpc("tools/call", "1", `{"name":"echo",`+meta(caps)+`}`)})
		r := resultOf(t, w)
		jsonEq(t, r["structuredContent"], `{"hasElicitation":`+want+`,"verified":false}`)
	}
}

func TestNoSignerFailsClosed(t *testing.T) {
	h := NewHandler(fakeBackend{}, Options{})
	hd := okHeaders("tools/call", "danger")
	r := resultOf(t, do(h, req{hd, "", rpc("tools/call", "1", `{"name":"danger",`+meta(elicitCaps)+`}`)}))
	if r["isError"] != true || r["requestState"] != nil {
		t.Fatalf("%v", r)
	}
}

type panicBackend struct{ fakeBackend }

func (panicBackend) Tools(context.Context, Caller) []Tool { panic("boom") }

func TestPanicIs500(t *testing.T) {
	var logged string
	h := NewHandler(panicBackend{}, Options{Logf: func(f string, a ...any) { logged = f }})
	errOf(t, do(h, req{okHeaders("tools/list", ""), "", rpc("tools/list", "1", `{`+meta("")+`}`)}), 500, CodeInternalError)
	if logged == "" {
		t.Fatal("panic not logged")
	}
}

func TestDecodeHeaderValue(t *testing.T) {
	for in, want := range map[string]string{
		"plain":           "plain",
		"=?base64?aGk=?=": "hi",
		"=?BASE64?aGk=?=": "=?BASE64?aGk=?=", // markers are case sensitive
		"=?base64?aGk=":   "=?base64?aGk=",
	} {
		got, ok := decodeHeaderValue(in)
		if !ok || got != want {
			t.Errorf("%q -> %q,%v want %q", in, got, ok, want)
		}
	}
	if _, ok := decodeHeaderValue("=?base64?***?="); ok {
		t.Error("invalid base64 accepted")
	}
}

var _ = io.EOF
