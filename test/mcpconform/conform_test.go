// Package mcpconform checks Flintwall's MCP endpoint against the official Go SDK's client. It is a
// dev-only oracle: a separate module, never built into the image. Run it through
// "go test -tags mcpconform -run TestConformanceOracle ./internal/mcp/" in the main module, which
// starts the real stack and sets MCPCONFORM_URL and the tokens.
package mcpconform

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func env(t *testing.T, k string) string {
	t.Helper()
	v := os.Getenv(k)
	if v == "" {
		t.Skipf("%s not set; run through the main module's TestConformanceOracle", k)
	}
	return v
}

type bearer struct{ token string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	if b.token != "" {
		r.Header.Set("Authorization", "Bearer "+b.token)
	}
	return http.DefaultTransport.RoundTrip(r)
}

// connect opens a session. answer is the elicitation handler; nil means the client declares no
// elicitation capability.
func connect(t *testing.T, token string, answer func(*mcp.ElicitRequest) *mcp.ElicitResult) *mcp.ClientSession {
	t.Helper()
	opts := &mcp.ClientOptions{}
	if answer != nil {
		opts.ElicitationHandler = func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			return answer(r), nil
		}
	}
	c := mcp.NewClient(&mcp.Implementation{Name: "conform", Version: "0"}, opts)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	cs, err := c.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   env(t, "MCPCONFORM_URL"),
		HTTPClient: &http.Client{Transport: bearer{token}},
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	r, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return r
}

func sc(t *testing.T, r *mcp.CallToolResult) map[string]any {
	t.Helper()
	m, ok := r.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("no structured content: %+v", r)
	}
	return m
}

func TestDiscoverAndLists(t *testing.T) {
	cs := connect(t, env(t, "MCPCONFORM_TOKEN"), nil)
	ir := cs.InitializeResult()
	if ir.ProtocolVersion != "2026-07-28" {
		t.Errorf("negotiated %q, want the stateless version (the SDK fell back to initialize)", ir.ProtocolVersion)
	}
	if ir.ServerInfo == nil || ir.ServerInfo.Name == "" {
		t.Errorf("serverInfo not read from the discover result's _meta: %+v", ir.ServerInfo)
	}
	if !strings.Contains(ir.Instructions, "fw_schema") {
		t.Errorf("instructions: %q", ir.Instructions)
	}
	if ir.Capabilities == nil || ir.Capabilities.Tools == nil || ir.Capabilities.Resources == nil || ir.Capabilities.Prompts == nil {
		t.Errorf("capabilities: %+v", ir.Capabilities)
	}

	tools, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) != 28 {
		t.Errorf("tools/list: %d tools, want 28", len(tools.Tools))
	}
	seen := map[string]bool{}
	for _, tl := range tools.Tools {
		seen[tl.Name] = true
		if tl.Annotations == nil || tl.Title == "" && tl.Annotations.Title == "" {
			t.Errorf("%s: no annotations or title", tl.Name)
		}
		if tl.InputSchema == nil {
			t.Errorf("%s: no input schema", tl.Name)
		}
	}
	for _, n := range []string{"fw_status", "fw_schema", "fw_candidate_create", "fw_set", "fw_diff", "fw_commit"} {
		if !seen[n] {
			t.Errorf("tool %s missing", n)
		}
	}
	// Positive control: a read-only token sees fewer tools.
	ro := connect(t, env(t, "MCPCONFORM_TOKEN_RO"), nil)
	rt, err := ro.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rt.Tools) >= len(tools.Tools) {
		t.Errorf("read-only token sees %d tools, full sees %d", len(rt.Tools), len(tools.Tools))
	}

	if _, err := cs.ListResourceTemplates(context.Background(), nil); err != nil {
		t.Errorf("resources/templates/list: %v", err)
	} else if tm, _ := cs.ListResourceTemplates(context.Background(), nil); len(tm.ResourceTemplates) == 0 {
		t.Error("no resource templates")
	}
	rr, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: "flintwall://config/test/link/lan0"})
	if err != nil || len(rr.Contents) == 0 || !strings.Contains(rr.Contents[0].Text, "lan0") {
		t.Errorf("resources/read: %v %+v", err, rr)
	}
	if _, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: "flintwall://config/test/nothing-here"}); err == nil {
		t.Error("reading a missing resource did not fail")
	}
	pl, err := cs.ListPrompts(context.Background(), nil)
	if err != nil || len(pl.Prompts) == 0 {
		t.Fatalf("prompts/list: %v %+v", err, pl)
	}
	pg, err := cs.GetPrompt(context.Background(), &mcp.GetPromptParams{Name: "add-firewall-rule", Arguments: map[string]string{"description": "allow ssh from 192.0.2.0/24"}})
	if err != nil || len(pg.Messages) == 0 {
		t.Errorf("prompts/get: %v %+v", err, pg)
	}
}

func TestReadTools(t *testing.T) {
	cs := connect(t, env(t, "MCPCONFORM_TOKEN"), nil)
	if r := call(t, cs, "fw_status", map[string]any{}); r.IsError || sc(t, r)["running"] == nil {
		t.Errorf("fw_status: %+v", r)
	}
	if r := call(t, cs, "fw_schema", map[string]any{"path": "/test/link"}); r.IsError {
		t.Errorf("fw_schema: %+v", r)
	}
	// Positive control for the next failure case: an unknown tool is an error, not a result.
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "fw_nothing", Arguments: map[string]any{}}); err == nil {
		t.Error("unknown tool did not fail")
	}
}

func running(t *testing.T, cs *mcp.ClientSession) string {
	t.Helper()
	return fmt.Sprint(sc(t, call(t, cs, "fw_status", map[string]any{}))["running"])
}

func stage(t *testing.T, cs *mcp.ClientSession, name string) string {
	t.Helper()
	id, _ := sc(t, call(t, cs, "fw_candidate_create", map[string]any{}))["id"].(string)
	if id == "" {
		t.Fatal("no candidate id")
	}
	if r := call(t, cs, "fw_add", map[string]any{"candidate": id, "path": "/test/link", "fields": map[string]any{"name": name, "mtu": 1400}}); r.IsError {
		t.Fatalf("fw_add: %+v", r.Content)
	}
	if r := call(t, cs, "fw_diff", map[string]any{"candidate": id}); r.IsError || !strings.Contains(fmt.Sprint(r.StructuredContent)+contentText(r), name) {
		t.Fatalf("fw_diff does not show %s: %+v", name, r)
	}
	return id
}

func contentText(r *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range r.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

func TestStagedFlowAndConfirmation(t *testing.T) {
	var asked atomic.Int32
	var action atomic.Value
	action.Store("accept")
	var confirm atomic.Bool
	confirm.Store(true)
	cs := connect(t, env(t, "MCPCONFORM_TOKEN"), func(r *mcp.ElicitRequest) *mcp.ElicitResult {
		asked.Add(1)
		return &mcp.ElicitResult{Action: action.Load().(string), Content: map[string]any{"confirm": confirm.Load()}}
	})
	before := running(t, cs)
	id := stage(t, cs, "wan9")

	// Dry run: nothing applied, nobody asked.
	dry := call(t, cs, "fw_commit", map[string]any{"candidate": id, "dry-run": true})
	if dry.IsError || running(t, cs) != before || asked.Load() != 0 {
		t.Errorf("dry-run: %+v running %s asked %d", dry, running(t, cs), asked.Load())
	}

	// Declined: asked once, nothing applied, candidate kept.
	action.Store("decline")
	r := call(t, cs, "fw_commit", map[string]any{"candidate": id, "message": "add wan9"})
	if asked.Load() != 1 || !r.IsError || running(t, cs) != before {
		t.Errorf("decline: asked %d, %+v, running %s (was %s)", asked.Load(), r, running(t, cs), before)
	}
	if r := call(t, cs, "fw_diff", map[string]any{"candidate": id}); r.IsError || !strings.Contains(fmt.Sprint(r.StructuredContent)+contentText(r), "wan9") {
		t.Errorf("candidate lost after decline: %+v", r)
	}

	// Accepted without the box ticked: nothing applied (positive control for the landing below).
	action.Store("accept")
	confirm.Store(false)
	if r := call(t, cs, "fw_commit", map[string]any{"candidate": id, "message": "add wan9"}); !r.IsError || running(t, cs) != before {
		t.Errorf("accept without confirm: %+v", r)
	}

	// Accepted and ticked: lands.
	confirm.Store(true)
	r = call(t, cs, "fw_commit", map[string]any{"candidate": id, "message": "add wan9"})
	if r.IsError || running(t, cs) == before {
		t.Fatalf("confirmed commit: %+v running %s, was %s", r, running(t, cs), before)
	}
	if got := call(t, cs, "fw_get", map[string]any{"path": "/test/link", "selector": "wan9"}); got.IsError {
		t.Errorf("committed row not readable: %+v", got)
	}
}

func TestNoElicitationStagesOnly(t *testing.T) {
	cs := connect(t, env(t, "MCPCONFORM_TOKEN"), nil)
	before := running(t, cs)
	id := stage(t, cs, "wan8")
	r := call(t, cs, "fw_commit", map[string]any{"candidate": id})
	if !r.IsError || running(t, cs) != before {
		t.Errorf("commit without elicitation: %+v", r)
	}
}

// raw sends one request without the SDK so a header can be wrong on purpose.
func raw(t *testing.T, method, token string, hdr map[string]string, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, env(t, "MCPCONFORM_URL"), strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestRawNegatives(t *testing.T) {
	tok := env(t, "MCPCONFORM_TOKEN")
	body := func(method string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	}
	good := map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/list"}
	// Positive control.
	if code, b := raw(t, "POST", tok, good, body("tools/list")); code != 200 {
		t.Fatalf("control: %d %s", code, b)
	}
	if code, _ := raw(t, "POST", "", good, body("tools/list")); code != 401 {
		t.Errorf("no token: %d, want 401", code)
	}
	if code, _ := raw(t, "GET", tok, good, ""); code != 405 {
		t.Errorf("GET: %d, want 405", code)
	}
	bad := map[string]string{}
	for k, v := range good {
		bad[k] = v
	}
	bad["Mcp-Method"] = "prompts/list"
	code, b := raw(t, "POST", tok, bad, body("tools/list"))
	var e struct {
		Error struct{ Code int } `json:"error"`
	}
	_ = json.Unmarshal(bytes.TrimSpace([]byte(b)), &e)
	if code != 400 || e.Error.Code != -32020 {
		t.Errorf("wrong Mcp-Method: %d %s, want 400 and -32020", code, b)
	}
}

func TestRawContentHeaders(t *testing.T) {
	tok := env(t, "MCPCONFORM_TOKEN")
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	h := func(ct, accept string) map[string]string {
		return map[string]string{"Content-Type": ct, "Accept": accept, "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/list"}
	}
	if code, b := raw(t, "POST", tok, h("application/json", "application/json, text/event-stream"), body); code != 200 {
		t.Fatalf("control: %d %s", code, b)
	}
	if code, _ := raw(t, "POST", tok, h("text/plain", "application/json, text/event-stream"), body); code != 415 {
		t.Errorf("text/plain body: %d, want 415", code)
	}
	if code, _ := raw(t, "POST", tok, h("application/json", "text/event-stream"), body); code != 406 {
		t.Errorf("Accept without application/json: %d, want 406", code)
	}
}
