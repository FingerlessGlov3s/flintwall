package apisock

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/testbox"
)

// An addon granted one tunnel's address and peer-key, with secrets, and reading /test/route only:
// what vpn-manager asks for, in the test schema.
const keys = `{"name":"keys","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"Test",
"processes":[{"name":"main","binary":"bin/x86_64/keys"}],
"capabilities":{"claims":[{"path":"/test/tunnel","fields":["address","peer-key"]}],"read":["/test/route"],"secrets":true},
"objects":[{"path":"tunnel","kind":"collection","key":"name","title":"Tunnels","help":"Managed tunnels.",
 "fields":[{"name":"name","type":"label","required":true,"help":"Name."},
           {"name":"interface","type":"ref","ref":"/test/tunnel","required":true,"help":"The tunnel."}],
 "grants":[{"from":"interface","fields":["address","peer-key"]}]}]}`

func keysBox(t *testing.T) (*http.Client, *testbox.Box, map[string]string) {
	t.Helper()
	ids := map[string]string{}
	cl, _, b, _, _ := setupWith(t, keys, 3000, func(b *testbox.Box, a commit.Actor, c string) {
		ids["tun1"] = b.Add(a, c, "/test/tunnel", map[string]any{"name": "tun1", "parent": "wan0", "peer-key": "not-a-real-operator-key"})
		b.Add(a, c, "/addon/keys/tunnel", map[string]any{"name": "t0", "interface": "tun0"})
	})
	_, cfg := b.Engine.Running()
	for _, r := range cfg.Rows("/test/tunnel") {
		ids[r.Get("name").Str()] = r.ID
	}
	return cl, b, ids
}

func secretURL(path, row, field string) string {
	return "/addon/secret?" + url.Values{"path": {path}, "row": {row}, "field": {field}}.Encode()
}

// S-1 and S-2 through the socket, as the review reproduced them: the addon can't take the
// operator's key on another tunnel, whether by pointing its own claimed field at the key's
// reference or by reading the reference from the routes that span the box. Its own key, written
// plain, is still its to read, and its read scope still reads.
func TestAddonCantReachAnotherSecret(t *testing.T) {
	cl, b, ids := keysBox(t)
	_, cfg := b.Engine.Running()
	tun1, _ := cfg.Row("/test/tunnel", ids["tun1"])
	stolen := tun1.Get("peer-key").Str()
	if stolen == "" {
		t.Fatal("the operator's key has no reference")
	}

	// Its scopes: /test/tunnel isn't one, /test/route and its own objects are.
	if code, _ := do(t, cl, http.MethodGet, "/rest/test/tunnel", ""); code != http.StatusForbidden {
		t.Fatalf("read outside its scopes: %d", code)
	}
	for _, p := range []string{"/rest/test/route", "/rest/addon/keys/tunnel"} {
		if code, body := do(t, cl, http.MethodGet, p, ""); code != http.StatusOK {
			t.Fatalf("the control, %s: %d %s", p, code, body)
		}
	}
	// S-2: nothing that spans the box, in either format, at any revision.
	for _, p := range []string{"/rest/export?format=json", "/rest/export", "/rest/audit", "/rest/history", "/rest/history/1",
		"/rest/history/diff?from=1&to=2", "/rest/diff?from=1", "/rest/status", "/rest/alarm", "/rest/safe-mode"} {
		code, body := do(t, cl, http.MethodGet, p, "")
		if code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", p, code)
		}
		if strings.Contains(body, stolen) {
			t.Errorf("%s gave the operator's key's reference", p)
		}
	}
	// A read-only action holds the same scopes as a GET: refused outside them, and inside them it
	// gets past the permission check (this test schema's tunnel has no such action, so 404).
	if code, _ := do(t, cl, http.MethodPost, "/rest/test/tunnel/action/status", "{}"); code != http.StatusForbidden {
		t.Errorf("a read-only action outside its scopes: %d", code)
	}
	if code, body := do(t, cl, http.MethodPost, "/rest/test/route/action/status", "{}"); code == http.StatusForbidden {
		t.Errorf("the control, a read-only action in its scope: %d %s", code, body)
	}

	// The control for S-1: its own key, written plain, is its to read.
	if code, body := do(t, cl, http.MethodPatch, "/rest/managed/test/tunnel/tun0", `{"peer-key":"not-a-real-addon-key"}`); code != http.StatusOK {
		t.Fatalf("the control, a plain key: %d %s", code, body)
	}
	if code, body := do(t, cl, http.MethodGet, secretURL("/test/tunnel", ids["tun0"], "peer-key"), ""); code != http.StatusOK || !strings.Contains(body, "not-a-real-addon-key") {
		t.Fatalf("the control, its own key: %d %s", code, body)
	}
	// S-1: the operator's reference, written into its granted tunnel, is refused, and the secret it
	// reads is still its own.
	ref, _ := json.Marshal(map[string]any{"peer-key": map[string]string{"secret-ref": stolen}})
	if code, body := do(t, cl, http.MethodPatch, "/rest/managed/test/tunnel/tun0", string(ref)); code != http.StatusBadRequest {
		t.Errorf("another secret's reference written into its field: %d %s", code, body)
	}
	code, body := do(t, cl, http.MethodGet, secretURL("/test/tunnel", ids["tun0"], "peer-key"), "")
	if strings.Contains(body, "not-a-real-operator-key") || code != http.StatusOK {
		t.Errorf("after the attempt: %d %s", code, body)
	}
	if code, body := do(t, cl, http.MethodGet, secretURL("/test/tunnel", ids["tun1"], "peer-key"), ""); code != http.StatusForbidden || strings.Contains(body, "operator") {
		t.Errorf("the operator's tunnel's key, asked for directly: %d %s", code, body)
	}
}
