//go:build linux

package nettest

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/addon/apisock"
	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// T-ADDONSEC (S-2; A-793, A-794): an approved addon, its requests made by a process
// of its own uid over its real socket, where the kernel's SO_PEERCRED names it, can't take the
// operator's key on another tunnel: not by writing the key's reference into the field it claims and
// reading that back, and not by reading the reference from the routes that span the box (export in
// both formats, history, a revision's diff, the audit log). Its own key, written plain, is still its
// to read, its read scope still reads, and a read-only action in its scope gets past the permission
// check: the controls. The connection of another uid (root) is closed unread, the control that the
// uid is what the kernel says. The engine is the test box's, with its fake subsystems: what's under
// test is the engine and API, not a kernel object. The finding doesn't depend on the address family;
// the tunnels' addresses are IPv6.

const addonsecManifest = `{"name":"keys","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"Test",
"processes":[{"name":"main","binary":"bin/x86_64/keys"}],
"capabilities":{"claims":[{"path":"/test/tunnel","fields":["address","peer-key"]}],"read":["/test/route"],"secrets":true},
"objects":[{"path":"tunnel","kind":"collection","key":"name","title":"Tunnels","help":"Managed tunnels.",
 "fields":[{"name":"name","type":"label","required":true,"help":"Name."},
           {"name":"interface","type":"ref","ref":"/test/tunnel","required":true,"help":"The tunnel."}],
 "grants":[{"from":"interface","fields":["address","peer-key"]}]}]}`

const addonsecUID = 3000

type addonsecHooks struct{}

func (addonsecHooks) Ready(string)                                     {}
func (addonsecHooks) Report(string, string, bool)                      {}
func (addonsecHooks) RowStatus(string, string, string, map[string]any) {}

// addonsecReply is one request's answer, as the addon's process saw it.
type addonsecReply struct {
	Code int    `json:"code"`
	Body string `json:"body"`
}

// addonsecRequests are what the addon's process asks, by label: method, path, body.
func addonsecRequests(ref, tun0, tun1 string) [][4]string {
	secret := func(row string) string {
		return "/addon/secret?" + url.Values{"path": {"/test/tunnel"}, "row": {row}, "field": {"peer-key"}}.Encode()
	}
	steal, _ := json.Marshal(map[string]any{"peer-key": map[string]string{"secret-ref": ref}})
	return [][4]string{
		{"scope-tunnel", "GET", "/rest/test/tunnel", ""},
		{"scope-route", "GET", "/rest/test/route", ""},
		{"scope-own", "GET", "/rest/addon/keys/tunnel", ""},
		{"export-json", "GET", "/rest/export?format=json", ""},
		{"export-cli", "GET", "/rest/export", ""},
		{"audit", "GET", "/rest/audit", ""},
		{"history", "GET", "/rest/history", ""},
		{"history-1", "GET", "/rest/history/1", ""},
		{"history-diff", "GET", "/rest/history/diff?from=1&to=2", ""},
		{"diff-from", "GET", "/rest/diff?from=1", ""},
		{"status", "GET", "/rest/status", ""},
		{"action-out", "POST", "/rest/test/tunnel/action/status", "{}"},
		{"action-in", "POST", "/rest/test/route/action/status", "{}"},
		{"write-plain", "PATCH", "/rest/managed/test/tunnel/tun0", `{"peer-key":"not-a-real-addon-key"}`},
		{"read-own", "GET", secret(tun0), ""},
		{"write-ref", "PATCH", "/rest/managed/test/tunnel/tun0", string(steal)},
		{"read-own-after", "GET", secret(tun0), ""},
		{"read-other", "GET", secret(tun1), ""},
		// The header that used to take an addon out of the route gate, the personal object that
		// is not managed state, a managed write that names nothing, and a body past what a row needs.
		{"via-status", "GET", "/rest/status", ""},
		{"via-alarm", "GET", "/rest/alarm", ""},
		{"via-history", "GET", "/rest/history", ""},
		{"via-session", "POST", "/rest/session", "{}"},
		{"pref-write", "PATCH", "/rest/system/user/preferences", `{"theme":"dark"}`},
		{"pref-clear", "POST", "/rest/system/user/preferences/action/clear-history", "{}"},
		{"empty-write", "PATCH", "/rest/managed/test/tunnel/tun1", "{}"},
		{"big-body", "PATCH", "/rest/managed/test/tunnel/tun0", `{"peer-key":"` + strings.Repeat("a", 300<<10) + `"}`},
	}
}

// addonsecClient is the addon's process: it asks, and writes the answers to a file.
func addonsecClient(t *testing.T) {
	sock, out := os.Getenv("FW_ADDONSEC_SOCKET"), os.Getenv("FW_ADDONSEC_OUT")
	cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	got := map[string]addonsecReply{}
	for _, r := range addonsecRequests(os.Getenv("FW_ADDONSEC_REF"), os.Getenv("FW_ADDONSEC_TUN0"), os.Getenv("FW_ADDONSEC_TUN1")) {
		req, _ := http.NewRequest(r[1], "http://addon"+r[2], strings.NewReader(r[3]))
		req.Header.Set("Content-Type", "application/json")
		if strings.HasPrefix(r[0], "via-") {
			req.Header.Set("X-Flintwall-Via", "cli")
		}
		resp, err := cl.Do(req)
		if err != nil {
			got[r[0]] = addonsecReply{Body: err.Error()}
			continue
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		got[r[0]] = addonsecReply{Code: resp.StatusCode, Body: string(b)}
	}
	data, _ := json.Marshal(got)
	if err := os.WriteFile(out, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAddonSecretsAndScopes(t *testing.T) {
	if os.Getenv("FW_ADDONSEC_SOCKET") != "" {
		addonsecClient(t)
		return
	}
	requireLab(t)
	m, err := manifest.Parse([]byte(addonsecManifest))
	if err != nil {
		t.Fatal(err)
	}
	objs, err := m.SchemaObjects()
	if err != nil {
		t.Fatal(err)
	}
	b := testbox.NewWith(t, testbox.With{Objects: append([]*schema.Object{&system.Addon}, objs...)})
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Add(a, c, "/test/tunnel", map[string]any{"name": "tun1", "parent": "wan0", "peer-key": "not-a-real-operator-key"})
	b.Add(a, c, system.AddonPath, map[string]any{"name": "keys", "disabled": false})
	b.Add(a, c, "/addon/keys/tunnel", map[string]any{"name": "t0", "interface": "tun0"})
	b.MustApply(a, c)
	_, cfg := b.Engine.Running()
	ids := map[string]string{}
	for _, r := range cfg.Rows("/test/tunnel") {
		ids[r.Get("name").Str()] = r.ID
	}
	tun1, _ := cfg.Row("/test/tunnel", ids["tun1"])
	ref := tun1.Get("peer-key").Str()
	if ref == "" {
		t.Fatal("the operator's key has no reference")
	}

	// The addon's socket, as the runner makes it: root and the addon's group, 0660, in a directory
	// its process can reach, and the real peer check.
	dir, err := os.MkdirTemp("", "fwaddonsec")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o755)
	s, err := apisock.New(b.Engine, addonsecHooks{}, filepath.Join(dir, "sock"), nil)
	if err != nil {
		t.Fatal(err)
	}
	sock, err := s.Socket("keys", addonsecUID, m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close("keys") })

	// The control for the peer check: root's connection is closed before an answer.
	rootCl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	if resp, err := rootCl.Get("http://addon/rest/test/route"); err == nil {
		resp.Body.Close()
		t.Fatalf("root's connection to the addon's socket was answered: %d", resp.StatusCode)
	}

	// The addon's process: this test binary, copied where its uid can run it, as uid and gid 3000.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "client")
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, data, 0o755); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "out")
	os.Mkdir(outDir, 0o700)
	os.Chown(outDir, addonsecUID, addonsecUID)
	out := filepath.Join(outDir, "replies.json")
	cmd := exec.Command(bin, "-test.run", "^TestAddonSecretsAndScopes$", "-test.count=1")
	cmd.Dir = dir
	cmd.Env = []string{"FW_ADDONSEC_SOCKET=" + sock, "FW_ADDONSEC_OUT=" + out, "FW_ADDONSEC_REF=" + ref,
		"FW_ADDONSEC_TUN0=" + ids["tun0"], "FW_ADDONSEC_TUN1=" + ids["tun1"]}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: addonsecUID, Gid: addonsecUID, NoSetGroups: true}}
	if o, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the addon's process: %v\n%s", err, o)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]addonsecReply
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	for label, r := range got {
		t.Logf("%-15s %d %.120s", label, r.Code, strings.ReplaceAll(r.Body, "\n", " "))
	}

	want := func(label string, code int) {
		t.Helper()
		if got[label].Code != code {
			t.Errorf("%s: %d, want %d: %.300s", label, got[label].Code, code, got[label].Body)
		}
	}
	// Scopes, and their controls.
	want("scope-tunnel", http.StatusForbidden)
	want("scope-route", http.StatusOK)
	want("scope-own", http.StatusOK)
	// S-2: nothing that spans the box, and no reference anywhere in what it got.
	for _, l := range []string{"export-json", "export-cli", "audit", "history", "history-1", "history-diff", "diff-from", "status"} {
		want(l, http.StatusForbidden)
	}
	for l, r := range got {
		if strings.Contains(r.Body, ref) {
			t.Errorf("%s gave the addon the operator's key's reference", l)
		}
		if strings.Contains(r.Body, "not-a-real-operator-key") {
			t.Errorf("%s gave the addon the operator's key", l)
		}
	}
	want("action-out", http.StatusForbidden)
	if got["action-in"].Code == http.StatusForbidden {
		t.Errorf("the control, a read-only action in its scope, was refused: %s", got["action-in"].Body)
	}
	// S-1: its own key, written plain, is its own; the operator's reference written into its field
	// is refused, and the key it reads is still its own.
	want("write-plain", http.StatusOK)
	want("read-own", http.StatusOK)
	if !strings.Contains(got["read-own"].Body, "not-a-real-addon-key") {
		t.Errorf("the control, its own key: %s", got["read-own"].Body)
	}
	want("write-ref", http.StatusBadRequest)
	want("read-own-after", http.StatusOK)
	if !strings.Contains(got["read-own-after"].Body, "not-a-real-addon-key") {
		t.Errorf("after the refused write, its key: %s", got["read-own-after"].Body)
	}
	want("read-other", http.StatusForbidden)
	for _, l := range []string{"via-status", "via-alarm", "via-history", "via-session", "pref-write", "pref-clear"} {
		want(l, http.StatusForbidden)
	}
	want("empty-write", http.StatusBadRequest)
	want("big-body", http.StatusRequestEntityTooLarge)

	// What the box holds says the same: the tunnel the addon was granted has its own key, and the
	// audit log has its refused write.
	_, cfg = b.Engine.Running()
	if er, ok := b.Engine.EffectiveView(cfg).Row("/test/tunnel", ids["tun0"]); !ok || er.Get("peer-key").Str() == ref {
		t.Error("the granted tunnel holds the operator's key's reference")
	}
	entries, err := b.Engine.AuditEntries(testbox.Admin("root"), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range entries {
		if en.User == "addon:keys" && strings.HasPrefix(en.Event, "personal.") {
			t.Errorf("an addon's personal write is in the audit log: %s", en.Event)
		}
	}
	denied := false
	for _, en := range entries {
		denied = denied || en.Event == "managed.write" && en.Result == "denied" && en.User == "addon:keys"
	}
	if !denied {
		t.Error("the refused write isn't in the audit log")
	}
}
