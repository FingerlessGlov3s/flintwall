package apisock

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
	sdk "flintwall.org/flintwall/sdk/addon"
)

const vpn = `{"name":"vpn","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"Test",
"processes":[{"name":"main","binary":"bin/x86_64/vpn"}],
"capabilities":{"claims":[{"path":"/test/tunnel","fields":["address"]}],"read":["/test/tunnel"]},
"objects":[{"path":"tunnel","kind":"collection","key":"name","title":"Tunnels","help":"Managed tunnels.",
 "fields":[{"name":"name","type":"label","required":true,"help":"Name."},
           {"name":"interface","type":"ref","ref":"/test/tunnel","required":true,"help":"The tunnel."}],
 "grants":[{"from":"interface","fields":["address"]}]}]}`

type hooks struct {
	ready, failed []string
	rows          map[string]map[string]any
}

func (h *hooks) RowStatus(name, path, id string, st map[string]any) {
	if h.rows == nil {
		h.rows = map[string]map[string]any{}
	}
	h.rows[name+" "+path+" "+id] = st
}

func (h *hooks) Ready(name string) { h.ready = append(h.ready, name) }
func (h *hooks) Report(name, status string, failed bool) {
	if failed {
		h.failed = append(h.failed, name+": "+status)
	}
}

func setup(t *testing.T, peer int) (*http.Client, *hooks, *testbox.Box) {
	t.Helper()
	cl, h, b, _, _ := setupWith(t, vpn, peer, func(b *testbox.Box, a commit.Actor, c string) {
		b.Add(a, c, "/addon/vpn/tunnel", map[string]any{"name": "t0", "interface": "tun0"})
	})
	return cl, h, b
}

func setupWith(t *testing.T, man string, peer int, rows func(b *testbox.Box, a commit.Actor, c string)) (*http.Client, *hooks, *testbox.Box, *Server, string) {
	t.Helper()
	return setupBox(t, man, peer, testbox.With{}, rows)
}

// setupBox is setupWith on a box with more objects and subsystems.
func setupBox(t *testing.T, man string, peer int, w testbox.With, rows func(b *testbox.Box, a commit.Actor, c string)) (*http.Client, *hooks, *testbox.Box, *Server, string) {
	t.Helper()
	m, err := manifest.Parse([]byte(man))
	if err != nil {
		t.Fatal(err)
	}
	objs, _ := m.SchemaObjects()
	w.Objects = append(append([]*schema.Object{&system.Addon}, objs...), w.Objects...)
	b := testbox.NewWith(t, w)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Add(a, c, system.AddonPath, map[string]any{"name": m.Name, "disabled": false})
	rows(b, a, c)
	b.MustApply(a, c)

	h := &hooks{}
	dir, err := os.MkdirTemp("", "fwa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	s, err := New(b.Engine, h, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.PeerUID = func(net.Conn) (int, error) { return peer, nil }
	s.Chown = nil
	p, err := s.Socket(m.Name, 3000, m)
	if err != nil {
		t.Skipf("no unix sockets here: %v", err)
	}
	t.Cleanup(func() { s.Close(m.Name) })
	cl := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Clean(p))
	}}}
	return cl, h, b, s, p
}

func do(t *testing.T, cl *http.Client, method, path, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, "http://addon"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := cl.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestAnotherUIDIsClosed(t *testing.T) {
	cl, h, _ := setup(t, 0) // root's connection to the addon's socket isn't the addon
	if code, _ := do(t, cl, http.MethodPost, "/addon/ready", ""); code != 0 || len(h.ready) != 0 {
		t.Fatalf("another uid reached the addon's socket: %d %v", code, h.ready)
	}
}

func TestAddonSeesItsScopesOnly(t *testing.T) {
	cl, h, b := setup(t, 3000)
	if code, body := do(t, cl, http.MethodPost, "/addon/ready", ""); code != http.StatusNoContent || len(h.ready) != 1 {
		t.Fatalf("ready: %d %s", code, body)
	}
	if code, body := do(t, cl, http.MethodGet, "/rest/test/tunnel", ""); code != http.StatusOK || !strings.Contains(body, "tun0") {
		t.Fatalf("reading its read scope: %d %s", code, body)
	}
	if code, _ := do(t, cl, http.MethodGet, "/rest/test/link", ""); code != http.StatusForbidden {
		t.Fatalf("reading outside its scopes: %d", code)
	}
	if code, body := do(t, cl, http.MethodGet, "/rest/addon/vpn/tunnel", ""); code != http.StatusOK || !strings.Contains(body, "t0") {
		t.Fatalf("reading its own config: %d %s", code, body)
	}
	if code, body := do(t, cl, http.MethodPatch, "/rest/managed/test/tunnel/tun0", `{"address":"2001:db8::9/64"}`); code != http.StatusOK {
		t.Fatalf("a managed write: %d %s", code, body)
	}
	if o, _ := b.Kernel.Object("tunnel/tun0"); o.Attrs["address"] != "2001:db8::9/64" {
		t.Fatalf("the kernel has %q", o.Attrs["address"])
	}
	if code, _ := do(t, cl, http.MethodPost, "/rest/candidate", `{}`); code < 400 {
		t.Fatalf("an addon opened a candidate: %d", code)
	}
	if code, _ := do(t, cl, http.MethodPost, "/addon/status", `{"status":"provider down","failed":true}`); code != http.StatusNoContent || len(h.failed) != 1 {
		t.Fatalf("a failure report: %d %v", code, h.failed)
	}
	// A row's status: of its own objects, and of nothing else's.
	_, cfg := b.Engine.Running()
	r1 := cfg.Rows("/addon/vpn/tunnel")[0].ID
	if code, body := do(t, cl, http.MethodPost, "/addon/row-status", `{"path":"/addon/vpn/tunnel","row":"`+r1+`","status":{"server":"north-2"}}`); code != http.StatusNoContent || h.rows["vpn /addon/vpn/tunnel "+r1]["server"] != "north-2" {
		t.Fatalf("its own row's status: %d %s %v", code, body, h.rows)
	}
	// By its key too, kept under the row's id; and not for a row that doesn't exist (S-4).
	if code, body := do(t, cl, http.MethodPost, "/addon/row-status", `{"path":"/addon/vpn/tunnel","row":"t0","status":{"server":"south-1"}}`); code != http.StatusNoContent || h.rows["vpn /addon/vpn/tunnel "+r1]["server"] != "south-1" {
		t.Fatalf("its own row's status by key: %d %s %v", code, body, h.rows)
	}
	if code, _ := do(t, cl, http.MethodPost, "/addon/row-status", `{"path":"/addon/vpn/tunnel","row":"made-up","status":{"server":"x"}}`); code != http.StatusNotFound || len(h.rows) != 1 {
		t.Fatalf("status of a row that doesn't exist: %d %v", code, h.rows)
	}
	for _, p := range []string{"/test/tunnel", "/addon/vpnx/tunnel", "/addon/other"} {
		if code, _ := do(t, cl, http.MethodPost, "/addon/row-status", `{"path":"`+p+`","row":"r1","status":{"server":"x"}}`); code != http.StatusForbidden {
			t.Fatalf("status of %s: %d", p, code)
		}
	}
}

// The SDK against the real socket and engine, so the SDK and the box agree on the API's shapes.
func TestSDKAgainstTheBox(t *testing.T) {
	cl, h, b := setup(t, 3000)
	c := sdk.NewHTTP(cl, "http://addon")
	ctx := context.Background()
	if err := c.Ready(ctx); err != nil || len(h.ready) != 1 {
		t.Fatal(err)
	}
	r, err := c.Set(ctx, "/test/tunnel", "tun0", map[string]any{"address": "2001:db8::a/64"}, nil)
	if err != nil || r.Revision != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	stale := int64(0)
	if _, err := c.Set(ctx, "/test/tunnel", "tun0", map[string]any{"address": "2001:db8::b/64"}, &stale); !sdk.Conflict(err) {
		t.Fatalf("stale: %v", err)
	}
	if o, _ := b.Kernel.Object("tunnel/tun0"); o.Attrs["address"] != "2001:db8::a/64" {
		t.Fatalf("kernel: %q", o.Attrs["address"])
	}
	rows, err := c.Rows(ctx, "/test/tunnel")
	if err != nil || len(rows) == 0 {
		t.Fatalf("rows: %v", err)
	}
	row, err := c.Row(ctx, "/test/tunnel", "tun0")
	if err != nil || row["name"] != "tun0" {
		t.Fatalf("row: %v %v", row, err)
	}
}
