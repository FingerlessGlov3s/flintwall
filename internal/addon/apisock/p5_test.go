package apisock

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

func doH(t *testing.T, cl *http.Client, method, path, body string, h map[string]string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, "http://addon"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range h {
		req.Header.Set(k, v)
	}
	resp, err := cl.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// The route gate holds whatever header the addon sends. The same top-level routes the
// scope test expects 403 from, each with the header that used to turn the gate off; the control is
// its own object, which still answers.
func TestAddonRouteGateHoldsWithTheViaHeader(t *testing.T) {
	cl, _, _ := keysBox(t)
	via := map[string]string{"X-Flintwall-Via": "cli"}
	for _, p := range []string{"/rest/status", "/rest/alarm", "/rest/safe-mode", "/rest/history", "/rest/history/1",
		"/rest/diff?from=1", "/rest/export", "/rest/candidate", "/rest/audit"} {
		if code, body := doH(t, cl, http.MethodGet, p, "", via); code != http.StatusForbidden {
			t.Errorf("GET %s with the header: %d %.80s, want 403", p, code, body)
		}
	}
	if code, body := doH(t, cl, http.MethodPost, "/rest/session", `{}`, via); code != http.StatusForbidden {
		t.Errorf("POST /rest/session with the header: %d %.80s, want 403", code, body)
	}
	if code, body := doH(t, cl, http.MethodGet, "/rest/addon/keys/tunnel", "", via); code != http.StatusOK {
		t.Errorf("the control, its own object with the header: %d %s", code, body)
	}
	if code, _ := doH(t, cl, http.MethodGet, "/rest/status", "", nil); code != http.StatusForbidden {
		t.Errorf("the control, no header: %d", code)
	}
}

// A personal object is a person's. An addon's write of the preferences and its
// clear-history are refused. The refusal is the gate's (the api package tests that it reads the personal flag).
func TestAddonCantWritePersonalObjects(t *testing.T) {
	cl, _, b, _, _ := setupBox(t, keys, 3000, testbox.With{Objects: nil}, func(*testbox.Box, commit.Actor, string) {})
	p := "/rest" + system.PreferencesPath
	// The control: the object is there and a person's own write of it works, so a refusal below is the
	// gate's and not a route that went missing.
	if _, err := b.Engine.SetPersonal(testbox.Admin("alice"), system.PreferencesPath, map[string]any{"theme": "dark"}); err != nil {
		t.Fatalf("the control, a person's own write: %v", err)
	}
	for _, c := range [][3]string{
		{http.MethodPatch, p, `{"theme":"dark"}`},
		{http.MethodPost, p + "/action/clear-history", `{}`},
	} {
		if code, body := do(t, cl, c[0], c[1], c[2]); code != http.StatusForbidden || !strings.Contains(body, "E-PERM") {
			t.Errorf("%s %s: %d %.80s, want 403 E-PERM", c[0], c[1], code, body)
		}
	}
	// The control: the same client, the same kind of write, on an object inside its approval, works.
	if code, body := do(t, cl, http.MethodGet, "/rest/addon/keys/tunnel", ""); code != http.StatusOK {
		t.Errorf("the control, its own object: %d %.80s", code, body)
	}
}

// A managed write that names nothing, on a row the addon has no claim on, is refused and
// answers like a row that isn't there. The control: a write of a claimed field to its row works.
func TestEmptyManagedWriteIsRefused(t *testing.T) {
	cl, _, _ := keysBox(t)
	c1, b1 := do(t, cl, http.MethodPatch, "/rest/managed/test/tunnel/tun1", `{}`)
	c2, b2 := do(t, cl, http.MethodPatch, "/rest/managed/test/tunnel/nope", `{}`)
	if c1 != http.StatusBadRequest || c2 != http.StatusBadRequest {
		t.Errorf("empty writes: %d %.80s / %d %.80s, want 400 for both", c1, b1, c2, b2)
	}
	// A named field on a row it has no claim on, and on a row that isn't there, answer alike.
	c3, _ := do(t, cl, http.MethodPatch, "/rest/managed/test/tunnel/tun1", `{"address":"2001:db8::9/64"}`)
	c4, _ := do(t, cl, http.MethodPatch, "/rest/managed/test/tunnel/nope", `{"address":"2001:db8::9/64"}`)
	if c3 != http.StatusForbidden || c4 != c3 {
		t.Errorf("an unclaimed row %d, a missing row %d, want the same 403", c3, c4)
	}
	if code, body := do(t, cl, http.MethodPatch, "/rest/managed/test/tunnel/tun0", `{"address":"2001:db8::9/64"}`); code != http.StatusOK {
		t.Errorf("the control, a claimed field: %d %s", code, body)
	}
}

// A body past what a row needs is refused before the API reads it; a row-sized one, the
// control, is read.
func TestAddonBodyIsBounded(t *testing.T) {
	cl, _, _ := keysBox(t)
	big := `{"address":"` + strings.Repeat("a", MaxBody+10) + `"}`
	if code, _ := do(t, cl, http.MethodPatch, "/rest/managed/test/tunnel/tun0", big); code != http.StatusRequestEntityTooLarge {
		t.Errorf("a body of %d bytes: %d, want 413", len(big), code)
	}
	// A body with no declared length (chunked) reaches the reader's own bound, not the header check.
	// It is valid JSON padded with blanks, so only the bound can refuse it: a reader with no bound
	// would answer 200.
	padded := `{"address":"2001:db8::9/64"}` + strings.Repeat(" ", MaxBody+10)
	req, _ := http.NewRequest(http.MethodPatch, "http://addon/rest/managed/test/tunnel/tun0", io.NopCloser(strings.NewReader(padded)))
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/json")
	if resp, err := cl.Do(req); err != nil {
		t.Errorf("a chunked body: %v", err)
	} else {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK || resp.StatusCode/100 == 2 {
			t.Errorf("a chunked body of %d bytes was read: %d", len(padded), resp.StatusCode)
		}
	}
	// The control on the same path: a chunked body inside the bound is read.
	req, _ = http.NewRequest(http.MethodPatch, "http://addon/rest/managed/test/tunnel/tun0", io.NopCloser(strings.NewReader(`{"address":"2001:db8::9/64"}`)))
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/json")
	if resp, err := cl.Do(req); err != nil {
		t.Errorf("a small chunked body: %v", err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("the control, a small chunked body: %d", resp.StatusCode)
		}
	}
	if code, body := do(t, cl, http.MethodPatch, "/rest/managed/test/tunnel/tun0", `{"address":"2001:db8::9/64"}`); code != http.StatusOK {
		t.Errorf("the control, a small body: %d %s", code, body)
	}
}
