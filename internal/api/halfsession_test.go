package api_test

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// refCode is RFC 6238's six-digit code, written here apart from internal/totp so the tests check the
// product against a second implementation.
func refCode(secret []byte, unix int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(unix/30))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	h := mac.Sum(nil)
	o := int(h[19] & 0xf)
	v := (uint32(h[o])&0x7f)<<24 | uint32(h[o+1])<<16 | uint32(h[o+2])<<8 | uint32(h[o+3])
	s := fmt.Sprintf("%010d", v)
	return s[len(s)-6:]
}

// a web user who must give a second factor, logged in from src: the token and CSRF token of a half session.
func (w *webSock) halfSession(src string) (tok, csrf string) {
	w.t.Helper()
	root := testbox.Admin("root")
	c := w.Candidate(root)
	if !w.Set(root, c, system.UserPath, "alice", testbox.F{"totp-required": true}) {
		w.t.Fatal("set totp-required")
	}
	w.MustApply(root, c)
	code, m := w.do(w.web, "POST", "/web/login", nil, map[string]any{"name": "alice", "password": w.pw, "source": src, "local": "192.0.2.1:443"})
	if code != 200 || m["second-factor"] != "enrol" {
		w.t.Fatalf("login: %d %v", code, m)
	}
	return m["token"].(string), m["csrf"].(string)
}

// A session that owes its second factor is answered 403, never 401: 401 is the web process's cue to clear
// the cookie, and a page that asked early would be logged out. Both families.
func TestHalfSessionIs403(t *testing.T) {
	for _, src := range []string{"192.0.2.10", "2001:db8::10"} {
		t.Run(src, func(t *testing.T) {
			w := newWebSock(t, nil)
			tok, csrf := w.halfSession(src)
			h := map[string]string{api.HeaderWebToken: tok, api.HeaderCSRF: csrf, api.HeaderWebSource: src}
			for _, path := range []string{"/rest/status", "/rest/system/user", "/rest/alarm"} {
				code, body := w.do(w.web, "GET", path, h, nil)
				if code != 403 || !strings.Contains(fmt.Sprint(body), "E-SECOND-FACTOR") {
					t.Errorf("%s in a half session: %d %v, want 403 E-SECOND-FACTOR", path, code, body)
				}
			}
			// The local socket's rule is the same for a local peer whose user needs a session.
			// What it may do: learn what it owes, and end itself.
			code, m := w.do(w.web, "GET", "/rest/session", h, nil)
			if code != 200 || m["second-factor"] != "enrol" || m["csrf"] != csrf || m["user"] != "alice" || m["via"] != "web" {
				t.Fatalf("GET /rest/session in a half session: %d %v", code, m)
			}
			for _, k := range []string{"permissions", "access", "safe-mode", "source", "group", "idle-limit"} {
				if _, ok := m[k]; ok {
					t.Errorf("a half session's answer has %q", k)
				}
			}
			// Enrolling and confirming give the second factor, on the same session, which then works.
			code, out := w.do(w.web, "POST", "/rest/system/user/alice/action/enrol-totp", h, map[string]any{"current-password": w.pw})
			if code != 200 || out["secret"] == nil {
				t.Fatalf("enrol-totp: %d %v", code, out)
			}
			secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(out["secret"].(string))
			if err != nil {
				t.Fatal(err)
			}
			code, out = w.do(w.web, "POST", "/rest/system/user/alice/action/confirm-totp", h, map[string]any{"code": refCode(secret, w.Clock.Now().Unix())})
			if code != 200 {
				t.Fatalf("confirm-totp: %d %v", code, out)
			}
			if code, body := w.do(w.web, "GET", "/rest/status", h, nil); code != 200 {
				t.Errorf("after the second factor: %d %v", code, body)
			}
			// The control: a dead token is a 401, which is the answer that means no session.
			if code, _ := w.do(w.web, "GET", "/rest/status", map[string]string{api.HeaderWebToken: "dead"}, nil); code != 401 {
				t.Errorf("a dead token: %d, want 401", code)
			}
			// A half session can log out.
			tok2, csrf2 := func() (string, string) {
				_, m := w.do(w.web, "POST", "/web/login", nil, map[string]any{"name": "alice", "password": w.pw, "source": src, "local": "192.0.2.1:443"})
				return m["token"].(string), m["csrf"].(string)
			}()
			if code, body := w.do(w.web, "DELETE", "/rest/session", map[string]string{api.HeaderWebToken: tok2, api.HeaderCSRF: csrf2, api.HeaderWebSource: src}, nil); code != 200 {
				t.Errorf("a half session logging out: %d %v", code, body)
			}
			if code, _ := w.do(w.web, "GET", "/rest/session", map[string]string{api.HeaderWebToken: tok2}, nil); code != 401 {
				t.Errorf("after logging out: %d, want 401", code)
			}
		})
	}
}

// The generated documents are answered before identity only on the local socket; through the web socket
// they wait for the second factor. The local socket is the control.
func TestHalfSessionDocuments(t *testing.T) {
	w := newWebSock(t, nil)
	tok, _ := w.halfSession("192.0.2.10")
	h := map[string]string{api.HeaderWebToken: tok, api.HeaderWebSource: "192.0.2.10"}
	for _, path := range []string{"/rest/schema", "/rest/schema/system/user", "/rest/openapi.json"} {
		if code, _ := w.do(w.web, "GET", path, h, nil); code != 403 {
			t.Errorf("%s through the web socket before the code: %d, want 403", path, code)
		}
		if code, _ := w.do(w.local, "GET", path, nil, nil); code != 200 {
			t.Errorf("%s on the local socket: %d, want 200", path, code)
		}
	}
	// A full session through the web socket reads them.
	w2 := newWebSock(t, nil)
	tok2, _ := w2.login("192.0.2.10")
	for _, path := range []string{"/rest/schema", "/rest/openapi.json"} {
		if code, _ := w2.do(w2.web, "GET", path, map[string]string{api.HeaderWebToken: tok2, api.HeaderWebSource: "192.0.2.10"}, nil); code != 200 {
			t.Errorf("%s through the web socket with a session: %d, want 200", path, code)
		}
	}
	// And none without one.
	if code, _ := w2.do(w2.web, "GET", "/rest/schema", nil, nil); code != 401 {
		t.Errorf("/rest/schema through the web socket with no session: %d, want 401", code)
	}
}

// unauthorisedCodes lists the code of every writeProblem(w, http.StatusUnauthorized, schema.Problem{...}) in a
// source file.
func unauthorisedCodes(t *testing.T, name string, src any) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) < 3 {
			return true
		}
		if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "writeProblem" {
			return true
		}
		if sel, ok := call.Args[1].(*ast.SelectorExpr); !ok || sel.Sel.Name != "StatusUnauthorized" {
			return true
		}
		lit, ok := call.Args[2].(*ast.CompositeLit)
		if !ok {
			codes = append(codes, "<not a literal>")
			return true
		}
		found := false
		for _, el := range lit.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Code" {
					if bl, ok := kv.Value.(*ast.BasicLit); ok {
						s, _ := strconv.Unquote(bl.Value)
						codes = append(codes, s)
						found = true
					}
				}
			}
		}
		if !found {
			codes = append(codes, "<no code>")
		}
		return true
	})
	return codes
}

// 401 means "no identity" and nothing else: the web process clears the session cookie on it. The core sends
// it only as E-AUTH (can't tell who) and E-SESSION (no such session); every other refusal of a session that
// exists is a 403.
func TestUnauthorisedMeansNoSession(t *testing.T) {
	allowed := map[string]bool{"E-AUTH": true, "E-SESSION": true}
	// The control: a fixture holding a third code is caught.
	fixture := `package x
func f() {
	writeProblem(w, http.StatusUnauthorized, schema.Problem{Code: "E-AUTH"})
	writeProblem(w, http.StatusUnauthorized, schema.Problem{Code: "E-SECOND-FACTOR"})
}`
	var bad []string
	for _, c := range unauthorisedCodes(t, "fixture.go", fixture) {
		if !allowed[c] {
			bad = append(bad, c)
		}
	}
	if len(bad) != 1 || bad[0] != "E-SECOND-FACTOR" {
		t.Fatalf("the checker missed the fixture's third code: %v", bad)
	}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no source files: %v", err)
	}
	sort.Strings(files)
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		if _, err := os.Stat(f); err != nil {
			t.Fatal(err)
		}
		for _, c := range unauthorisedCodes(t, f, nil) {
			n++
			if !allowed[c] {
				t.Errorf("%s answers 401 with %s: a 401 means no identity (E-AUTH, E-SESSION), and anything else is a 403", f, c)
			}
		}
	}
	if n == 0 {
		t.Error("found no 401 at all: the check is not reading the source")
	}
}
