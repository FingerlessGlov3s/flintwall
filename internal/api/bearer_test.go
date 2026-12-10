package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

func strList(s ...string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

// tokenServer serves api.Bearer on real TCP sockets: IPv4 loopback, IPv6 loopback, and a dual-stack
// socket that an IPv4 client reaches as an IPv4-mapped peer. It makes a group, a user and tokens.
type tokenServer struct {
	t     *testing.T
	b     *box
	addrs map[string]string // name to host:port
}

func newTokenServer(t *testing.T) *tokenServer {
	t.Helper()
	b := newBox(t)
	handler, err := api.Bearer(b.Engine, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := &tokenServer{t: t, b: b, addrs: map[string]string{}}
	for name, addr := range map[string]string{"ipv4": "127.0.0.1:0", "ipv6": "[::1]:0", "mapped": "[::]:0"} {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Logf("no %s socket here: %v", name, err)
			continue
		}
		srv := &http.Server{Handler: handler}
		go srv.Serve(l)
		t.Cleanup(func() { srv.Close() })
		port := l.Addr().(*net.TCPAddr).Port
		switch name {
		case "ipv4":
			ts.addrs[name] = net.JoinHostPort("127.0.0.1", itoa(port))
		case "ipv6":
			ts.addrs[name] = net.JoinHostPort("::1", itoa(port))
		case "mapped":
			// Reached by IPv4: the server sees ::ffff:127.0.0.1.
			ts.addrs[name] = net.JoinHostPort("127.0.0.1", itoa(port))
		}
	}
	if ts.addrs["ipv4"] == "" {
		t.Skip("no TCP loopback")
	}
	return ts
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func (ts *tokenServer) setup() {
	root := testbox.Admin("root")
	c := ts.b.Candidate(root)
	ts.b.Add(root, c, system.GroupPath, testbox.F{"name": "mon", "path-rules": strList("/test:read,write"), "permissions": strList("commit"), "login-channels": strList("api")})
	ts.b.Add(root, c, system.UserPath, testbox.F{"name": "mona", "group": "mon", "allowed-address": strList("127.0.0.0/8", "::1/128", "192.0.2.0/24")})
	ts.b.MustApply(root, c)
}

func (ts *tokenServer) token(name string, over testbox.F) string {
	root := testbox.Admin("root")
	f := testbox.F{"name": name, "user": "mona", "scope": strList("/test:read"), "allowed-from": strList("127.0.0.0/8", "::1/128")}
	for k, v := range over {
		f[k] = v
	}
	c := ts.b.Candidate(root)
	_, info, err := ts.b.Engine.Add(root, c, system.TokenPath, f, commit.Placement{})
	if err != nil || len(info.Revealed) != 1 {
		ts.t.Fatalf("token: %v %+v", err, info.Revealed)
	}
	ts.b.MustApply(root, c)
	return info.Revealed[0].Value
}

func (ts *tokenServer) get(name, path, token string, extra map[string]string) (int, string) {
	ts.t.Helper()
	var rd io.Reader
	req, err := http.NewRequest("GET", "http://"+ts.addrs[name]+path, rd)
	if err != nil {
		ts.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, n, a string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", a)
	}}}
	res, err := cl.Do(req)
	if err != nil {
		ts.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

// T-TOKEN-1: the bearer handler on real sockets, for each way a peer can arrive. The value read is checked, not
// the status alone: the token's reply holds the row it was made to read.
func TestBearerOnRealSockets(t *testing.T) {
	ts := newTokenServer(t)
	ts.setup()
	root := testbox.Admin("root")
	c := ts.b.Candidate(root)
	ts.b.Add(root, c, "/test/link", testbox.F{"name": "lan7"})
	ts.b.MustApply(root, c)
	tok := ts.token("reader", nil)
	outside := ts.token("elsewhere", testbox.F{"allowed-from": strList("192.0.2.0/24")})
	for name := range ts.addrs {
		code, body := ts.get(name, "/rest/test/link", tok, nil)
		if code != http.StatusOK || !strings.Contains(body, "lan7") {
			t.Errorf("%s: %d %s", name, code, body)
		}
		past := func() { ts.b.Clock.Advance(20 * time.Minute) } // out of the lockout window between steps
		// Refused from outside allowed-from, with the same body as any other refusal: no oracle.
		code, deniedBody := ts.get(name, "/rest/test/link", outside, nil)
		if code != http.StatusUnauthorized || strings.Contains(deniedBody, "lan7") {
			t.Errorf("%s: a token used from outside allowed-from: %d %s", name, code, deniedBody)
		}
		past()
		_, wrongBody := ts.get(name, "/rest/test/link", wrongToken(tok), nil)
		if wrongBody != deniedBody {
			t.Errorf("%s: a wrong secret and a wrong source are told apart:\n%s\n%s", name, wrongBody, deniedBody)
		}
		// Nothing but the header: not a query string, not a cookie, not nothing.
		past()
		if code, _ := ts.get(name, "/rest/test/link?access_token="+tok, tok, nil); code != http.StatusUnauthorized {
			t.Errorf("%s: a token in the query string: %d", name, code)
		}
		past()
		if code, _ := ts.get(name, "/rest/test/link", tok, map[string]string{"Cookie": "token=" + tok}); code != http.StatusUnauthorized {
			t.Errorf("%s: a token in a cookie: %d", name, code)
		}
		past()
		if code, _ := ts.get(name, "/rest/test/link", "", nil); code != http.StatusUnauthorized {
			t.Errorf("%s: no token: %d", name, code)
		}
		// The client's own session and via headers are dropped.
		past()
		code, _ = ts.get(name, "/rest/test/link", tok, map[string]string{api.HeaderVia: "cli", api.HeaderSession: "nothing"})
		if code != http.StatusOK {
			t.Errorf("%s: with session headers: %d", name, code)
		}
		ts.b.Clock.Advance(time.Hour) // past the lockout window for the next socket
	}
}

// A read token can't write; a token with a write scope and commit can, and the audit entry names it.
// The source in the audit log is the peer's address, IPv4-mapped or not.
func TestBearerWritesAreHeldToTheScope(t *testing.T) {
	ts := newTokenServer(t)
	ts.setup()
	ro := ts.token("ro", nil)
	rw := ts.token("rw", testbox.F{"scope": strList("/test:read,write"), "permissions": strList("commit")})
	post := func(name, tok, path string, body any) (int, string) {
		data, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", "http://"+ts.addrs[name]+path, bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	for name := range ts.addrs {
		if code, _ := post(name, ro, "/rest/candidate", map[string]any{}); code != http.StatusForbidden {
			t.Errorf("%s: a read token opened a candidate: %d", name, code)
		}
		code, body := post(name, rw, "/rest/candidate", map[string]any{})
		if code != http.StatusCreated {
			t.Fatalf("%s: a write token's candidate: %d %s", name, code, body)
		}
		var m map[string]any
		json.Unmarshal([]byte(body), &m)
		id, _ := m["id"].(string)
		req, _ := http.NewRequest("POST", "http://"+ts.addrs[name]+"/rest/test/link", strings.NewReader(`{"name":"via`+name+`"}`))
		req.Header.Set("Authorization", "Bearer "+rw)
		req.Header.Set(api.HeaderCandidate, id)
		res, err := http.DefaultClient.Do(req)
		if err != nil || res.StatusCode != http.StatusCreated {
			t.Fatalf("%s: add: %v %v", name, err, res)
		}
		res.Body.Close()
		req, _ = http.NewRequest("POST", "http://"+ts.addrs[name]+"/rest/commit", strings.NewReader(`{"message":"by token"}`))
		req.Header.Set("Authorization", "Bearer "+rw)
		req.Header.Set(api.HeaderCandidate, id)
		res, err = http.DefaultClient.Do(req)
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("%s: commit: %v %v", name, err, res)
		}
		res.Body.Close()
	}
	got := map[string]bool{}
	for _, e := range ts.b.Audit() {
		if e.Event == "commit.applied" && e.Token == "mona/rw" {
			got[e.Source] = true
		}
	}
	if !got["127.0.0.1"] || (ts.addrs["ipv6"] != "" && !got["::1"]) {
		t.Errorf("audit sources for the token's commits: %v (the mapped peer should show as 127.0.0.1)", got)
	}
}

// Wrong secrets from one IPv6 /64 lock it, over a real socket; another /64 would still work, which the
// loopback can't show, so the control is the IPv4 socket from a different source key.
func TestBearerLockoutOverTCP(t *testing.T) {
	ts := newTokenServer(t)
	ts.setup()
	tok := ts.token("reader", nil)
	if ts.addrs["ipv6"] == "" {
		t.Skip("no IPv6 loopback")
	}
	wrong := wrongToken(tok)
	for i := 0; i < 5; i++ {
		ts.get("ipv6", "/rest/test/link", wrong, nil)
	}
	if code, _ := ts.get("ipv6", "/rest/test/link", tok, nil); code != http.StatusUnauthorized {
		t.Errorf("the right token from a locked /64: %d", code)
	}
	if code, _ := ts.get("ipv4", "/rest/test/link", tok, nil); code != http.StatusOK {
		t.Errorf("control: the IPv4 source is locked too: %d", code)
	}
}

// The premise of the "mapped" sockets above: a dual-stack listener reached by an IPv4 client sees an
// IPv4-mapped peer, so the bearer handler's unmapping is what makes the source match. Without it this
// test says the premise doesn't hold on this machine.
func TestDualStackListenerSeesMappedPeers(t *testing.T) {
	l, err := net.Listen("tcp", "[::]:0")
	if err != nil {
		t.Skip("no dual-stack socket")
	}
	defer l.Close()
	seen := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		seen <- c.RemoteAddr().String()
		c.Close()
	}()
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(l.Addr().(*net.TCPAddr).Port)))
	if err != nil {
		t.Skip("no IPv4 route to the dual-stack socket")
	}
	c.Close()
	if got := <-seen; !strings.HasPrefix(got, "[::ffff:127.0.0.1]") && !strings.HasPrefix(got, "127.0.0.1") {
		t.Errorf("peer %s", got)
	} else if strings.HasPrefix(got, "127.0.0.1") {
		t.Logf("this system reports the peer unmapped (%s): the mapped path is covered by the unit test of the source forms", got)
	}
}

// wrongToken changes the last character of a token, whatever it was.
func wrongToken(tok string) string {
	if tok[len(tok)-1] == 'A' {
		return tok[:len(tok)-1] + "B"
	}
	return tok[:len(tok)-1] + "A"
}
