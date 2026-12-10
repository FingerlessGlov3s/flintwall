package cli

import (
	"bytes"
	"net/http"
	"strings"
	"sync"
	"testing"

	"flintwall.org/flintwall/internal/testbox"
)

// The web terminal's CLI is given its session and candidate by the core: it makes no session of its own (no
// POST to /rest/session), reads who it is with a GET, sends the given session and candidate with each request,
// and its own work is on the candidate it was handed. The control is a CLI with no session given, which does
// POST.
func TestCLIUsesAGivenSession(t *testing.T) {
	var mu sync.Mutex
	var posts int
	var sessionHdrs, candHdrs []string
	f := newFixtureWrapped(t, testbox.With{}, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			if r.Method == http.MethodPost && r.URL.Path == "/rest/session" {
				posts++
			}
			sessionHdrs = append(sessionHdrs, r.Header.Get("X-Flintwall-Session"))
			candHdrs = append(candHdrs, r.Header.Get("X-Flintwall-Candidate"))
			mu.Unlock()
			h.ServeHTTP(w, r)
		})
	})
	// The session the core would have made for the program, and a candidate of the same user.
	actor := testbox.Admin("alice")
	sess, err := f.Engine.NewSession(actor)
	if err != nil {
		t.Fatal(err)
	}
	actor.Session = sess.ID
	cand := f.Candidate(actor)

	var out, errb bytes.Buffer
	c, err := New(Options{Socket: f.sock, Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(""), Session: sess.ID, Candidate: cand})
	if err != nil {
		t.Fatalf("New: %v (%s)", err, errb.String())
	}
	if c.Session() != sess.ID {
		t.Errorf("the CLI's session = %q, want the given %q", c.Session(), sess.ID)
	}
	if err := c.Run("/test/link add name=lan9 mtu=1400"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotPosts := posts
	var sawSession, sawCand bool
	for i := range sessionHdrs {
		sawSession = sawSession || sessionHdrs[i] == sess.ID
		sawCand = sawCand || candHdrs[i] == cand
	}
	mu.Unlock()
	if gotPosts != 0 {
		t.Errorf("the CLI made %d sessions of its own, want none", gotPosts)
	}
	if !sawSession || !sawCand {
		t.Errorf("the given session was sent %v and the given candidate %v", sawSession, sawCand)
	}
	if info, err := f.Engine.CandidateInfoOf(actor, cand); err != nil || info.Pending == 0 {
		t.Errorf("the change is not on the given candidate: %+v %v", info, err)
	}

	// The control: with none given, the CLI makes its own.
	c2, err := New(Options{Socket: f.sock, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Stdin: strings.NewReader(""), Via: "ssh"})
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	mu.Lock()
	defer mu.Unlock()
	if posts != 1 {
		t.Errorf("a CLI with no session given made %d sessions, want 1", posts)
	}
}
