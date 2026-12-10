package commit_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// T-WEB-18: a web session is not bound to the address it logged in from (A-3490), but each request is held to the
// user's allowed-address and the web service's allowed-from. A refused address is E-SOURCE-1 and audited,
// the session stays, and the next request from inside passes on the same cookie. Both families, and a move
// between them.
func TestWebRequestSource(t *testing.T) {
	w := newWebBox(t)
	for _, tc := range []struct{ login, from string }{{"192.0.2.10", "2001:db8:5::7"}, {"2001:db8:1::5", "192.0.2.77"}} {
		res, err := w.login("alice", w.pw, tc.login)
		if err != nil {
			t.Fatal(err)
		}
		v, _ := w.Engine.WebSessionByToken(res.Token)
		// Allowed: the other family, inside the user's allowed-address. The session's last source moves.
		if err := w.Engine.WebRequestSource(v.ID, tc.from); err != nil {
			t.Errorf("%s then %s: %v", tc.login, tc.from, err)
		}
		s, _ := w.Engine.SessionInfo(v.ID)
		if s.Source != tc.from || s.LoginSource != tc.login {
			t.Errorf("source %q login-source %q, want %q and %q", s.Source, s.LoginSource, tc.from, tc.login)
		}
		// Refused: an address outside allowed-address, and the session survives it.
		for _, bad := range []string{"198.51.100.9", "2001:db9::1"} {
			err := w.Engine.WebRequestSource(v.ID, bad)
			if err == nil || !strings.Contains(err.Error(), "E-SOURCE-1") && !strings.Contains(err.Error(), "can't be used from this address") {
				t.Errorf("%s: %v, want E-SOURCE-1", bad, err)
			}
			if _, ok := w.Engine.WebSessionByToken(res.Token); !ok {
				t.Fatalf("%s ended the session", bad)
			}
		}
		// The last source is not changed by a refused one, and the next from inside passes.
		if s, _ := w.Engine.SessionInfo(v.ID); s.Source != tc.from {
			t.Errorf("a refused address moved the source to %q", s.Source)
		}
		if err := w.Engine.WebRequestSource(v.ID, tc.login); err != nil {
			t.Errorf("back to the login address: %v", err)
		}
	}
	// The audit records the refusals once a minute for each address, not once for each request.
	count := func() int {
		n := 0
		for _, e := range w.Audit() {
			if e.Event == "session.refused-source" && e.Source == "198.51.100.9" {
				n++
			}
		}
		return n
	}
	before := count()
	res, _ := w.login("alice", w.pw, "192.0.2.10")
	v, _ := w.Engine.WebSessionByToken(res.Token)
	for i := 0; i < 5; i++ {
		w.Engine.WebRequestSource(v.ID, "198.51.100.9")
	}
	if got := count() - before; got != 1 {
		t.Errorf("%d audit entries for five refused requests from one address, want 1", got)
	}
}

// The web service's allowed-from is checked on every request too, not only at login; an address inside it
// is the control.
func TestWebRequestSourceFollowsAllowedFrom(t *testing.T) {
	w := newWebBox(t)
	res, _ := w.login("alice", w.pw, "192.0.2.10")
	v, _ := w.Engine.WebSessionByToken(res.Token)
	w.setWeb(system.WebServicePath, testbox.F{"allowed-from": []any{"192.0.2.0/24"}})
	if err := w.Engine.WebRequestSource(v.ID, "192.0.2.50"); err != nil {
		t.Errorf("inside both: %v", err)
	}
	if err := w.Engine.WebRequestSource(v.ID, "2001:db8:1::5"); err == nil {
		t.Error("an address inside the user's allowed-address but outside the service's allowed-from was served")
	}
}

// A commit that narrows the web service's allowed-from ends a session by its last source, not the address
// it logged in from: a session that moved inside the narrowed prefix survives, one that stayed outside does
// not.
func TestEndStaleSessionsByLastSource(t *testing.T) {
	w := newWebBox(t)
	moved, _ := w.login("alice", w.pw, "192.0.2.10")
	stayed, _ := w.login("alice", w.pw, "192.0.2.20")
	vm, _ := w.Engine.WebSessionByToken(moved.Token)
	if err := w.Engine.WebRequestSource(vm.ID, "2001:db8:1::5"); err != nil {
		t.Fatal(err)
	}
	// Narrow to the IPv6 prefix only: the moved session's login address is outside it, its last source inside.
	w.setWeb(system.WebServicePath, testbox.F{"allowed-from": []any{"2001:db8:1::/48"}})
	if _, ok := w.Engine.WebSessionByToken(moved.Token); !ok {
		t.Error("a session whose last source is inside the narrowed prefix was ended")
	}
	if _, ok := w.Engine.WebSessionByToken(stayed.Token); ok {
		t.Error("a session whose source is outside the narrowed prefix survived")
	}
}
