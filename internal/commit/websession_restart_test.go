package commit_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// restartBox is a web box whose saved sessions go to a file of the test's own, on a fake boot.
type restartBox struct {
	*webBox
	file  string
	boot  string
	clock float64
}

func newRestartBox(t *testing.T) *restartBox {
	t.Helper()
	r := &restartBox{webBox: newWebBox(t), boot: "boot-a", clock: 1000}
	r.file = filepath.Join(t.TempDir(), "web-sessions.json")
	t.Cleanup(commit.SetWebSessionHooks(r.file, func() string { return r.boot }, func() (float64, error) { return r.clock, nil }))
	return r
}

// restart saves, makes a new engine over the same data, and loads, the downtime on the boot clock.
func (r *restartBox) restart(down time.Duration) (restored, dropped int, err error) {
	r.T.Helper()
	if err := r.Engine.SaveWebSessions(); err != nil {
		r.T.Fatal(err)
	}
	r.clock += down.Seconds()
	r.Clock.Advance(down)
	r.Restart()
	return r.Engine.LoadWebSessions()
}

// A session a planned restart saved is served again by the same cookie, with the same CSRF token and its
// candidate; the file is gone after the load. Both families.
func TestWebSessionsKeptAcrossPlannedRestart(t *testing.T) {
	r := newRestartBox(t)
	a, _ := r.login("alice", r.pw, "192.0.2.10")
	b, _ := r.login("alice", r.pw, "2001:db8:1::5")
	va, _ := r.Engine.WebSessionByToken(a.Token)
	cand, err := r.Engine.NewCandidate(r.Engine.ActorForSession("alice"))
	if err != nil {
		t.Fatal(err)
	}
	n, d, err := r.restart(5 * time.Second)
	if err != nil || n != 2 || d != 0 {
		t.Fatalf("restored %d, dropped %d, %v", n, d, err)
	}
	if _, err := os.Stat(r.file); !os.IsNotExist(err) {
		t.Error("the file is still there after the load")
	}
	for _, res := range []commit.WebLoginResult{a, b} {
		v, ok := r.Engine.WebSessionByToken(res.Token)
		if !ok || v.CSRF != res.CSRF || v.User != "alice" {
			t.Fatalf("the cookie after the restart: %v %+v", ok, v)
		}
	}
	vb, _ := r.Engine.WebSessionByToken(a.Token)
	if vb.ID != va.ID {
		t.Errorf("the session id changed: %s then %s", va.ID, vb.ID)
	}
	if got := r.Engine.Candidates(r.Engine.ActorForSession("alice")); len(got) != 1 || got[0].ID != cand.ID {
		t.Errorf("the candidate after the restart: %+v, want %s", got, cand.ID)
	}
	if !r.HasAudit("session.restore") {
		t.Error("no session.restore in the audit log")
	}
	// The session is as old as it was, plus the time the core was down: the lifetime still counts it.
	s, _ := r.Engine.SessionInfo(va.ID)
	if age := r.Clock.Now().Sub(s.Started); age < 5*time.Second {
		t.Errorf("the restored session's age %v leaves out the downtime", age)
	}
	// The file is used once: a second load finds nothing.
	if n, _, _ := r.Engine.LoadWebSessions(); n != 0 {
		t.Errorf("a second load restored %d", n)
	}
}

// Each way the file or a session can be unfit is refused, beside a passing case (the test above).
func TestWebSessionsRefusedAcrossRestart(t *testing.T) {
	cases := []struct {
		name  string
		setup func(r *restartBox)
		down  time.Duration
		want  int // sessions restored
	}{
		{"another boot", func(r *restartBox) {}, time.Second, 0},
		{"too old", func(r *restartBox) {}, 121 * time.Second, 0},
		{"just inside the limit", func(r *restartBox) {}, 119 * time.Second, 1},
		{"the lifetime passed while down", func(r *restartBox) {
			r.setWeb(system.WebServicePath, testbox.F{"session-lifetime": "30m"})
		}, 100 * time.Second, 1},
		{"the user was removed", func(r *restartBox) {
			addUser(t, r.Box, r.root, "carol", "full", r.pw, "2001:db8::/32", "192.0.2.0/24") // another full user, so alice can go
			c := r.Candidate(r.root)
			if _, err := r.Engine.Remove(r.root, c, system.UserPath, "alice"); err != nil {
				r.T.Fatal(err)
			}
			r.MustApply(r.root, c)
		}, time.Second, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRestartBox(t)
			res, _ := r.login("alice", r.pw, "192.0.2.10")
			if err := r.Engine.SaveWebSessions(); err != nil {
				t.Fatal(err)
			}
			tc.setup(r)
			// The core writes the file a last time as it closes; the boot and the time down are what
			// follow the exit.
			r.Restart()
			if tc.name == "another boot" {
				r.boot = "boot-b"
			}
			r.clock += tc.down.Seconds()
			r.Clock.Advance(tc.down)
			n, _, _ := r.Engine.LoadWebSessions()
			if n != tc.want {
				t.Errorf("restored %d, want %d", n, tc.want)
			}
			if _, ok := r.Engine.WebSessionByToken(res.Token); ok != (tc.want == 1) {
				t.Errorf("cookie served = %v, want %v", ok, tc.want == 1)
			}
			if _, err := os.Stat(r.file); !os.IsNotExist(err) {
				t.Error("the file is still there")
			}
		})
	}
}

// A session whose user moved to a group with no web channel, or whose last source no longer passes allowed-from,
// is not brought back; the same session with neither change is (the first test).
func TestWebSessionsRefusedWhenNoLongerAllowed(t *testing.T) {
	for _, src := range []string{"192.0.2.10", "2001:db8:1::5"} {
		r := newRestartBox(t)
		res, _ := r.login("alice", r.pw, src)
		if err := r.Engine.SaveWebSessions(); err != nil {
			t.Fatal(err)
		}
		// allowed-from narrows to a prefix that excludes the source, while the core is "down": the save is
		// unchanged, the config is not.
		r.setWeb(system.WebServicePath, testbox.F{"allowed-from": []any{"198.51.100.0/24", "2001:db8:9::/48"}})
		r.Restart()
		if n, _, _ := r.Engine.LoadWebSessions(); n != 0 {
			t.Errorf("%s: a session outside the narrowed allowed-from came back", src)
		}
		if _, ok := r.Engine.WebSessionByToken(res.Token); ok {
			t.Errorf("%s: its cookie works", src)
		}
	}
}

// Nothing is saved without a boot clock, and a file that is not JSON is refused and removed.
func TestWebSessionsBadFile(t *testing.T) {
	r := newRestartBox(t)
	if err := os.WriteFile(r.file, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, _, err := r.Engine.LoadWebSessions(); err == nil || n != 0 {
		t.Errorf("a bad file: %d, %v", n, err)
	}
	if _, err := os.Stat(r.file); !os.IsNotExist(err) {
		t.Error("a bad file was left")
	}
	if n, d, err := r.Engine.LoadWebSessions(); n != 0 || d != 0 || err != nil {
		t.Errorf("no file: %d %d %v", n, d, err)
	}
}

// A-3998: the core goes on serving between the save and its exit. A logout or a kill in that time,
// and a password change, are not undone by the load. Both families. Controls: the session nobody ended comes
// back; and the file kept from before the password change (as if the last write were lost) is still refused
// for that user, because the load compares the revision the sessions were saved under with the running one.
func TestWebSessionsEndedAfterTheSaveStayEnded(t *testing.T) {
	r := newRestartBox(t)
	keep, _ := r.login("alice", r.pw, "192.0.2.10")
	out, _ := r.login("alice", r.pw, "2001:db8:1::5")
	killed, _ := r.login("alice", r.pw, "192.0.2.11")
	if err := r.Engine.SaveWebSessions(); err != nil {
		t.Fatal(err)
	}
	r.Engine.WebLogout(out.Token)
	vk, _ := r.Engine.WebSessionByToken(killed.Token)
	if err := r.Engine.KillSession(r.root, vk.ID); err != nil {
		t.Fatal(err)
	}
	r.clock += 2
	r.Clock.Advance(2 * time.Second)
	r.Restart() // Close writes the file a last time
	n, _, err := r.Engine.LoadWebSessions()
	if err != nil || n != 1 {
		t.Fatalf("restored %d (%v), want the one nobody ended", n, err)
	}
	if _, ok := r.Engine.WebSessionByToken(keep.Token); !ok {
		t.Error("control: the session nobody ended did not come back")
	}
	for name, res := range map[string]commit.WebLoginResult{"logged out": out, "killed": killed} {
		if _, ok := r.Engine.WebSessionByToken(res.Token); ok {
			t.Errorf("the session %s after the save came back", name)
		}
	}
}

func TestWebSessionsSavedBeforeAPasswordChangeAreRefused(t *testing.T) {
	r := newRestartBox(t)
	a, _ := r.login("alice", r.pw, "2001:db8:1::5")
	if err := r.Engine.SaveWebSessions(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(r.file)
	if err != nil {
		t.Fatal(err)
	}
	c := r.Candidate(r.root)
	if !r.Set(r.root, c, system.UserPath, "alice", testbox.F{"password": newPassword(t)}) {
		t.Fatal("set the password")
	}
	r.MustApply(r.root, c)
	r.clock += 2
	r.Clock.Advance(2 * time.Second)
	r.Restart()
	// The last write is lost: the file is the one from before the password change.
	if err := os.WriteFile(r.file, before, 0o600); err != nil {
		t.Fatal(err)
	}
	n, d, err := r.Engine.LoadWebSessions()
	if err != nil || n != 0 || d != 1 {
		t.Errorf("a session saved before its password changed: restored %d, dropped %d, %v", n, d, err)
	}
	if _, ok := r.Engine.WebSessionByToken(a.Token); ok {
		t.Error("it came back")
	}
}
