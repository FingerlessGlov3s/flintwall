package cli

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/daemon"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox"
)

// Auto-commit (D-05). Expected results come from the engine's own record of what ran, never
// from what the CLI printed, so a CLI that only said it committed would fail.

// socketAs is another socket on the same engine, for another user, as their own login gets.
func (f *fixture) socketAs(user string) string {
	f.t.Helper()
	srv, err := api.New(f.Engine, func(*http.Request) (commit.Actor, error) { return testbox.Admin(user), nil }, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "cl")
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := daemon.ListenUnix(sock, 0o660)
	if err != nil {
		f.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- api.Serve(ctx, l, srv.Handler()) }()
	f.t.Cleanup(func() {
		cancel()
		<-done
	})
	return sock
}

// termSession is an interactive session, with a terminal, on a socket.
func (f *fixture) termSession(sock string) *session {
	f.t.Helper()
	var out, errb bytes.Buffer
	term, _ := fakeTerminal("")
	c, err := New(Options{Socket: sock, Stdout: &out, Stderr: &errb, Term: term, Via: "ssh", Source: "192.0.2.10"})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(c.Close)
	return &session{CLI: c, out: &out, errb: &errb, t: f.t}
}

// scriptSession is a session with no terminal, on a socket.
func (f *fixture) scriptSession(sock string) *session {
	f.t.Helper()
	var out, errb bytes.Buffer
	c, err := New(Options{Socket: sock, Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(""), Via: "ssh", Source: "2001:db8::10"})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(c.Close)
	return &session{CLI: c, out: &out, errb: &errb, t: f.t}
}

func (f *fixture) rev() int {
	rev, _ := f.Engine.Running()
	return rev
}

// running reads a field of a running row, by key.
func (f *fixture) running(path, key, field string) string {
	f.t.Helper()
	_, cfg := f.Engine.Running()
	for _, r := range cfg.Rows(path) {
		if r.Get(f.Registry.Object(path).Key).String() == key || r.Get(f.Registry.Object(path).Key).Str() == key {
			v := r.Get(field)
			if v.IsZero() {
				return ""
			}
			return v.String()
		}
	}
	return "(no row)"
}

func (f *fixture) entry(rev int) commit.HistoryEntry {
	f.t.Helper()
	h, err := f.Engine.HistoryAt(rev)
	if err != nil {
		f.t.Fatal(err)
	}
	return h
}

func (s *session) pendingNow() int {
	s.t.Helper()
	if s.c.Candidate == "" {
		return 0
	}
	info, err := s.candidateInfo()
	if err != nil {
		s.t.Fatal(err)
	}
	return info.Pending
}

// Auto mode commits each command that changes the candidate, on its own, with the command as
// its message and the session's id, on IPv6 and IPv4 rows. A command that changes nothing, or
// only reads, commits nothing.
func TestAutoCommitsEachValidCommand(t *testing.T) {
	f, _ := setup(t)
	s := f.termSession(f.sock)
	if strings.Contains(s.Prompt(), "<AUTO>") {
		t.Fatal("control: the prompt says auto before it's on")
	}
	s.ok("/commit auto=on")
	if !strings.Contains(s.Prompt(), "<AUTO>") {
		t.Errorf("the prompt doesn't show auto mode: %q", s.Prompt())
	}
	rev := f.rev()
	steps := []struct{ line, path, key, field, want string }{
		{"/test/link set wan0 mtu=1300", fake.Link.Path, "wan0", "mtu", "1300"},
		{"/test/route add dst=2001:DB8:5::/48 via=tun0", fake.Route.Path, "2001:db8:5::/48", "via", ""},
		{"/test/route add dst=198.51.100.0/24 via=tun0", fake.Route.Path, "198.51.100.0/24", "via", ""},
	}
	for i, st := range steps {
		s.ok(st.line)
		if got := f.rev(); got != rev+i+1 {
			t.Fatalf("%s: running is %d, want %d: each command is its own commit", st.line, got, rev+i+1)
		}
		h := f.entry(rev + i + 1)
		if !h.Auto || h.Session != s.Session() || h.Message != st.line || h.Status != store.Applied {
			t.Errorf("%s: history %+v", st.line, h)
		}
		if got := f.running(st.path, st.key, st.field); got == "(no row)" || (st.want != "" && got != st.want) {
			t.Errorf("%s: running %s %s is %q", st.line, st.key, st.field, got)
		}
		if n := s.pendingNow(); n != 0 {
			t.Errorf("%s: %d still staged", st.line, n)
		}
	}
	if !strings.Contains(f.Kernel.Dump()["link/wan0"]["mtu"], "1300") {
		t.Errorf("the kernel's link: %v", f.Kernel.Dump()["link/wan0"])
	}
	// Changing nothing, or only reading, isn't a change, so nothing is committed.
	head := f.rev()
	s.ok("/test/link set wan0 mtu=1300")
	s.ok("/test/link print")
	s.ok("/diff")
	if got := f.rev(); got != head {
		t.Errorf("a command that changed nothing made commit %d", got)
	}
	// /history groups the run under the session, with the way to undo it.
	out := s.ok("/history")
	if !strings.Contains(out, "auto-commit session "+s.Session()) || !strings.Contains(out, "3 commits") ||
		!strings.Contains(out, "/rollback session="+s.Session()) {
		t.Errorf("history isn't grouped by session:\n%s", out)
	}
	if strings.Count(out, "auto-commit session") != 1 {
		t.Errorf("one run should be one group:\n%s", out)
	}
	// Control: the base commit was staged, and isn't in the group.
	if !strings.Contains(out, "base") || strings.Index(out, "base") < strings.Index(out, "auto-commit session") {
		t.Errorf("the staged commit should be listed on its own, after the group:\n%s", out)
	}
	// Off again: staged, as before.
	s.ok("/commit auto=off")
	s.ok("/test/link set wan0 mtu=1301")
	if f.rev() != head || s.pendingNow() != 1 || strings.Contains(s.Prompt(), "<AUTO>") {
		t.Errorf("auto=off: running %d, %d staged, prompt %q", f.rev(), s.pendingNow(), s.Prompt())
	}
}

// A candidate that doesn't validate yet stays staged, with one line saying why, and the
// command that makes it valid commits everything staged since, in one commit.
func TestAutoCommitWaitsForAValidCandidate(t *testing.T) {
	f, _ := setup(t)
	s := f.termSession(f.sock)
	s.ok("/commit auto=on")
	rev := f.rev()
	out := s.ok("/test/tunnel add name=tun1")
	if f.rev() != rev {
		t.Fatalf("a tunnel with no parent was committed as %d", f.rev())
	}
	if s.pendingNow() != 1 || !strings.Contains(out, "staged, not committed yet") || !strings.Contains(out, "parent") {
		t.Errorf("staged %d, said %q", s.pendingNow(), out)
	}
	if strings.Count(strings.TrimSpace(out), "\n") != 0 {
		t.Errorf("why it's staged should be one line: %q", out)
	}
	if p := s.Prompt(); !strings.Contains(p, "[+1]") || !strings.Contains(p, "<AUTO>") {
		t.Errorf("prompt: %q", p)
	}
	// Another change that leaves it invalid stays staged too.
	s.ok("/test/link set lan0 mtu=1450")
	if f.rev() != rev || s.pendingNow() != 2 {
		t.Fatalf("running %d, %d staged", f.rev(), s.pendingNow())
	}
	// Reading isn't a change, so it doesn't try again.
	if out := s.ok("/test/tunnel print"); strings.Contains(out, "staged, not committed") {
		t.Errorf("a print tried to commit: %q", out)
	}
	// The command that makes it valid commits all three together.
	s.ok("/test/tunnel set tun1 parent=lan0")
	if f.rev() != rev+1 {
		t.Fatalf("running %d, want %d", f.rev(), rev+1)
	}
	h := f.entry(rev + 1)
	want := "/test/tunnel add name=tun1; /test/link set lan0 mtu=1450; /test/tunnel set tun1 parent=lan0"
	if !h.Auto || h.Message != want {
		t.Errorf("history: %+v", h)
	}
	if f.running(fake.Tunnel.Path, "tun1", "parent") == "(no row)" || f.running(fake.Link.Path, "lan0", "mtu") != "1450" {
		t.Errorf("not running: tun1 %q, lan0 mtu %q", f.running(fake.Tunnel.Path, "tun1", "parent"), f.running(fake.Link.Path, "lan0", "mtu"))
	}
	if s.pendingNow() != 0 || strings.Contains(s.Prompt(), "[+") {
		t.Errorf("still staged: %d, %q", s.pendingNow(), s.Prompt())
	}
}

// A change that needs a confirm, or a warning that needs acknowledging, still asks, exactly as
// /commit would, and stays staged until it's answered.
func TestAutoCommitStillAsks(t *testing.T) {
	f, _ := setup(t)
	s := f.termSession(f.sock)
	s.ok("/commit auto=on")
	rev := f.rev()

	// The management port needs a confirm (A-128).
	code, msg := s.code("/system/service/ssh set port=2222")
	if code != ExitRefused || !strings.Contains(msg, "confirm") || !strings.Contains(msg, "staged") {
		t.Errorf("a management change: %d %q", code, msg)
	}
	if f.rev() != rev || s.pendingNow() != 1 {
		t.Fatalf("it went in without a confirm: running %d, %d staged", f.rev(), s.pendingNow())
	}
	if code, msg := s.code("/commit confirm=5m"); code != ExitOK {
		t.Fatalf("with a confirm: %d %s", code, msg)
	}
	if f.rev() != rev+1 || !f.entry(rev+1).Auto || f.entry(rev+1).Message != "/system/service/ssh set port=2222" {
		t.Errorf("the confirmed commit: running %d, %+v", f.rev(), f.entry(rev+1))
	}
	if code, msg := s.code("/confirm"); code != ExitOK {
		t.Fatalf("/confirm: %d %s", code, msg)
	}

	// A warning: tun0's parent link disabled.
	rev = f.rev()
	code, msg = s.code("/test/link disable wan0")
	if code != ExitRefused || !strings.Contains(msg, "acknowledge=L-T01") {
		t.Errorf("a warning: %d %q", code, msg)
	}
	if f.rev() != rev || s.pendingNow() != 1 {
		t.Fatalf("it went in unacknowledged: running %d, %d staged", f.rev(), s.pendingNow())
	}
	// Control: acknowledged, it goes in.
	if code, msg := s.code("/commit acknowledge=L-T01"); code != ExitOK {
		t.Fatalf("acknowledged: %d %s", code, msg)
	}
	if f.rev() != rev+1 || f.running(fake.Link.Path, "wan0", "disabled") != "true" {
		t.Errorf("acknowledged: running %d, disabled %q", f.rev(), f.running(fake.Link.Path, "wan0", "disabled"))
	}
}

// D-02 with auto mode: everything applies as it's typed, and losing the session reverts the
// whole run, back to the checkpoint.
func TestAutoCommitWithSafeModeRevertsTheRun(t *testing.T) {
	f, _ := setup(t)
	s := f.termSession(f.sock)
	checkpoint := testbox.Dump(f.Kernel.Dump())
	start := f.rev()
	s.ok("/safe-mode on")
	s.ok("/commit auto=on")
	s.ok("/test/link set wan0 mtu=1300")
	s.ok("/test/route add dst=2001:db8:7::/48 via=tun0")
	s.ok("/test/route add dst=203.0.113.0/24 via=tun0")
	if f.rev() != start+3 {
		t.Fatalf("running %d, want %d", f.rev(), start+3)
	}
	if st := f.Engine.SafeModeStatus(); st == nil || st.Commits != 3 {
		t.Fatalf("safe mode's count: %+v", st)
	}
	s.refresh()
	if p := s.Prompt(); !strings.Contains(p, "<SAFE 3>") || !strings.Contains(p, "<AUTO>") {
		t.Errorf("prompt: %q", p)
	}
	if testbox.Dump(f.Kernel.Dump()) == checkpoint {
		t.Fatal("control: the run should have changed the kernel")
	}
	// Within the grace period nothing happens.
	f.Clock.Advance(10 * time.Second)
	f.Engine.Tick(context.Background())
	if f.Engine.SafeModeStatus() == nil || f.rev() != start+3 {
		t.Fatal("reverted while the session was there")
	}
	// The session's path dies: its held connection goes.
	s.guardStop()
	s.guardStop = nil
	deadline := time.Now().Add(10 * time.Second)
	for f.Engine.SafeModeStatus() != nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		f.Clock.Advance(31 * time.Second)
		f.Engine.Tick(context.Background())
	}
	if f.Engine.SafeModeStatus() != nil {
		t.Fatal("safe mode didn't revert after the session was lost")
	}
	if got := testbox.Dump(f.Kernel.Dump()); got != checkpoint {
		t.Errorf("not back at the checkpoint\n got %s\nwant %s", got, checkpoint)
	}
	h := f.entry(f.rev())
	if h.Source != store.SourceSafeModeRevert || h.RevertTo == nil || *h.RevertTo != start {
		t.Errorf("the revert: %+v", h)
	}
	if f.running(fake.Link.Path, "wan0", "mtu") != "1400" || f.running(fake.Route.Path, "2001:db8:7::/48", "via") != "(no row)" ||
		f.running(fake.Route.Path, "203.0.113.0/24", "via") != "(no row)" {
		t.Error("running isn't the checkpoint's content")
	}
}

// One rollback undoes a session's commits, and only those: another session's commit made
// before the run stays. If another session's commit landed in the middle of the run, it's
// refused, and nothing changes, as undoing the run would undo that too.
func TestRollbackSession(t *testing.T) {
	f, base := setup(t)
	a := f.termSession(f.sock)
	b := f.scriptSession(f.sock)

	// b commits first, before a's run.
	b.ok("/test/link set lan1 mtu=8000")
	b.ok("/commit message=b-before")
	a.ok("/commit auto=on")
	first := f.rev() + 1
	a.ok("/test/link set wan0 mtu=1300")
	a.ok("/test/route add dst=2001:db8:9::/48 via=tun0")
	a.ok("/test/route add dst=198.51.100.0/24 via=tun0")
	last := f.rev()
	if last != first+2 {
		t.Fatalf("the run: %d to %d", first, last)
	}
	// Control: a's rows are running.
	if f.running(fake.Link.Path, "wan0", "mtu") != "1300" || f.running(fake.Route.Path, "2001:db8:9::/48", "via") == "(no row)" {
		t.Fatal("control: the run isn't running")
	}
	// A check says what it would undo, and changes nothing.
	if out := a.ok("/rollback session=" + a.Session() + " check"); f.rev() != last ||
		!strings.Contains(out, "would undo commits "+strconvItoa(first)+", "+strconvItoa(first+1)+", "+strconvItoa(last)) {
		t.Errorf("a check: running %d, said %q", f.rev(), out)
	}
	base.ok("/rollback session=" + a.Session())
	if f.rev() != last+1 {
		t.Fatalf("running %d, want %d", f.rev(), last+1)
	}
	h := f.entry(last + 1)
	if h.Source != store.SourceRollback || h.Parent != last {
		t.Errorf("the rollback: %+v", h)
	}
	if f.running(fake.Link.Path, "wan0", "mtu") != "1400" || f.running(fake.Route.Path, "2001:db8:9::/48", "via") != "(no row)" ||
		f.running(fake.Route.Path, "198.51.100.0/24", "via") != "(no row)" {
		t.Error("a's commits aren't all undone")
	}
	if f.running(fake.Link.Path, "lan1", "mtu") != "8000" {
		t.Errorf("b's commit before the run was undone too: lan1 mtu %q", f.running(fake.Link.Path, "lan1", "mtu"))
	}
	if d, err := f.Engine.HistoryDiff(first-1, last+1); err != nil || len(d) != 0 {
		t.Errorf("running should equal what ran before the run, %d: %v %+v", first-1, err, d)
	}
}

func TestRollbackSessionRefusedAcrossAnotherSession(t *testing.T) {
	f, base := setup(t)
	a := f.termSession(f.sock)
	b := f.scriptSession(f.sock)
	a.ok("/commit auto=on")
	a.ok("/test/link set wan0 mtu=1300")
	b.ok("/test/link set lan1 mtu=8000")
	b.ok("/commit message=b-between")
	between := f.rev()
	a.ok("/test/route add dst=2001:db8:9::/48 via=tun0")
	head := f.rev()
	dump := testbox.Dump(f.Kernel.Dump())
	code, msg := base.code("/rollback session=" + a.Session())
	if code != ExitRefused || !strings.Contains(msg, "refused") || !strings.Contains(msg, strconvItoa(between)) {
		t.Errorf("across another session's commit: %d %q", code, msg)
	}
	if f.rev() != head || testbox.Dump(f.Kernel.Dump()) != dump {
		t.Errorf("a refused rollback changed something: running %d", f.rev())
	}
	if f.running(fake.Link.Path, "lan1", "mtu") != "8000" || f.running(fake.Link.Path, "wan0", "mtu") != "1300" {
		t.Error("a refused rollback changed running")
	}
	// A session with no commits says so.
	idle := f.scriptSession(f.sock)
	if code, msg := base.code("/rollback session=" + idle.Session()); code == ExitOK || !strings.Contains(msg, "no applied commits") {
		t.Errorf("a session with no commits: %d %q", code, msg)
	}
	// Control: undoing the newest commit by hand still works, as rollback always has.
	if code, msg := base.code("/rollback to=" + strconvItoa(head-1)); code != ExitOK {
		t.Errorf("the control: %d %s", code, msg)
	}
}

func strconvItoa(n int) string { return strconv.Itoa(n) }

// Auto mode is the session's own: the preference starts a user's interactive sessions in
// it, and no script, the user's own or anyone else's, is changed by it.
func TestCommitModePreferenceIsPerSession(t *testing.T) {
	f, base := setup(t)
	bobSock := f.socketAs("bob")
	bob := f.termSession(bobSock)
	bob.ok("/system/user/preferences set commit-mode=auto")
	if strings.Contains(bob.Prompt(), "<AUTO>") {
		t.Error("the preference changed a session already open")
	}

	// alice's script runs as it did: staged.
	rev := f.rev()
	base.ok("/test/link set wan0 mtu=1300")
	if f.rev() != rev || base.pendingNow() != 1 {
		t.Errorf("bob's preference changed alice's script: running %d, %d staged", f.rev(), base.pendingNow())
	}
	base.ok("/discard")
	// bob's own script too: a script always starts staged.
	bobScript := f.scriptSession(bobSock)
	bobScript.ok("/test/link set wan0 mtu=1301")
	if f.rev() != rev || bobScript.pendingNow() != 1 {
		t.Errorf("a script of bob's started in auto: running %d, %d staged", f.rev(), bobScript.pendingNow())
	}
	bobScript.ok("/discard")
	// Control: bob's next interactive session starts in auto, and commits.
	bob2 := f.termSession(bobSock)
	if !strings.Contains(bob2.Prompt(), "<AUTO>") {
		t.Fatalf("the preference didn't start a session in auto: %q", bob2.Prompt())
	}
	bob2.ok("/test/link set wan0 mtu=1302")
	if f.rev() != rev+1 || !f.entry(rev+1).Auto || f.entry(rev+1).Author != "bob" || f.entry(rev+1).Session != bob2.Session() {
		t.Errorf("bob's auto session: running %d, %+v", f.rev(), f.entry(rev+1))
	}
	// And alice's interactive session, with no preference, is staged.
	alice := f.termSession(f.sock)
	if strings.Contains(alice.Prompt(), "<AUTO>") {
		t.Errorf("alice's session started in auto: %q", alice.Prompt())
	}
	// The session table shows which is which.
	_, cfgRows := f.sessionModes(t)
	if cfgRows[bob2.Session()] != "auto" || cfgRows[alice.Session()] != "staged" || cfgRows[bobScript.Session()] != "staged" {
		t.Errorf("session table: %v", cfgRows)
	}
	// A script can still ask for it itself.
	bobScript.ok("/commit auto=on")
	bobScript.ok("/test/link set wan0 mtu=1303")
	if f.rev() != rev+2 || !strings.Contains(bobScript.out.String(), "applied") {
		t.Errorf("a script that asked for auto: running %d, out %q", f.rev(), bobScript.out.String())
	}
}

func (f *fixture) sessionModes(t *testing.T) (int, map[string]string) {
	t.Helper()
	rows, err := f.Engine.ViewRows(context.Background(), testbox.Admin("alice"), "/system/user/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range rows {
		id, _ := r["id"].(string)
		m, _ := r["commit-mode"].(string)
		out[id] = m
	}
	return len(rows), out
}

// Staged mode, the default, is as it was: an interactive session stages until /commit, and
// that commit isn't marked auto.
func TestStagedModeUnchanged(t *testing.T) {
	f, _ := setup(t)
	s := f.termSession(f.sock)
	rev := f.rev()
	s.ok("/test/link set wan0 mtu=1300")
	s.ok("/test/route add dst=2001:db8:a::/48 via=tun0")
	if f.rev() != rev || s.pendingNow() != 2 {
		t.Fatalf("staged mode committed: running %d, %d staged", f.rev(), s.pendingNow())
	}
	if p := s.Prompt(); strings.Contains(p, "<AUTO>") || !strings.Contains(p, "[+2]") {
		t.Errorf("prompt: %q", p)
	}
	s.ok("/commit message=by-hand")
	h := f.entry(rev + 1)
	if f.rev() != rev+1 || h.Auto || h.Message != "by-hand" || h.Session != s.Session() {
		t.Errorf("a staged commit: running %d, %+v", f.rev(), h)
	}
	if out := s.ok("/history"); strings.Contains(out, "auto-commit session") {
		t.Errorf("staged commits grouped as auto:\n%s", out)
	}
	// /commit auto= takes on or off, alone.
	if code, _ := s.code("/commit auto=maybe"); code != ExitUsage {
		t.Errorf("auto=maybe: %d", code)
	}
	if code, _ := s.code("/commit auto=on message=x"); code != ExitUsage {
		t.Errorf("auto=on with more: %d", code)
	}
}
