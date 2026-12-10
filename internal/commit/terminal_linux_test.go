//go:build linux

package commit_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testenv"
)

// termBox is a web box whose terminal runs a stand-in for the CLI. It needs root, as the terminal sets the
// program's uid.
type termBox struct {
	*webBox
}

func newTermBox(t *testing.T) *termBox {
	t.Helper()
	testenv.NeedRoot(t, "a terminal runs as the user's own uid, which needs root")
	dir, err := os.MkdirTemp("", "fwterm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o755)
	prog := filepath.Join(dir, "cli")
	if err := os.WriteFile(prog, []byte("#!/bin/sh\nwhile read l; do case \"$l\" in quit) exit 3;; esac; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	w := newWebBox(t)
	w.Options.Shell, w.Options.ShellHomeBase = "/bin/sh", filepath.Join(t.TempDir(), "homes")
	w.Restart()
	w.Engine.SetTerminal(prog, 0)
	return &termBox{w}
}

// webActor is the actor of a web login: the session's id and channel set as the API sets them.
func (x *termBox) webActor(src string) (commit.Actor, commit.WebLoginResult) {
	x.T.Helper()
	res, err := x.login("alice", x.pw, src)
	if err != nil {
		x.T.Fatal(err)
	}
	v, _ := x.Engine.WebSessionByToken(res.Token)
	a := x.Engine.ActorForSession("alice")
	a.Via, a.Session, a.Source = "web", v.ID, src
	return a, res
}

func errRule(err error) string {
	var ce *commit.Error
	if errors.As(err, &ce) && len(ce.Problems) > 0 {
		return ce.Problems[0].Code + "/" + ce.Problems[0].Rule
	}
	return ""
}

// Only a web session gets a terminal: a token, a CLI session, no session and another user's session are
// refused with E-TERM-1, and the web session is the control. At most four are open for one web session.
func TestTerminalOpenRules(t *testing.T) {
	x := newTermBox(t)
	web, _ := x.webActor("192.0.2.10")
	tok := web
	tok.Via, tok.Token, tok.Session = "api", "alice/x", ""
	cli := x.Engine.ActorForSession("alice")
	cs, err := x.Engine.NewSessionWith(cli, commit.SessionOptions{Via: "cli", Source: "192.0.2.11", Declared: true, Interactive: true})
	if err != nil {
		t.Fatal(err)
	}
	cli.Via, cli.Session = "cli", cs.ID
	for name, a := range map[string]commit.Actor{"a token": tok, "a CLI session": cli, "no session": x.Engine.ActorForSession("alice")} {
		if _, err := x.Engine.OpenTerminal(a, 24, 80, "xterm", ""); errRule(err) != "E-TERM-1/terminal" {
			t.Errorf("%s: %v, want E-TERM-1", name, err)
		}
	}
	// Four terminals, then the fifth is refused; closing one makes room (and shows the count is of open ones).
	var open []*commit.TerminalSession
	for i := 0; i < commit.MaxTerminals; i++ {
		ts, err := x.Engine.OpenTerminal(web, 24, 80, "xterm", "")
		if err != nil {
			t.Fatalf("terminal %d: %v", i+1, err)
		}
		open = append(open, ts)
	}
	if _, err := x.Engine.OpenTerminal(web, 24, 80, "xterm", ""); errRule(err) != "E-TERM-3/terminal" {
		t.Errorf("a fifth terminal: %v, want E-TERM-3", err)
	}
	open[0].Proc.PTY.Write([]byte("quit\n"))
	select {
	case <-open[0].Proc.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the program did not end")
	}
	open[0].Drained()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ts, err := x.Engine.OpenTerminal(web, 24, 80, "xterm", ""); err == nil {
			ts.Proc.Kill()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("no room for a terminal after one ended")
}

// TerminalPeerOK is true for the program's own pid and for no other, and for a terminal's session only.
func TestTerminalPeerOK(t *testing.T) {
	x := newTermBox(t)
	web, _ := x.webActor("192.0.2.10")
	ts, err := x.Engine.OpenTerminal(web, 24, 80, "xterm", "")
	if err != nil {
		t.Fatal(err)
	}
	defer ts.Proc.Kill()
	if !x.Engine.TerminalPeerOK(ts.ID, ts.PID) {
		t.Error("the program's own pid was refused")
	}
	for _, pid := range []int{ts.PID + 1, 1, 0} {
		if x.Engine.TerminalPeerOK(ts.ID, pid) {
			t.Errorf("pid %d was accepted for a terminal's session", pid)
		}
	}
	if x.Engine.TerminalPeerOK(web.Session, ts.PID) {
		t.Error("the web session's id was accepted as a terminal's")
	}
}

// Ending the web session ends the terminal's program (control: it is alive before).
func TestTerminalEndsWithWebSession(t *testing.T) {
	x := newTermBox(t)
	web, res := x.webActor("2001:db8:1::5")
	ts, err := x.Engine.OpenTerminal(web, 24, 80, "xterm", "")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-ts.Proc.Done():
		t.Fatal("the program ended by itself")
	case <-time.After(500 * time.Millisecond):
	}
	x.Engine.WebLogout(res.Token)
	select {
	case <-ts.Proc.Done():
	case <-time.After(8 * time.Second):
		t.Fatal("the program outlived its web session")
	}
}

// A root shell typed in a terminal is held by web-shell as one from the web session is (deny), and runs when
// web-shell is on (control, over the same terminal). Turning it off again ends a shell that is open.
func TestTerminalRootShellNeedsWebShell(t *testing.T) {
	x := newTermBox(t)
	web, _ := x.webActor("192.0.2.10")
	ts, err := x.Engine.OpenTerminal(web, 24, 80, "xterm", "")
	if err != nil {
		t.Fatal(err)
	}
	defer ts.Proc.Kill()
	inTerminal := web
	inTerminal.Via, inTerminal.Session = "terminal", ts.ID
	if _, err := x.Engine.RunShellCommand(context.Background(), inTerminal, "true"); errRule(err) != "E-SHELL/web-shell" {
		t.Fatalf("a root command typed in a terminal with web-shell off: %v, want E-SHELL/web-shell", err)
	}
	// Turn web-shell on from a CLI session, as only SSH or the console may.
	cli := x.Engine.ActorForSession("alice")
	cs, err := x.Engine.NewSessionWith(cli, commit.SessionOptions{Via: "cli", Source: "192.0.2.11", Declared: true, Interactive: true})
	if err != nil {
		t.Fatal(err)
	}
	cli.Via, cli.Session = "cli", cs.ID
	c := x.Candidate(cli)
	if _, _, err := x.Engine.Set(cli, c, system.WebServicePath, schema.SingletonID, F{"web-shell": true}, false); err != nil {
		t.Fatal(err)
	}
	if rep := x.Commit(cli, c); rep.Status != commit.StatusApplied && rep.Status != commit.StatusOK {
		t.Fatalf("web-shell on: %+v", rep)
	}
	res, err := x.Engine.RunShellCommand(context.Background(), inTerminal, "exit 7")
	if err != nil || res["exit-status"] != 7 {
		t.Errorf("a root command typed in a terminal with web-shell on: %v %v", res, err)
	}
}

// A-3510: a terminal runs with the user's own home, checked to be the user's, so what the CLI keeps there
// (its history) is still there for the next terminal and is not removed when one ends. The stand-in program
// appends a line to $HOME/.flint_history. Controls: the first terminal's line is read by the second; the
// home stays after both end. Deny: a home that is a link, and a home owned by another uid, refuse the terminal
// (E-TERM-1) and the program does not run.
func TestTerminalKeepsTheUsersOwnHome(t *testing.T) {
	x := newTermBox(t)
	// Not t.TempDir: its parent is closed to the user the program runs as.
	dir, err := os.MkdirTemp("", "fwhome")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o755)
	prog := filepath.Join(dir, "cli")
	script := "#!/bin/sh\necho \"$HOME $(id -u)\" >> \"$HOME/.flint_history\"\nwhile read l; do case \"$l\" in quit) exit 3;; esac; done\n"
	if err := os.WriteFile(prog, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	homes := filepath.Join(dir, "homes")
	if err := os.Mkdir(homes, 0o755); err != nil {
		t.Fatal(err)
	}
	x.Options.UserHomeDir = homes
	x.Restart()
	x.Engine.SetTerminal(prog, 0)
	web, _ := x.webActor("192.0.2.10")
	sess, _ := x.Engine.SessionInfo(web.Session)
	uid := int(x.Engine.AllocatedIDs()[schema.PoolUID][sess.UserID])
	if uid == 0 {
		t.Fatal("alice has no uid")
	}
	home := filepath.Join(homes, "alice")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	os.Chown(home, uid, DefaultGID)
	run := func() {
		t.Helper()
		ts, err := x.Engine.OpenTerminal(web, 24, 80, "xterm", "")
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(500 * time.Millisecond)
		ts.Proc.PTY.Write([]byte("quit\n"))
		select {
		case <-ts.Proc.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("the program did not end")
		}
		ts.Drained()
		time.Sleep(300 * time.Millisecond)
	}
	run()
	run()
	b, err := os.ReadFile(filepath.Join(home, ".flint_history"))
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if err != nil || len(lines) != 2 || lines[0] != home+" "+strconv.Itoa(uid) || lines[1] != lines[0] {
		t.Fatalf("the history after two terminals: %q %v", b, err)
	}
	// A home owned by another uid, and one that is a link: refused, the program never runs.
	os.Chown(home, uid+1, DefaultGID)
	if _, err := x.Engine.OpenTerminal(web, 24, 80, "xterm", ""); errRule(err) != "E-TERM-1/start" {
		t.Errorf("a home owned by another uid: %v", err)
	}
	os.Chown(home, uid, DefaultGID)
	real := filepath.Join(homes, "real")
	os.Rename(home, real)
	os.Symlink(real, home)
	if _, err := x.Engine.OpenTerminal(web, 24, 80, "xterm", ""); errRule(err) != "E-TERM-1/start" {
		t.Errorf("a home that is a link: %v", err)
	}
	if b2, _ := os.ReadFile(filepath.Join(real, ".flint_history")); string(b2) != string(b) {
		t.Errorf("a refused terminal ran its program: %q", b2)
	}
}

// DefaultGID is the gid of the users' accounts in this test.
const DefaultGID = commit.DefaultTerminalGID
