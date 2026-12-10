package commit_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// A browser terminal is held to every rule of the web session it runs under (A-3921). The terminal's actor is
// built as the API builds it for a request that names the terminal's session: the channel, source, local
// address and method of the session the core made for it, and that session's id. The session is made by the
// same code that makes one for a real terminal, under a real web login. The rules asked: web-shell turned on
// (E-WEB-10), the current password for a new way to log in (E-USER-8), and the confirm and lockout warning for
// a change to the web service the session came in by (E-CONFIRM-1, W-FW-38). Each is refused from the web
// session and from its terminal, and allowed from an SSH CLI session (the control), on both families.
type termFamily struct{ name, src, local, sshLocal string }

var termFamilies = []termFamily{
	{"IPv4", "192.0.2.10", "192.0.2.1:443", "192.0.2.1:22"},
	{"IPv6", "2001:db8::10", "[2001:db8::1]:443", "[2001:db8::1]:22"},
}

type termActors struct {
	w                *webBox
	web, term, shell commit.Actor
	ssh              commit.Actor
}

func newTermActors(t *testing.T, f termFamily) *termActors {
	t.Helper()
	w := newWebBox(t)
	res, err := w.Engine.WebLogin(commit.WebLoginRequest{Name: "alice", Password: w.pw, Source: f.src, Local: f.local})
	if err != nil {
		t.Fatal(err)
	}
	sess, ok := w.Engine.WebSessionByToken(res.Token)
	if !ok {
		t.Fatal("no web session")
	}
	x := &termActors{w: w}
	x.web = w.Engine.ActorForSession("alice")
	// As the API sets it for a request that carries the web session's id.
	x.web.Session = sess.ID
	if info, ok := w.Engine.SessionInfo(sess.ID); ok {
		x.web.Via, x.web.Source, x.web.Local, x.web.Auth = info.Via, info.Source, info.Local, info.Auth
	}
	if x.web.Via != "web" {
		t.Fatalf("the web session's channel is %q", x.web.Via)
	}
	child, err := commit.ChildSessionForTest(w.Engine, x.web, sess.ID, "terminal")
	if err != nil {
		t.Fatal(err)
	}
	x.term = w.Engine.ActorForSession("alice")
	x.term.Session = child
	info, ok := w.Engine.SessionInfo(child)
	if !ok || info.Via != "terminal" {
		t.Fatalf("the terminal's session: %+v %v", info, ok)
	}
	x.term.Via, x.term.Source, x.term.Local, x.term.Auth = info.Via, info.Source, info.Local, info.Auth
	// The CLI of an SSH session of the same user, from the same address.
	x.ssh = w.Engine.ActorForSession("alice")
	ss, err := w.Engine.NewSessionWith(x.ssh, commit.SessionOptions{Via: "ssh", Source: f.src, Local: f.sshLocal, Auth: "password", Declared: true, Interactive: true})
	if err != nil {
		t.Fatal(err)
	}
	x.ssh.Via, x.ssh.Session, x.ssh.Source, x.ssh.Local, x.ssh.Auth = "ssh", ss.ID, f.src, f.sshLocal, "password"
	return x
}

// try stages an edit and commits it, and returns the codes of the errors and whether it was applied.
func (x *termActors) try(a commit.Actor, pw string, confirm time.Duration, edit func(c string) error) (codes string, rep *commit.Report) {
	x.w.T.Helper()
	c := x.w.Candidate(a)
	defer x.w.Engine.Discard(a, c)
	if err := edit(c); err != nil {
		x.w.T.Fatal(err)
	}
	rep = x.w.Commit(a, c, func(r *commit.Request) { r.CurrentPassword, r.Confirm = pw, confirm })
	var cs []string
	for _, p := range rep.Problems {
		if p.Severity == schema.SevError {
			cs = append(cs, p.Code)
		}
	}
	return strings.Join(cs, " "), rep
}

func TestTerminalHoldsWebShellRule(t *testing.T) {
	for _, f := range termFamilies {
		t.Run(f.name, func(t *testing.T) {
			x := newTermActors(t, f)
			on := func(c string) error {
				_, _, err := x.w.Engine.Set(x.ssh, c, system.WebServicePath, schema.SingletonID, F{"web-shell": true}, false)
				return err
			}
			for name, a := range map[string]commit.Actor{"web": x.web, "terminal": x.term} {
				if got, rep := x.try(a, "", 0, on); got != "E-WEB-10" || rep.Status == commit.StatusApplied {
					t.Errorf("%s turning web-shell on: %q (%s), want E-WEB-10", name, got, rep.Status)
				}
			}
			if _, cfg := x.w.Engine.Running(); webShellOnForTest(cfg) {
				t.Fatal("a refused commit turned web-shell on")
			}
			// Control: the same change from an SSH CLI session is taken.
			if got, rep := x.try(x.ssh, "", 0, on); got != "" || rep.Status != commit.StatusApplied {
				t.Errorf("control: SSH turning web-shell on: %q (%s)", got, rep.Status)
			}
		})
	}
}

func webShellOnForTest(cfg *schema.Config) bool {
	r, ok := cfg.Row(system.WebServicePath, schema.SingletonID)
	return ok && r.Get("web-shell").Bool()
}

func TestTerminalHoldsCurrentPasswordRule(t *testing.T) {
	cases := map[string]func(x *termActors, a commit.Actor) func(c string) error{
		"own SSH key": func(x *termActors, a commit.Actor) func(string) error {
			return func(c string) error {
				_, _, err := x.w.Engine.Add(a, c, system.SSHKeyPath, F{"user": "alice", "key": sshKeyB}, commit.Placement{})
				return err
			}
		},
		"root key": func(x *termActors, a commit.Actor) func(string) error {
			return func(c string) error {
				_, _, err := x.w.Engine.Add(a, c, system.RootKeyPath, F{"key": system.SampleKey, "allowed-from": strs("203.0.113.0/24", "2001:db8:9::/48")}, commit.Placement{})
				return err
			}
		},
		"root login by key": func(x *termActors, a commit.Actor) func(string) error {
			return func(c string) error {
				_, _, err := x.w.Engine.Set(a, c, system.SSHServicePath, schema.SingletonID, F{"root-login": "key"}, false)
				return err
			}
		},
	}
	for _, f := range termFamilies {
		for name, mk := range cases {
			t.Run(f.name+"/"+name, func(t *testing.T) {
				x := newTermActors(t, f)
				for who, a := range map[string]commit.Actor{"web": x.web, "terminal": x.term} {
					for _, pw := range []string{"", "Wrong-Password-1-Nope"} {
						if got, rep := x.try(a, pw, 5*time.Minute, mk(x, a)); !strings.Contains(got, "E-USER-8") || rep.Status == commit.StatusApplied {
							t.Errorf("%s, password %q: %q (%s), want E-USER-8", who, pw, got, rep.Status)
						}
					}
				}
				_, before := x.w.Engine.Running()
				if len(before.Rows(system.RootKeyPath)) != 0 || len(before.Rows(system.SSHKeyPath)) != 0 {
					t.Fatal("a refused change was stored")
				}
				// Controls: the right current password from the terminal is taken, as it is from the web; and SSH needs none.
				if got, rep := x.try(x.term, x.w.pw, 5*time.Minute, mk(x, x.term)); got != "" {
					t.Errorf("control: the terminal with the right password: %q (%s)", got, rep.Status)
				}
				y := newTermActors(t, f)
				if got, rep := y.try(y.ssh, "", 5*time.Minute, mk(y, y.ssh)); got != "" {
					t.Errorf("control: SSH with none: %q (%s)", got, rep.Status)
				}
			})
		}
	}
}

func repHas(rep *commit.Report, code string) bool {
	for _, p := range rep.Problems {
		if p.Code == code {
			return true
		}
	}
	return false
}

// A change that keeps the session in but changes who reaches the web service asks for a confirm and gives no
// lockout warning, so the confirm rule holds the terminal on its own, not through the warning. Control: an SSH
// CLI session changing the web service is asked for neither.
func TestTerminalHoldsWebServiceConfirmRule(t *testing.T) {
	for _, f := range termFamilies {
		for _, who := range []string{"web", "terminal", "ssh"} {
			t.Run(f.name+"/"+who, func(t *testing.T) {
				x := newTermActors(t, f)
				a := map[string]commit.Actor{"web": x.web, "terminal": x.term, "ssh": x.ssh}[who]
				keep := func(c string) error {
					_, _, err := x.w.Engine.Set(a, c, system.WebServicePath, schema.SingletonID, F{"allowed-from": strs("192.0.2.0/24", "2001:db8::/32")}, false)
					return err
				}
				_, rep := x.try(a, "", 0, keep)
				if who == "ssh" {
					if rep.Status != commit.StatusApplied || repHas(rep, "E-CONFIRM-1") {
						t.Errorf("control: SSH narrowing the web service: %s %v", rep.Status, rep.Problems)
					}
					return
				}
				if rep.Status == commit.StatusApplied || !repHas(rep, "E-CONFIRM-1") || repHas(rep, "W-FW-38") {
					t.Errorf("narrowing allowed-from but keeping the session in, no confirm: %s %v", rep.Status, rep.Problems)
				}
				if _, rep := x.try(a, "", 5*time.Minute, keep); rep.Status != commit.StatusApplied {
					t.Errorf("control: the same with a confirm: %s %v", rep.Status, rep.Problems)
				}
			})
		}
	}
}

// Taking away one of its own SSH keys is the own-keys rule alone (removing a way in is not a new login for the
// other rule): from the web or a terminal it asks for the current password; with it, or from SSH, it does not.
func TestTerminalHoldsOwnKeyRemovalRule(t *testing.T) {
	for _, f := range termFamilies {
		for _, who := range []string{"web", "terminal", "ssh"} {
			t.Run(f.name+"/"+who, func(t *testing.T) {
				x := newTermActors(t, f)
				var id string
				if _, rep := x.try(x.ssh, "", 5*time.Minute, func(c string) error {
					var err error
					id, _, err = x.w.Engine.Add(x.ssh, c, system.SSHKeyPath, F{"user": "alice", "key": sshKeyB}, commit.Placement{})
					return err
				}); rep.Status != commit.StatusApplied {
					t.Fatalf("adding the key from SSH: %s %v", rep.Status, rep.Problems)
				}
				x.w.Engine.Confirm(context.Background(), x.ssh)
				a := map[string]commit.Actor{"web": x.web, "terminal": x.term, "ssh": x.ssh}[who]
				remove := func(c string) error { _, err := x.w.Engine.Remove(a, c, system.SSHKeyPath, id); return err }
				if who == "ssh" {
					if got, rep := x.try(a, "", 5*time.Minute, remove); got != "" {
						t.Errorf("control: SSH removing its own key: %q %s", got, rep.Status)
					}
					return
				}
				if got, rep := x.try(a, "", 5*time.Minute, remove); !strings.Contains(got, "E-USER-8") || rep.Status == commit.StatusApplied {
					t.Errorf("removing its own key with no password: %q (%s), want E-USER-8", got, rep.Status)
				}
				if got, rep := x.try(a, x.w.pw, 5*time.Minute, remove); got != "" {
					t.Errorf("control: with the right password: %q (%s)", got, rep.Status)
				}
			})
		}
	}
}

func TestTerminalHoldsWebServiceLockoutRule(t *testing.T) {
	for _, f := range termFamilies {
		for _, who := range []string{"web", "terminal"} {
			t.Run(f.name+"/"+who, func(t *testing.T) {
				x := newTermActors(t, f)
				a := x.web
				if who == "terminal" {
					a = x.term
				}
				move := func(c string) error {
					_, _, err := x.w.Engine.Set(a, c, system.WebServicePath, schema.SingletonID, F{"port": 8443}, false)
					return err
				}
				// No confirm: refused, asking for one, and nothing applied.
				got, rep := x.try(a, "", 0, move)
				asked := false
				for _, p := range rep.Problems {
					asked = asked || p.Code == "E-CONFIRM-1"
				}
				if !asked || rep.Status == commit.StatusApplied {
					t.Errorf("moving the web port with no confirm: %q (%s), want E-CONFIRM-1", got, rep.Status)
				}
				// With a confirm the lockout warning is given, naming the web service.
				_, rep = x.try(a, "", 5*time.Minute, move)
				warned := false
				for _, p := range rep.Problems {
					warned = warned || p.Code == "W-FW-38" && strings.Contains(p.Message, "the web service")
				}
				if !warned {
					t.Errorf("moving the web port: no W-FW-38 about the web service: %v", rep.Problems)
				}
			})
		}
		t.Run(f.name+"/ssh control", func(t *testing.T) {
			// An SSH CLI session changing the web service is asked for neither.
			x := newTermActors(t, f)
			move := func(c string) error {
				_, _, err := x.w.Engine.Set(x.ssh, c, system.WebServicePath, schema.SingletonID, F{"port": 8443}, false)
				return err
			}
			got, rep := x.try(x.ssh, "", 0, move)
			if got != "" || rep.Status != commit.StatusApplied {
				t.Errorf("control: SSH moving the web port: %q (%s) %v", got, rep.Status, rep.Problems)
			}
			for _, p := range rep.Problems {
				if p.Code == "W-FW-38" {
					t.Errorf("control: SSH moving the web port was warned of a lockout: %s", p.Message)
				}
			}
		})
	}
}

// A confirm time has an upper bound (E-CONFIRM-2): over it is refused whole, at it is taken. Both families
// have the same web service rows; the rule is the same for each.
func TestConfirmHasAnUpperBound(t *testing.T) {
	for _, f := range termFamilies {
		t.Run(f.name, func(t *testing.T) {
			x := newTermActors(t, f)
			keep := func(c string) error {
				_, _, err := x.w.Engine.Set(x.ssh, c, system.WebServicePath, schema.SingletonID, F{"allowed-from": strs("192.0.2.0/24", "2001:db8::/32")}, false)
				return err
			}
			_, rep := x.try(x.ssh, "", commit.MaxConfirm+time.Second, keep)
			if rep.Status == commit.StatusApplied || !repHas(rep, "E-CONFIRM-2") {
				t.Errorf("a confirm over the bound: %s %v", rep.Status, rep.Problems)
			}
			if _, rep := x.try(x.ssh, "", commit.MaxConfirm, keep); rep.Status != commit.StatusApplied || repHas(rep, "E-CONFIRM-2") {
				t.Errorf("control: a confirm at the bound: %s %v", rep.Status, rep.Problems)
			}
		})
	}
}
