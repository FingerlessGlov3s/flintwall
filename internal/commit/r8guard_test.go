package commit_test

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// The settings worth a login or the secrets (A-3990), on the product's own path: a candidate and a commit, an
// action through RunAction. Each rule has a token actor, a web actor and a terminal actor built as the product
// builds them, and a deny case beside each allow.
//
//   - fay is in full, with a password and the web channel: her SSH session, her web session and its terminal.
//   - ned is in netops: write on the service, HA, backup and addon paths and the test link, and commit. No
//     user-admin, backup-secrets or addon. His SSH session and a token of his.
//   - fay's token holds user-admin and every permission a token can (never shell).
//   - bea is in bkops: as ned on /system/backup, with backup-secrets. pia is in addops, with addon.
type guardBox struct {
	*testbox.Box
	root               commit.Actor
	pw                 string
	fay, ned, bea, pia commit.Actor // SSH sessions
	web, term          commit.Actor // fay's web session and its terminal
	nedToken, fayToken commit.Actor
}

// plainRefs is an object with its references to other objects as plain names, so a test box needs none of
// the objects they point at (containers' mounts, routing checks and the rest). The guard marks stay.
func plainRefs(o schema.Object) *schema.Object {
	o.Fields = append([]schema.Field(nil), o.Fields...)
	for i := range o.Fields {
		switch t := o.Fields[i].Type.(type) {
		case schema.RefType:
			o.Fields[i].Type = schema.String(128)
		case schema.ListType:
			if _, ok := t.Elem.(schema.RefType); ok {
				t.Elem = schema.String(128)
				o.Fields[i].Type = t
			}
		}
	}
	return &o
}

func newGuardBox(t *testing.T, f termFamily) *guardBox {
	t.Helper()
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{noCertRef(system.WebService), noCertRef(system.APIService), &fwschema.Alias,
		plainRefs(schemaha.HA), plainRefs(schemaha.Sync), plainRefs(system.Backup), plainRefs(system.BackupTarget), plainRefs(system.AddonSettings)}})
	b.Options.LoginDir = filepath.Join(b.Dir, "login")
	withLogins(b)
	b.Restart()
	x := &guardBox{Box: b, root: testbox.Admin("root"), pw: newPassword(t)}
	rules := func(more ...string) []any {
		return strs(append([]string{"/system/service:read,write", "/system/ha:read,write", "/system/backup:read,write", "/system/addon:read,write", "/test/link:read,write"}, more...)...)
	}
	addGroup(t, b, F{"name": "netops", "path-rules": rules(), "permissions": strs("commit"), "login-channels": strs("ssh", "api")})
	addGroup(t, b, F{"name": "bkops", "path-rules": rules(), "permissions": strs("commit", "backup-secrets"), "login-channels": strs("ssh", "api")})
	addGroup(t, b, F{"name": "addops", "path-rules": rules(), "permissions": strs("commit", "addon"), "login-channels": strs("ssh", "api")})
	ssh := func(name, group string) commit.Actor {
		addUser(t, b, x.root, name, group, x.pw, "192.0.2.0/24", "2001:db8::/32")
		a := b.Engine.ActorForSession(name)
		s, err := b.Engine.NewSessionWith(a, commit.SessionOptions{Via: "ssh", Source: f.src, Local: f.sshLocal, Auth: "password", Declared: true, Interactive: true})
		if err != nil {
			t.Fatal(err)
		}
		a.Via, a.Session, a.Source, a.Local, a.Auth = "ssh", s.ID, f.src, f.sshLocal, "password"
		return a
	}
	x.fay, x.ned, x.bea, x.pia = ssh("fay", "full"), ssh("ned", "netops"), ssh("kim", "bkops"), ssh("pia", "addops")
	res, err := b.Engine.WebLogin(commit.WebLoginRequest{Name: "fay", Password: x.pw, Source: f.src, Local: f.local})
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := b.Engine.WebSessionByToken(res.Token)
	x.web = b.Engine.ActorForSession("fay")
	info, _ := b.Engine.SessionInfo(sess.ID)
	x.web.Session, x.web.Via, x.web.Source, x.web.Local, x.web.Auth = sess.ID, info.Via, info.Source, info.Local, info.Auth
	child, err := commit.ChildSessionForTest(b.Engine, x.web, sess.ID, "terminal")
	if err != nil {
		t.Fatal(err)
	}
	x.term = b.Engine.ActorForSession("fay")
	ci, _ := b.Engine.SessionInfo(child)
	x.term.Session, x.term.Via, x.term.Source, x.term.Local, x.term.Auth = child, ci.Via, ci.Source, ci.Local, ci.Auth
	x.nedToken = x.token("nedtok", "ned", f.src, rules(), "commit")
	x.fayToken = x.token("faytok", "fay", f.src, strs("/:read,write"), "commit", "rollback", "user-admin", "backup-secrets", "addon", "tools", "capture", "reboot", "update", "safe-mode")
	return x
}

func (x *guardBox) token(name, user, src string, scope []any, perms ...string) commit.Actor {
	x.T.Helper()
	c := x.Candidate(x.root)
	_, info, err := x.Engine.Add(x.root, c, system.TokenPath, F{"name": name, "user": user, "scope": scope,
		"permissions": strs(perms...), "allowed-from": strs("192.0.2.0/24", "2001:db8::/32")}, commit.Placement{})
	if err != nil {
		x.T.Fatal(err)
	}
	x.MustApply(x.root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-TOKEN-1", "W-TOKEN-2"} })
	a, err := x.Engine.TokenActor(info.Revealed[0].Value, src, "")
	if err != nil {
		x.T.Fatalf("token %s: %v", name, err)
	}
	return a
}

// try stages edit as a and commits it with the password given (none when empty), and returns the codes of the
// errors and the report. A staging refusal is returned as its code.
func (x *guardBox) try(a commit.Actor, pw string, edit func(a commit.Actor, c string) error) (string, *commit.Report) {
	x.T.Helper()
	c := x.Candidate(a)
	defer x.Engine.Discard(a, c)
	if err := edit(a, c); err != nil {
		return "staging " + problemCode(err), nil
	}
	commitWith := func(ack []string) *commit.Report {
		return x.Commit(a, c, func(r *commit.Request) { r.CurrentPassword, r.Confirm, r.Acknowledge = pw, 5*time.Minute, ack })
	}
	rep := commitWith(nil)
	if rep.Status == commit.StatusNeedsAck {
		// The warnings are not what is tested: acknowledge them and commit again.
		var ack []string
		for _, p := range rep.Problems {
			if p.Severity == schema.SevWarning {
				ack = append(ack, p.Code)
			}
		}
		rep = commitWith(ack)
	}
	if rep.Status == commit.StatusApplied {
		if err := x.Engine.Confirm(x.T.Context(), a); err != nil {
			x.T.Fatalf("confirming: %v", err)
		}
	}
	var cs []string
	for _, p := range rep.Problems {
		if p.Severity == schema.SevError {
			cs = append(cs, p.Code)
		}
	}
	return strings.Join(cs, " "), rep
}

func (x *guardBox) set(path string, f F) func(a commit.Actor, c string) error {
	return func(a commit.Actor, c string) error {
		_, _, err := x.Engine.Set(a, c, path, schema.SingletonID, f, false)
		return err
	}
}

const caKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

// wantRefused checks a commit was refused with code and changed nothing, and returns whether it was.
func (x *guardBox) wantRefused(t *testing.T, who, code string, a commit.Actor, pw string, edit func(commit.Actor, string) error) {
	t.Helper()
	_, before := x.Engine.Running()
	got, rep := x.try(a, pw, edit)
	if !strings.Contains(got, code) || rep != nil && rep.Status == commit.StatusApplied {
		t.Errorf("%s: %q, want %s", who, got, code)
	}
	if _, after := x.Engine.Running(); !after.Equal(before) {
		t.Errorf("%s: a refused change was stored", who)
	}
}

func (x *guardBox) wantApplied(t *testing.T, who string, a commit.Actor, pw string, edit func(commit.Actor, string) error) {
	t.Helper()
	got, rep := x.try(a, pw, edit)
	if got != "" || rep == nil || rep.Status != commit.StatusApplied {
		status := ""
		if rep != nil {
			status = string(rep.Status)
			for _, p := range rep.Problems {
				status += " " + p.Code + ": " + p.Message
			}
		}
		t.Errorf("control: %s: %q %s", who, got, status)
	}
}

// The login settings (A-3931, A-3932): every one is refused to a group that lacks what full holds (E-GROUP-5),
// to any API token, one with user-admin and every permission a token can hold included (E-USER-7), and to a web
// session and its terminal with no or a wrong current password (E-USER-8). Controls: fay from SSH with none, fay
// from the web and from the terminal with her password, and ned changing a setting of the same rows that is
// not guarded. Both families, on the sync addresses of each.
func TestGuardedLoginSettings(t *testing.T) {
	for _, f := range termFamilies {
		local, peer := "198.51.100.1", "198.51.100.2"
		if strings.Contains(f.src, ":") {
			local, peer = "2001:db8:5::1", "2001:db8:5::2"
		}
		cases := map[string]struct {
			path string
			f    F
		}{
			"trusted-user-ca":  {system.SSHServicePath, F{"trusted-user-ca": strs(caKey)}},
			"revoked-keys":     {system.SSHServicePath, F{"revoked-keys": strs(sshKeyC)}},
			"config-role":      {schemaha.Path, F{"config-role": "primary"}},
			"peer-certificate": {schemaha.Path, F{"config-role": "secondary", "peer-certificate": strings.Repeat("ab", 32)}},
			"ha on":            {schemaha.Path, F{"disabled": false, "config-role": "secondary"}},
			"sync link":        {schemaha.SyncPath, F{"interface": "eth9", "local-address": local, "peer-address": peer}},
		}
		for name, cs := range cases {
			t.Run(f.name+"/"+name, func(t *testing.T) {
				x := newGuardBox(t, f)
				edit := x.set(cs.path, cs.f)
				x.wantRefused(t, "ned from SSH", "E-GROUP-5", x.ned, "", edit)
				x.wantRefused(t, "ned's token", "E-USER-7", x.nedToken, "", edit)
				x.wantRefused(t, "fay's token with user-admin", "E-USER-7", x.fayToken, "", edit)
				for who, a := range map[string]commit.Actor{"web": x.web, "terminal": x.term} {
					x.wantRefused(t, "fay's "+who+" with no password", "E-USER-8", a, "", edit)
					x.wantRefused(t, "fay's "+who+" with a wrong password", "E-USER-8", a, "Wrong-Password-1-Nope", edit)
				}
				// Controls.
				x.wantApplied(t, "fay's terminal with her password", x.term, x.pw, edit)
				y := newGuardBox(t, f)
				y.wantApplied(t, "fay's web session with her password", y.web, y.pw, y.set(cs.path, cs.f))
				z := newGuardBox(t, f)
				z.wantApplied(t, "fay from SSH with none", z.fay, "", z.set(cs.path, cs.f))
			})
		}
		t.Run(f.name+"/unguarded controls", func(t *testing.T) {
			x := newGuardBox(t, f)
			x.wantApplied(t, "ned changing max-sessions", x.ned, "", x.set(system.SSHServicePath, F{"max-sessions": 30}))
			x.wantApplied(t, "ned changing failover-hold-down", x.ned, "", x.set(schemaha.Path, F{"failover-hold-down": 60}))
			x.wantApplied(t, "ned's token changing the sync port", x.nedToken, "", x.set(schemaha.SyncPath, F{"port": 3790}))
		})
		t.Run(f.name+"/revoked-keys emptied", func(t *testing.T) {
			x := newGuardBox(t, f)
			x.wantApplied(t, "fay revoking a key from SSH", x.fay, "", x.set(system.SSHServicePath, F{"revoked-keys": strs(sshKeyC)}))
			clear := x.set(system.SSHServicePath, F{"revoked-keys": nil})
			x.wantRefused(t, "ned emptying revoked-keys", "E-GROUP-5", x.ned, "", clear)
			x.wantRefused(t, "ned's token emptying revoked-keys", "E-USER-7", x.nedToken, "", clear)
			x.wantRefused(t, "fay's web session emptying it with no password", "E-USER-8", x.web, "", clear)
			x.wantApplied(t, "fay emptying it from SSH", x.fay, "", clear)
		})
	}
}

// The pairing actions (A-3932): pair, promote-config and resync-config are refused to ned (E-GROUP-5), to both
// tokens (E-USER-7), and to fay's web session and terminal with no or a wrong password (E-USER-8). With the
// guard passed the test box has no replicator, so the action reaches the graph and is answered E-ACTION: that is
// the control, for fay from SSH and from the web and terminal with her password. unpair is not guarded: ned
// reaches the graph (E-ACTION) too.
func TestGuardedPairingActions(t *testing.T) {
	for _, f := range termFamilies {
		for _, name := range []string{"pair", "promote-config", "resync-config"} {
			t.Run(f.name+"/"+name, func(t *testing.T) {
				x := newGuardBox(t, f)
				run := func(a commit.Actor, pw string) string {
					args := map[string]any{}
					if pw != "" {
						args["current-password"] = pw
					}
					_, err := x.Engine.RunAction(t.Context(), a, schemaha.Path, "", name, args)
					return problemCode(err)
				}
				for who, want := range map[string]struct {
					a    commit.Actor
					code string
				}{"ned": {x.ned, "E-GROUP-5"}, "ned's token": {x.nedToken, "E-USER-7"}, "fay's token": {x.fayToken, "E-USER-7"},
					"web": {x.web, "E-USER-8"}, "terminal": {x.term, "E-USER-8"}} {
					if got := run(want.a, ""); got != want.code {
						t.Errorf("%s with no password: %q, want %s", who, got, want.code)
					}
				}
				for who, a := range map[string]commit.Actor{"web": x.web, "terminal": x.term} {
					if got := run(a, "Wrong-Password-1-Nope"); got != "E-USER-8" {
						t.Errorf("%s with a wrong password: %q, want E-USER-8", who, got)
					}
					if got := run(a, x.pw); got != "E-ACTION-NOT-BUILT" {
						t.Errorf("control: %s with the password: %q, want the graph's E-ACTION-NOT-BUILT", who, got)
					}
				}
				if got := run(x.fay, ""); got != "E-ACTION-NOT-BUILT" {
					t.Errorf("control: fay from SSH: %q, want the graph's E-ACTION-NOT-BUILT", got)
				}
			})
		}
		t.Run(f.name+"/unpair control", func(t *testing.T) {
			x := newGuardBox(t, f)
			if _, err := x.Engine.RunAction(t.Context(), x.ned, schemaha.Path, "", "unpair", nil); problemCode(err) != "E-ACTION-NOT-BUILT" {
				t.Errorf("ned's unpair: %v, want the graph's E-ACTION-NOT-BUILT", err)
			}
		})
	}
}

// The backup settings (A-507): while the box's own backups carry secrets or volumes, ned (no backup-secrets)
// is refused include-secrets turned on, the passphrase changed, volumes named and a target added, changed or
// removed (E-PERM), and so is his token; bea (with backup-secrets) is let through, and so is fay's token. While
// they carry neither, ned adds a target freely. Targets on both families.
func TestGuardedBackupSettings(t *testing.T) {
	for _, f := range termFamilies {
		host := "203.0.113.9"
		if strings.Contains(f.src, ":") {
			host = "2001:db8:9::9"
		}
		t.Run(f.name, func(t *testing.T) {
			x := newGuardBox(t, f)
			plain := x.set(system.BackupPath, F{"passphrase": "a-long-passphrase-1", "on-change": true})
			x.wantApplied(t, "ned setting a passphrase with no secrets", x.ned, "", plain)
			target := func(name string) func(a commit.Actor, c string) error {
				return func(a commit.Actor, c string) error {
					_, _, err := x.Engine.Add(a, c, system.BackupTargetPath, F{"name": name, "type": "sftp", "sftp-host": host, "sftp-user": "ned",
						"sftp-password": "an-sftp-password", "sftp-host-key": sshKeyA}, commit.Placement{})
					return err
				}
			}
			x.wantApplied(t, "ned adding a target while no secrets go in", x.ned, "", target("plain"))
			on := x.set(system.BackupPath, F{"include-secrets": true})
			x.wantRefused(t, "ned turning include-secrets on", "E-PERM", x.ned, "", on)
			x.wantRefused(t, "ned's token turning include-secrets on", "E-PERM", x.nedToken, "", on)
			x.wantRefused(t, "ned naming volumes", "E-PERM", x.ned, "", x.set(system.BackupPath, F{"backup-datasets": strs("data")}))
			x.wantApplied(t, "bea turning include-secrets on", x.bea, "", on)
			x.wantRefused(t, "ned adding a target while secrets go in", "E-PERM", x.ned, "", target("mine"))
			x.wantRefused(t, "ned changing the passphrase while secrets go in", "E-PERM", x.ned, "", x.set(system.BackupPath, F{"passphrase": "another-passphrase-2"}))
			x.wantRefused(t, "ned re-pointing a target", "E-PERM", x.ned, "", func(a commit.Actor, c string) error {
				_, _, err := x.Engine.Set(a, c, system.BackupTargetPath, "plain", F{"sftp-host": "198.51.100.77"}, false)
				return err
			})
			x.wantRefused(t, "ned removing a target", "E-PERM", x.ned, "", func(a commit.Actor, c string) error {
				_, err := x.Engine.Remove(a, c, system.BackupTargetPath, "plain")
				return err
			})
			x.wantApplied(t, "ned changing local-keep", x.ned, "", x.set(system.BackupPath, F{"local-keep": 5}))
			x.wantApplied(t, "bea adding a target while secrets go in", x.bea, "", target("kim"))
			x.wantApplied(t, "fay's token changing the passphrase", x.fayToken, "", x.set(system.BackupPath, F{"passphrase": "another-passphrase-3"}))
			x.wantApplied(t, "ned turning include-secrets off", x.bea, "", x.set(system.BackupPath, F{"include-secrets": false}))
		})
	}
}

// The addon trust settings: ned (no addon) is refused allow-unsigned and trusted-keys (E-PERM), and
// so is his token; pia (with addon) is let through.
func TestGuardedAddonSettings(t *testing.T) {
	for _, f := range termFamilies {
		t.Run(f.name, func(t *testing.T) {
			x := newGuardBox(t, f)
			unsigned := x.set(system.AddonSettingsPath, F{"allow-unsigned": true})
			keys := x.set(system.AddonSettingsPath, F{"trusted-keys": strs("acme:RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3")})
			for what, edit := range map[string]func(commit.Actor, string) error{"allow-unsigned": unsigned, "trusted-keys": keys} {
				x.wantRefused(t, "ned: "+what, "E-PERM", x.ned, "", edit)
				x.wantRefused(t, "ned's token: "+what, "E-PERM", x.nedToken, "", edit)
			}
			x.wantApplied(t, "pia: allow-unsigned", x.pia, "", unsigned)
			x.wantApplied(t, "pia: trusted-keys", x.pia, "", keys)
		})
	}
}
