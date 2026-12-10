//go:build linux

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/shell"
)

// stepClock moves the system clock by d with no time passing, as a first NTP sync does, and puts it back at
// the end of the test by the same amount.
func stepClock(t *testing.T, d time.Duration) {
	t.Helper()
	set := func(at time.Time) {
		if out, err := exec.Command("date", "-u", "-s", "@"+strconv.FormatInt(at.Unix(), 10)).CombinedOutput(); err != nil {
			t.Fatalf("date -s: %v %s", err, out)
		}
	}
	set(time.Now().Add(d))
}

// A-3610, A-3632 on a real box: a login lockout is judged by the boot clock within a boot, so a step of the
// system clock neither ends it nor lengthens it. The real SSH password helper and sshd, from IPv4 (carol) and
// IPv6 (alice, by password). lockout-duration is a minute. Deny: after the lockout, a step forward of two hours
// leaves the right password refused, and the user's status still names the lockout; after a lockout, a step back
// of two hours does not keep it past its minute. Control: the right password works before the lockout, and
// after the minute has really passed. A reboot is stood in for by the boot id in the state file being another
// boot's: then the wall clock decides, so a step forward ends the lockout (the same step that did nothing
// before the id was changed). The VM's clock is put back by the test (and by a Cleanup if it fails).
func TestP8LockoutIsJudgedByTheBootClock(t *testing.T) {
	l := newLab(t)
	l.setup()
	l.rootOK("/system/user/settings set lockout-duration=1m lockout-window=1m", "/commit message=short-lockout")
	const penalty = 22 * time.Second // sshd's own per-source penalty, waited out so the refusal is the password check's
	stateFile := "/var/lib/flintwall/login/state.json"
	stepped := time.Duration(0)
	step := func(d time.Duration) { stepClock(t, d); stepped += d }
	t.Cleanup(func() {
		if stepped != 0 {
			stepClock(t, -stepped)
		}
	})
	ok := func(user, from string) bool {
		return l.ssh(user, from, l.pw[user], "/system/identity get name", "").code == 0
	}
	refusedByUs := func(user, from string) bool {
		n := strings.Count(l.sshdLog.String(), "Failed password for "+user+" from "+from)
		r := l.ssh(user, from, l.pw[user], "/system/identity get name", "")
		return r.code != 0 && strings.Count(l.sshdLog.String(), "Failed password for "+user+" from "+from) == n+1
	}
	lock := func(user, from string) time.Time {
		for i := 0; i < 3; i++ {
			l.ssh(user, from, "wrong-"+strconv.Itoa(i), "/system/identity get name", "")
		}
		return time.Now()
	}
	for _, c := range []struct{ user, from, net string }{{"carol", cli4, "IPv4"}, {"alice", cli6, "IPv6"}} {
		t.Run(c.net, func(t *testing.T) {
			if !ok(c.user, c.from) {
				t.Fatalf("control: the right password does not log in before the lockout")
			}
			time.Sleep(penalty)
			// A step forward does not end the lockout.
			at := lock(c.user, c.from)
			time.Sleep(penalty)
			if st := l.rootOK("/system/user get " + c.user + " locked-until"); !strings.Contains(st, "until") {
				t.Errorf("control: the status does not name the lockout before the step: %q", st)
			}
			step(2 * time.Hour)
			if !refusedByUs(c.user, c.from) {
				t.Errorf("a step forward of two hours ended the lockout")
			}
			after := l.rootOK("/system/user get " + c.user + " locked-until")
			t.Logf("the status after the step: %q", after)
			if !strings.Contains(after, "until") {
				t.Errorf("the status lost the lockout after the step: %q", after)
			}
			step(-2 * time.Hour)
			time.Sleep(time.Until(at.Add(65 * time.Second)))
			if !ok(c.user, c.from) {
				t.Errorf("control: the lockout did not end after its minute")
			}
			time.Sleep(penalty)
			// A step back does not lengthen it.
			at = lock(c.user, c.from)
			step(-2 * time.Hour)
			time.Sleep(time.Until(at.Add(65 * time.Second)))
			if !ok(c.user, c.from) {
				t.Errorf("a step back of two hours kept the lockout past its minute")
			}
			step(2 * time.Hour)
			time.Sleep(penalty)
			// A reboot: the stored boot id is another boot's, so the wall clock decides.
			at = lock(c.user, c.from)
			raw, err := os.ReadFile(stateFile)
			if err != nil {
				t.Fatal(err)
			}
			var st map[string]json.RawMessage
			if err := json.Unmarshal(raw, &st); err != nil || len(st["locked-boot"]) == 0 {
				t.Fatalf("the state has no boot stamp on the lockout: %v %s", err, raw)
			}
			stamped := strings.ReplaceAll(string(raw), `"boot-id": "`, `"boot-id": "another-boot-`)
			if stamped == string(raw) {
				stamped = strings.ReplaceAll(string(raw), `"boot-id":"`, `"boot-id":"another-boot-`)
			}
			if stamped == string(raw) {
				t.Fatalf("no boot-id in the state: %s", raw)
			}
			if err := os.WriteFile(stateFile, []byte(stamped), 0o640); err != nil {
				t.Fatal(err)
			}
			time.Sleep(penalty)
			if !refusedByUs(c.user, c.from) {
				t.Errorf("control: a lockout of another boot is not held by the wall clock")
			}
			step(2 * time.Hour)
			if !ok(c.user, c.from) {
				t.Errorf("after a reboot the wall clock did not decide: the step forward left the lockout in force")
			}
			step(-2 * time.Hour)
		})
	}
}

// A-3159, A-3631 on a real box: a rollback keeps a user's principals and totp-required as they are now, and
// says so (N-USER-1). dana is made, then given principals and totp-required; the rollback to before that
// leaves both (deny: they are not rolled back) while what is not a login way, her comment, goes back (the
// control that the rollback happened). Both families would behave the same: this is the core, not a source.
func TestP8RollbackKeepsPrincipalsAndTOTPRequired(t *testing.T) {
	l := newLab(t)
	l.setup()
	l.rootOK("/system/user add name=dana group=read allowed-address=192.0.2.0/24,2001:db8:1::/48 password="+password()+" comment=before", "/commit message=dana")
	rev0 := l.rev()
	l.rootOK("/system/user set dana principals=lab-ops totp-required=yes comment=after", "/commit message=login-ways")
	dana := func() map[string]any {
		_, body := l.rootAPI("GET", "/rest/system/user", nil)
		var v any
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatalf("%v %s", err, body)
		}
		var find func(any) map[string]any
		find = func(x any) map[string]any {
			switch y := x.(type) {
			case map[string]any:
				if y["name"] == "dana" {
					return y
				}
				for _, e := range y {
					if r := find(e); r != nil {
						return r
					}
				}
			case []any:
				for _, e := range y {
					if r := find(e); r != nil {
						return r
					}
				}
			}
			return nil
		}
		r := find(v)
		if r == nil {
			t.Fatalf("no dana in %s", body)
		}
		return r
	}
	if d := dana(); fmt.Sprint(d["principals"]) != "[lab-ops]" || d["totp-required"] != true || d["comment"] != "after" {
		t.Fatalf("setup: %v", dana())
	}
	code, body := l.rootAPI("POST", "/rest/rollback", map[string]any{"to": rev0, "acknowledge": []string{"W-USER-2"}})
	if code != 200 {
		t.Fatalf("the rollback: %d %s", code, body)
	}
	d := dana()
	if fmt.Sprint(d["principals"]) != "[lab-ops]" || d["totp-required"] != true {
		t.Errorf("the rollback changed how dana logs in: principals %v, totp-required %v", d["principals"], d["totp-required"])
	}
	if d["comment"] != "before" {
		t.Errorf("control: the rollback did not happen: comment %v", d["comment"])
	}
	if !strings.Contains(string(body), "N-USER-1") || !strings.Contains(string(body), "principals of dana") && !strings.Contains(string(body), "principals") {
		t.Errorf("the report does not say what was kept: %s", body)
	}
}

// A-3510, A-3630 with a real account: the home the accounts reconcile made for alice (her uid, mode 0700) is
// accepted, a terminal-style program run as her with it as HOME keeps its history file there across two runs
// (as alice, not root), and the check refuses what is not hers: another user's home (bob's, for alice's uid), a
// link to her home, a copy of it open to the group, and her home when the base is writable by anyone. The
// control for each refusal is her own home being accepted in the same test.
func TestP8TerminalUsesTheUsersOwnHome(t *testing.T) {
	l := newLab(t)
	l.setup()
	base := filepath.Join(l.work, "home")
	uid := func(name string) int {
		out, err := exec.Command("id", "-u", name).Output()
		if err != nil {
			t.Fatalf("id %s: %v", name, err)
		}
		n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
		return n
	}
	alice, bob := uid("alice"), uid("bob")
	if got, err := shell.CheckUserHome(base, "alice", alice); err != nil || got != filepath.Join(base, "alice") {
		t.Fatalf("control: alice's own home: %q %v", got, err)
	}
	if _, err := shell.CheckUserHome(base, "alice", bob); err == nil {
		t.Errorf("alice's home was accepted as bob's")
	}
	if _, err := shell.CheckUserHome(base, "bob", alice); err == nil {
		t.Errorf("bob's home was accepted as alice's")
	}
	if err := os.Symlink(filepath.Join(base, "alice"), filepath.Join(base, "mallory")); err != nil {
		t.Fatal(err)
	}
	if _, err := shell.CheckUserHome(base, "mallory", alice); err == nil {
		t.Errorf("a link to alice's home was used")
	}
	if err := os.Mkdir(filepath.Join(base, "open"), 0o750); err != nil {
		t.Fatal(err)
	}
	os.Chmod(filepath.Join(base, "open"), 0o750)
	os.Chown(filepath.Join(base, "open"), alice, 2000)
	if _, err := shell.CheckUserHome(base, "open", alice); err == nil {
		t.Errorf("a home open to the group was used")
	}
	// The program writes to $HOME/.flint_history; the file is alice's, and the second run finds the first's line.
	for i := 0; i < 2; i++ {
		p, err := shell.Start(shell.Options{Program: "/bin/sh", Args: []string{"-c", "echo run-" + strconv.Itoa(i) + " >> \"$HOME/.flint_history\""},
			Env: []string{"HOME=" + filepath.Join(base, "alice"), "PATH=/usr/bin:/bin"}, Home: filepath.Join(base, "alice"), OwnHome: true, Creds: true, UID: alice, GID: 2000})
		if err != nil {
			t.Fatalf("the terminal in alice's home: %v", err)
		}
		select {
		case <-p.Done():
		case <-time.After(10 * time.Second):
			t.Fatal("the program did not end")
		}
		p.PTY.Close()
	}
	b, err := os.ReadFile(filepath.Join(base, "alice", ".flint_history"))
	if err != nil || string(b) != "run-0\nrun-1\n" {
		t.Errorf("the history after two runs: %q %v", b, err)
	}
	if out, _ := exec.Command("stat", "-c", "%u", filepath.Join(base, "alice", ".flint_history")).Output(); strings.TrimSpace(string(out)) != strconv.Itoa(alice) {
		t.Errorf("the history file's owner: %s, want %d", out, alice)
	}
	if _, err := os.Lstat(filepath.Join(base, "alice")); err != nil {
		t.Errorf("alice's home is gone: %v", err)
	}
	// A base anyone can write.
	os.Chmod(base, 0o777)
	if _, err := shell.CheckUserHome(base, "alice", alice); err == nil {
		t.Errorf("a home under a base anyone can write was used")
	}
	os.Chmod(base, 0o755)
	if _, err := shell.CheckUserHome(base, "alice", alice); err != nil {
		t.Errorf("control: alice's home after the base was closed again: %v", err)
	}
}
