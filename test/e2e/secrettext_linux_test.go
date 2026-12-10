package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A secret-text action argument (set-password's password, the master key's recovery-key) over real ssh
// sessions on a terminal, over IPv4 and IPv6. Asked for with no echo, it is applied; typed on the line it
// is applied too; neither value is in the CLI's history file, the audit log, the daemon's log or sshd's
// log, nor in the text of an error about the action. The controls: the lines are in history (a history
// that held nothing would pass), a plain argument beside them is kept in the clear, the audit log holds
// the actions (so an empty one cannot pass), and each new password logs in (so the value really was used).
func TestM6SecretTextArguments(t *testing.T) {
	l := newLab(t)
	l.setup()
	ok, bad := 0, 0
	check := func(name string, cond bool, detail ...any) {
		t.Helper()
		if cond {
			ok++
			t.Logf("ok   %s", name)
			return
		}
		bad++
		t.Errorf("FAIL %s: %v", name, detail)
	}
	var secrets []string
	for i, from := range []string{cli4, cli6} {
		fam := map[int]string{0: "IPv4", 1: "IPv6"}[i]
		p := l.interactive("alice", from, l.pw["alice"])
		p.expect(`\[alice@flintwall\] > `, 20*time.Second)

		// Asked for: no echo, twice, and used.
		asked := password()
		secrets = append(secrets, asked)
		p.mark()
		p.send("/system/user action set-password bob\r")
		p.expect(`password: `, 10*time.Second)
		p.send(asked + "\r")
		p.expect(`password again: `, 10*time.Second)
		p.send(asked + "\r")
		p.expect(`\[alice@flintwall\] > |\[\+\d\] > `, 10*time.Second)
		check(fam+": the asked-for password is not echoed", !strings.Contains(p.text(), asked), p.text())
		done(p)
		r := l.ssh("bob", from, asked, "/system/identity get name", "")
		check(fam+": the asked-for password is the one set", r.code == 0 && strings.TrimSpace(r.out) == "flintwall", r)

		// Typed on the line: used, and scrubbed from what is kept.
		typed := password()
		secrets = append(secrets, typed)
		p.mark()
		p.send("/system/user action set-password bob password=" + typed + "\r")
		p.expect(`\[alice@flintwall\] > |\[\+\d\] > `, 10*time.Second)
		done(p)
		r = l.ssh("bob", from, typed, "/system/identity get name", "")
		check(fam+": the password typed on the line is the one set", r.code == 0 && strings.TrimSpace(r.out) == "flintwall", r)

		// A recovery key: asked for with no echo, and typed on the line. The box has none, so each is
		// refused; the refusal must not quote the key.
		askedKey := "ASKD-" + strings.ToUpper(password()[4:12])
		secrets = append(secrets, askedKey)
		p.mark()
		p.send("/system/master-key action recover\r")
		p.expect(`recovery-key: `, 10*time.Second)
		p.send(askedKey + "\r")
		p.expect(`\[alice@flintwall\] > |\[\+\d\] > `, 10*time.Second)
		check(fam+": the asked-for recovery key is not echoed or quoted in the refusal", !strings.Contains(p.text(), askedKey), p.text())
		typedKey := "TYPD-" + strings.ToUpper(password()[4:12])
		secrets = append(secrets, typedKey)
		p.mark()
		p.send("/system/master-key action recover recovery-key=" + typedKey + "\r")
		p.expect(`\[alice@flintwall\] > |\[\+\d\] > `, 10*time.Second)
		shown := strings.ReplaceAll(p.text(), "recovery-key="+typedKey, "") // the terminal echoes what the person types
		check(fam+": a recovery key typed on the line is refused without being quoted", !strings.Contains(shown, typedKey), p.text())
		r = l.ssh("alice", from, l.pw["alice"], "/system/master-key action recover recovery-key="+typedKey, "")
		check(fam+": the same, with no terminal, is refused without being quoted", r.code != 0 && !strings.Contains(r.out+r.stderr, typedKey), r)

		// Mistyped: a secret with a space for the =, and one with no name at all. Each is refused by the CLI
		// without quoting it (the terminal's own echo of the typed line aside), and is kept in history only
		// as a hidden word.
		for _, form := range []string{"/system/user action set-password bob password ", "/system/master-key action recover "} {
			word := "MIS" + strings.ToUpper(password()[4:12])
			secrets = append(secrets, word)
			p.mark()
			p.send(form + word + "\r")
			p.expect(`may hold a secret`, 10*time.Second)
			p.expect(`\[alice@flintwall\] > |\[\+\d\] > `, 10*time.Second)
			shown := strings.ReplaceAll(p.text(), form+word, "")
			check(fam+": a mistyped secret is not quoted in the usage error ("+strings.Fields(form)[2]+")", !strings.Contains(shown, word), p.text())
		}
		// A plain argument, the control: kept in the clear.
		p.mark()
		p.send("/system/user set carol comment=plain-" + strings.ToLower(fam) + "\r")
		p.expect(`\[\+\d\] > `, 10*time.Second)
		p.send("/discard\r")
		p.expect(`\[alice@flintwall\] > `, 10*time.Second)
		p.send("exit\r")
		p.exited(10 * time.Second)
	}

	hist, _ := os.ReadFile(filepath.Join(l.work, "home", "alice", ".flint_history"))
	audit := l.rootOK("audit")
	sshdLog := l.sshdLog.String()
	places := map[string]string{"history": string(hist), "audit log": audit, "daemon log": l.dlog.String(), "sshd log": sshdLog}
	for name, text := range places {
		leaked := ""
		for _, s := range secrets {
			if strings.Contains(text, s) {
				leaked = s
			}
		}
		check("no secret in the "+name, leaked == "", name+" holds "+leaked)
	}
	// The controls: the places hold what they should, so the absence above says something.
	h := string(hist)
	check("history holds the set-password lines, scrubbed", strings.Count(h, "set-password (secret) password=(secret)") >= 2, h)
	check("history holds the recovery-key lines, scrubbed", strings.Count(h, "recover recovery-key=(secret)") >= 2, h)
	check("history holds the mistyped lines with the word hidden", strings.Count(h, "set-password (secret) (secret) (secret)") >= 2 && strings.Count(h, "master-key action recover (secret)") >= 2, h)
	check("history holds the plain argument in the clear", strings.Contains(h, "comment=plain-ipv4") && strings.Contains(h, "comment=plain-ipv6"), h)
	check("the audit log holds the actions", strings.Count(audit, `"user.set-password"`) >= 2, tail(audit, 8))
	check("the daemon's log is not empty", l.dlog.Len() > 0)
	if bad > 0 {
		t.Logf("%d ok, %d failed", ok, bad)
	}
}

// done waits until the session has finished the line it was given. The prompt cannot say so, as the editor
// redraws it with every key typed; the CLI runs its lines in order, so a command that prints a known line is
// answered only after the one before it has returned.
func done(p *pty) {
	p.mark()
	p.send("/system/identity get name")
	p.expect(`
\s*flintwall`, 15*time.Second)
}
