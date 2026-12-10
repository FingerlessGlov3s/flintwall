//go:build linux

package e2e

import (
	"fmt"
	"strconv"
	"regexp"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The lab check owed by the confirm-timer fixes (A-3484, A-3935, A-3994), on the real process chain: flintwalld in
// a network namespace with its firewall, OpenSSH with PAM, the CLI of a real SSH login, and a client namespace
// on both families. The expected result of each step is read from the kernel, not from what the box says of
// itself: whether the held rule stops a connection is read by connecting to the listener the rule opens, and
// whether a kill happened is read from the conntrack table of the box's namespace.
//
// An administrator makes a firewall rule "probe" (zone mgmt to the box, tcp 7777, accept), a trigger
// "prepared" that is disabled, with a condition false now, a disable action on the rule and a kill action
// (IPv4 and IPv6), and a trigger "mine" whose condition is true now. tina's group may write /system/trigger
// only.
//  1. Baseline (the positive control of every deny below): from both client addresses a connection to 7777
//     is accepted, and the conntrack table holds each held connection.
//  2. tina's commits are refused with E-PERM: the hold moved to "mine", the kill moved to "mine", prepared
//     enabled, its activate-after and its match changed, a condition changed. After each, a new connection
//     is still accepted on both families and the held connections are still in the table. `fire` of the kill
//     by tina is refused and the table still holds them.
//  3. Controls: tina changing prepared's comment and adding a log action to "mine" are applied.
//  4. Control: root makes the same move of the hold to "mine": the rule is held, a new connection from each
//     family is refused (the outcome tina's commit would have had), and root's move back lets it in again.
//  5. Control: root's `fire` of the kill drops the held connections of both families from the table.
func TestR8ConfirmTriggerHoldLab(t *testing.T) {
	l := newLabIn(t, "r8c")
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("daemon log:\n%s", tail(l.dlog.String(), 60))
		}
	})
	l.pw["tina"] = password()
	l.rootOK(
		"/interface/ethernet add default-name=m6h",
		"/ip/address add interface=m6h address="+srv4+"/24",
		"/ip/address add interface=m6h address="+srv6+"/48",
		"/system/user/group add name=trig path-rules=/system/trigger:read,/system/trigger:write permissions=commit login-channels=ssh",
		"/system/user add name=tina group=trig allowed-address=192.0.2.0/24,2001:db8:1::/48 password="+l.pw["tina"],
		"/system/service/ssh set port="+m6Port,
		"/firewall/zone add name=mgmt interfaces=m6h management=ssh",
		"/firewall/rule add name=probe from=mgmt to=self protocol=tcp dst-port=7777 action=accept",
		"/system/trigger add name=prepared disabled=yes boot-grace=0s activate-after=0s clear-after=0s",
		"/system/trigger/condition add trigger=prepared object=/interface/ethernet/m6h field=status state=no-link",
		"/system/trigger/action add trigger=prepared when=while-active type=disable object=/firewall/rule/probe",
		"/system/trigger/action add trigger=prepared when=on-activate type=kill-connections connection-match=src-address="+cli4,
		"/system/trigger/action add trigger=prepared when=on-activate type=kill-connections connection-match=src-address="+cli6,
		"/system/trigger add name=mine boot-grace=0s activate-after=0s clear-after=0s",
		"/system/trigger/condition add trigger=mine object=/interface/ethernet/m6h field=status state=!no-link",
		"/system/trigger/action add trigger=mine when=on-activate type=log",
		"/commit confirm=10m message=lab",
		"/confirm")
	l.startSSHD()

	passed, failed := 0, 0
	check := func(what string, ok bool, detail any) {
		t.Helper()
		if ok {
			passed++
			t.Logf("pass: %s", what)
			return
		}
		failed++
		t.Errorf("FAIL: %s: %v", what, detail)
	}

	// The listener runs in the box's namespace, on both families, and answers each line.
	srv := exec.Command("ip", "netns", "exec", "r8c", "python3", "-c", `
import socket, threading
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("::", 7777)); s.listen(50)
def serve(c):
    try:
        while c.recv(100): c.send(b"y")
    except Exception: pass
while True:
    c, _ = s.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
`)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })
	time.Sleep(time.Second)

	// reach connects from the client namespace from one source and reads the answer.
	reach := func(from string) bool {
		target := srv4
		fam := "AF_INET"
		if strings.Contains(from, ":") {
			target, fam = srv6, "AF_INET6"
		}
		code := `import socket,sys
s=socket.socket(socket.` + fam + `); s.settimeout(3); s.bind((sys.argv[1],0)); s.connect((sys.argv[2],7777)); s.send(b"x"); sys.exit(0 if s.recv(1)==b"y" else 1)`
		return exec.Command("ip", "netns", "exec", "m6c", "python3", "-c", code, from, target).Run() == nil
	}
	// held opens a connection and keeps it open until the test ends.
	var holders []*exec.Cmd
	hold := func(from string) {
		target := srv4
		fam := "AF_INET"
		if strings.Contains(from, ":") {
			target, fam = srv6, "AF_INET6"
		}
		code := `import socket,sys,time
s=socket.socket(socket.` + fam + `); s.settimeout(3); s.bind((sys.argv[1],0)); s.connect((sys.argv[2],7777))
while True:
    time.sleep(1)`
		c := exec.Command("ip", "netns", "exec", "m6c", "python3", "-c", code, from, target)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		holders = append(holders, c)
	}
	t.Cleanup(func() {
		for _, c := range holders {
			c.Process.Kill()
			c.Wait()
		}
	})
	// flows reads the conntrack table of the box's namespace for tcp to 7777 from one source.
	flows := func(from string) int {
		fam := "ipv4"
		if strings.Contains(from, ":") {
			fam = "ipv6"
		}
		out, _ := exec.Command("ip", "netns", "exec", "r8c", "conntrack", "-L", "-f", fam, "-p", "tcp", "--dport", "7777", "--src", from).CombinedOutput()
		return strings.Count(string(out), "src="+from+" ")
	}
	tina := func(from string, lines ...string) sshResult {
		return l.ssh("tina", from, l.pw["tina"], "", strings.Join(lines, "\n")+"\n/discard\n")
	}
	for _, from := range []string{cli4, cli6} {
		check("baseline: "+from+" reaches the probe port", reach(from), nil)
		hold(from)
	}
	time.Sleep(time.Second)
	for _, from := range []string{cli4, cli6} {
		check("baseline: the table holds "+from+"'s held connection", flows(from) >= 1, flows(from))
	}
	raw, _ := l.root("/system/trigger/action print json")
	var killID, kill6ID string
	for _, m := range regexp.MustCompile(`(?s)"connection-match":\s*\[\s*"src-address=([^"]+)"\s*\],\s*"id":\s*"([0-9A-Z]+)"`).FindAllStringSubmatch(raw, -1) {
		if strings.Contains(m[1], ":") {
			kill6ID = m[2]
		} else {
			killID = m[2]
		}
	}
	acts := []int{}
	t.Logf("kill action id %q %d", killID, len(acts))
	if killID == "" || kill6ID == "" {
		t.Fatalf("no kill action in %s", raw)
	}

	allIn := func(what string) {
		t.Helper()
		for _, from := range []string{cli4, cli6} {
			check(what+": a new connection from "+from+" is accepted", reach(from), nil)
			check(what+": the held connection of "+from+" is still in the table", flows(from) >= 1, flows(from))
		}
	}
	refusedPerm := func(r sshResult) bool { return strings.Contains(r.out+r.stderr, "E-PERM") }

	// 2. tina's refused commits, each from one family and over both.
	edits := []struct{ what, line string }{
		{"the hold moved to her own trigger", "/system/trigger/action set 0 trigger=mine"},
		{"the kill moved to her own trigger", "/system/trigger/action set 1 trigger=mine"},
		{"prepared enabled", "/system/trigger set prepared disabled=no"},
		{"prepared's activate-after changed", "/system/trigger set prepared activate-after=5s"},
		{"prepared's match changed", "/system/trigger set prepared match=all"},
		{"prepared's condition changed", "/system/trigger/condition set 0 state=link-ok"},
	}
	for i, e := range edits {
		from := []string{cli4, cli6}[i%2]
		r := tina(from, "/system/trigger/action print terse", "/system/trigger/condition print terse", e.line, "/commit")
		check("tina from "+from+": "+e.what+" is E-PERM", refusedPerm(r), r)
		allIn("after " + e.what)
	}
	for _, from := range []string{cli4, cli6} {
		r := tina(from, "/system/trigger fire prepared action="+killID)
		check("tina from "+from+" firing the kill is refused", r.code != 0 || strings.Contains(r.out+r.stderr, "may not write") || strings.Contains(r.out+r.stderr, "E-"), r)
	}
	allIn("after tina's fire")

	// 3. Controls: tina's own allowed changes are applied.
	r := tina(cli4, "/system/trigger set prepared comment=seen", "/commit")
	got, _ := l.root("/system/trigger get prepared comment")
	check("control: tina changing prepared's comment is applied", !strings.Contains(r.out+r.stderr, "E-") && strings.Contains(got, "seen"), r.out+r.stderr+got)
	r = tina(cli6, "/system/trigger/action add trigger=mine when=on-clear type=log", "/commit")
	n, _ := l.root("/system/trigger/action print count-only where trigger=mine")
	check("control: tina's own log action is applied", !strings.Contains(r.out+r.stderr, "E-") && strings.TrimSpace(n) == "2", r.out+r.stderr+n)
	allIn("after the controls")

	// 4. Control: root moves the hold to "mine" (true now). The rule is held: both families refused.
	l.rootOK("/system/trigger/action print terse", "/system/trigger/action set 0 trigger=mine", "/commit")
	st, _ := l.root("/system/trigger get mine state")
	check("control: the trigger the hold moved to is active", strings.Contains(st, "active"), st)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && (reach(cli4) || reach(cli6)) {
		time.Sleep(500 * time.Millisecond)
	}
	for _, from := range []string{cli4, cli6} {
		check("control: with the hold on a true trigger, a new connection from "+from+" is refused", !reach(from), nil)
	}
	l.rootOK("/system/trigger/action print terse", "/system/trigger/action set 0 trigger=prepared", "/commit")
	deadline = time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && !(reach(cli4) && reach(cli6)) {
		time.Sleep(500 * time.Millisecond)
	}
	for _, from := range []string{cli4, cli6} {
		check("control: with the hold put back, "+from+" is accepted again", reach(from), nil)
	}

	// 5. Control: root's fire of the kill drops the held connections.
	for _, id := range []string{killID, kill6ID} {
		r5, err := l.root("/system/trigger fire prepared action=" + id)
		t.Logf("root fire: %q %v", r5, err)
	}
	for _, from := range []string{cli4, cli6} {
		check("control: the kill action, run by root, removes "+from+"'s flows", func() bool {
			for i := 0; i < 20; i++ {
				if flows(from) == 0 {
					return true
				}
				time.Sleep(250 * time.Millisecond)
			}
			return false
		}(), flows(from))
	}
	t.Logf("passed %d failed %d", passed, failed)
}

func must3(s string, err error) string {
	if err != nil {
		return s + " ERR " + err.Error()
	}
	return s
}

// R8-RUNNING-LAB-1's lockout half (A-181): the lockout check on a real web session, both families. The
// zone that manages the box is made to stop managing the web service from a browser terminal's CLI.
//
//  1. The commit is refused with W-FW-38 and nothing changes: the zone still manages web, and a new HTTPS
//     request from the same address is answered (the kernel's truth, read by asking).
//  2. Control: the same line from an SSH session (whose own path, ssh, is not cut) is not refused for W-FW-38.
//     It is applied with confirm, and while it is waiting HTTPS is refused from both families; /discard-ing the
//     confirm by letting it lapse puts the zone back and HTTPS answers again. This shows the warning names a
//     real cut, and what the refusal at step 1 saved.
//  3. Control: a commit by the web session that cuts nothing (the box's identity) is applied.
func TestR8ConfirmWebLockoutLab(t *testing.T) {
	labWeb = true
	t.Cleanup(func() { labWeb = false })
	l := newLabIn(t, "r8w")
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("daemon log:\n%s", tail(l.dlog.String(), 60))
		}
	})
	l.pw["alice"] = password()
	l.rootOK(
		"/interface/ethernet add default-name=m6h",
		"/ip/address add interface=m6h address="+srv4+"/24",
		"/ip/address add interface=m6h address="+srv6+"/48",
		"/system/user add name=alice group=full allowed-address=192.0.2.0/24,2001:db8:1::/48 password="+l.pw["alice"],
		"/system/service/ssh set port="+m6Port,
		"/firewall/zone add name=mgmt interfaces=m6h management=ssh,web",
		"/system/certificate add name=lab source=self-signed common-name=lab.example.net",
		"/commit confirm=10m message=lab",
		"/confirm")
	l.startSSHD()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if st, _ := l.root("/system/service/web status"); strings.Contains(st, "running") {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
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
	defer func() { t.Logf("%d checks passed, %d failed", ok, bad) }()
	zone := func() string { return l.rootOK("/firewall/zone get mgmt management") }
	for _, f := range []struct{ name, from, host string }{{"IPv4", cli4, srv4}, {"IPv6", cli6, "[" + srv6 + "]"}} {
		base := "https://" + f.host
		answers := func() bool { code, _ := l.curl(f.from, base+"/login"); return code == "200" }
		check(f.name+": HTTPS answers before (control)", answers())
		ck, _ := l.webLogin(f.from, base, "alice", l.pw["alice"])
		check(f.name+": web login of alice", ck != "")
		if ck == "" {
			continue
		}
		tm := l.openTerminal(f.from, f.host, ck, base)
		if tm == nil {
			bad++
			continue
		}
		tm.expect(`>`, 20*time.Second)
		tm.mark()
		tm.send("/firewall/zone set mgmt management=ssh\r")
		tm.send("/commit\r")
		got := tm.expect(`W-FW-38|blocks your current session|applied|Committed|committed`, 30*time.Second)
		check(f.name+": the web session's commit that cuts it is refused with W-FW-38", strings.Contains(got, "W-FW-38") || strings.Contains(got, "blocks your current session"), trunc(got, 500))
		check(f.name+": the zone still manages web", strings.Contains(zone(), "web"), zone())
		check(f.name+": HTTPS still answers after the refusal", answers())
		tm.send("/discard\r")
		tm.mark()
		// 3. a commit that cuts nothing.
		tm.send("/system/identity set name=lab-" + strings.ToLower(f.name) + "\r")
		tm.send("/commit\r")
		time.Sleep(4 * time.Second)
		id := l.rootOK("/system/identity get name")
		check(f.name+": control, a commit by the web session that cuts nothing is applied", strings.Contains(id, "lab-"+strings.ToLower(f.name)), id, trunc(tm.text(), 300))
		tm.close()

		// 2. the SSH session whose own path stays open.
		r := l.session("alice", f.from, l.pw["alice"], "/firewall/zone set mgmt management=ssh", "/commit confirm=20s message=lockout-control")
		check(f.name+": control, the same change from an SSH session is not refused for W-FW-38", !strings.Contains(r.out+r.stderr, "W-FW-38"), r)
		cut := false
		for i := 0; i < 10 && !cut; i++ {
			cut = !answers()
			time.Sleep(time.Second)
		}
		check(f.name+": with the change applied, HTTPS is refused (the cut W-FW-38 names is real)", cut, zone())
		revert := false
		for i := 0; i < 40 && !revert; i++ {
			revert = answers()
			time.Sleep(time.Second)
		}
		check(f.name+": the lapsed confirm puts the zone back, and HTTPS answers again", revert && strings.Contains(zone(), "web"), zone())
	}
}

// (A-3994, the guard on the backup settings that put secrets in a backup the box takes by itself): a
// user whose group may write /system/backup and commit, and who does not hold backup-secrets, over a real SSH
// CLI on both families. Each refusal has its control by root, and the state read is the box's own, from root.
//  1. include-secrets=yes with a passphrase and on-change=yes: refused E-PERM, nothing stored.
//  2. With root having turned secrets on: the user changing the passphrase, and the user adding an SFTP target,
//     are refused E-PERM, and the passphrase and the target count are as root left them.
//  3. Controls: with secrets off the user adds a target and it is stored; root's include-secrets, passphrase and
//     target are applied.
func TestR8ConfirmBackupSettingsLab(t *testing.T) {
	const hostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	l := newLabIn(t, "r8k")
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("daemon log:\n%s", tail(l.dlog.String(), 60))
		}
	})
	l.pw["bea"] = password()
	l.rootOK(
		"/interface/ethernet add default-name=m6h",
		"/ip/address add interface=m6h address="+srv4+"/24",
		"/ip/address add interface=m6h address="+srv6+"/48",
		"/system/user/group add name=bk path-rules=/system/backup:read,/system/backup:write permissions=commit login-channels=ssh",
		"/system/user add name=bea group=bk allowed-address=192.0.2.0/24,2001:db8:1::/48 password="+l.pw["bea"],
		"/system/service/ssh set port="+m6Port,
		"/firewall/zone add name=mgmt interfaces=m6h management=ssh",
		"/commit confirm=10m message=lab",
		"/confirm")
	l.startSSHD()
	passed, failed := 0, 0
	check := func(what string, ok bool, detail any) {
		t.Helper()
		if ok {
			passed++
			t.Logf("pass: %s", what)
			return
		}
		failed++
		t.Errorf("FAIL: %s: %v", what, detail)
	}
	bea := func(from string, lines ...string) sshResult {
		return l.ssh("bea", from, l.pw["bea"], "", strings.Join(lines, "\n")+"\n/discard\n")
	}
	perm := func(r sshResult) bool { return strings.Contains(r.out+r.stderr, "E-PERM") }
	val := func(line string) string { s, _ := l.root(line); return strings.TrimSpace(s) }
	targets := func() string { return val("/system/backup/target print count-only") }
	pass1, pass2 := "Correct-Horse-9-Battery-r8", "Another-Long-Phrase-7-Sunrise-r8"
	for _, f := range []struct{ name, from, host string }{{"IPv4", cli4, cli4b}, {"IPv6", cli6, cli6same}} {
		target := "/system/backup/target add name=off-" + strings.ToLower(f.name) + " type=sftp sftp-host=" + f.host + " sftp-user=bk sftp-host-key=\"" + hostKey + "\""
		// 1.
		r := bea(f.from, `/system/backup set include-secrets=yes passphrase="`+pass1+`" on-change=yes`, "/commit")
		check(f.name+": bea turning secrets on is E-PERM", perm(r), r)
		check(f.name+": include-secrets is still no", strings.Contains(val("/system/backup get include-secrets"), "no"), val("/system/backup get include-secrets"))
		// A target needs the passphrase set, which root does with secrets still off.
		l.rootOK(`/system/backup set passphrase="`+pass1+`"`, "/commit")
		// Control 3a: with secrets off bea adds a target and it is stored.
		n0 := targets()
		r = bea(f.from, target, "/commit")
		n1, _ := strconv.Atoi(n0)
		check(f.name+": control, bea adding a target while secrets are off is applied", !strings.Contains(r.out+r.stderr, "E-") && targets() == fmt.Sprint(n1+1), r.out+r.stderr+n0+targets())
		// Control: root turns secrets on.
		l.rootOK(`/system/backup set include-secrets=yes passphrase="`+pass1+`"`, "/commit")
		check(f.name+": control, root's include-secrets is applied", strings.Contains(val("/system/backup get include-secrets"), "yes"), val("/system/backup get include-secrets"))
		// 2.
		r = bea(f.from, `/system/backup set passphrase="`+pass2+`"`, "/commit")
		check(f.name+": bea changing the passphrase while secrets are on is E-PERM", perm(r), r)
		before := targets()
		r = bea(f.from, strings.Replace(target, "off-", "more-", 1), "/commit")
		check(f.name+": bea adding a target while secrets are on is E-PERM", perm(r) && targets() == before, r.out+r.stderr+targets())
		// Control: root adds one, then turns secrets back off for the next family.
		l.rootOK(strings.Replace(target, "off-", "root-", 1), "/commit")
		check(f.name+": control, root's target is applied", targets() != before, targets())
		l.rootOK("/system/backup set include-secrets=no", "/commit")
	}
}
