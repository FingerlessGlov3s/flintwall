//go:build linux

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The lab check for the permission fixes, and the CLI half of them (A-3990, A-3999), on the real process
// chain: flintwalld in a network namespace with its firewall, OpenSSH with PAM and the login helper, the CLI of
// a real SSH login, and a client namespace on both families. Expected results come from the policy each step
// states, never from what the box says of itself: whether sshd lets a certificate in is read by logging in.
//
//  1. ned (a group with read and write on /system and commit, no user-admin) sets trusted-user-ca from an SSH
//     session: refused E-GROUP-5, nothing stored, and a certificate signed by that CA for alice (in full) does
//     not log in. Both families for ned's session and for alice's login.
//  2. Control: root sets the same CA. alice's certificate logs in from inside her allowed-address on both
//     families, and not from outside it (sshd holds the principal line to allowed-address).
//  3. root revokes the certificate's key: it no longer logs in. ned empties revoked-keys: refused E-GROUP-5,
//     and the key still does not log in. Control: root empties it and the certificate logs in again.
//  4. ned pairs the box (config-role secondary, a pin, HA on, the sync link's interface and addresses on each
//     family): refused E-GROUP-5, nothing stored. Control: ned changing failover-hold-down is applied.
func TestR8PermLab(t *testing.T) {
	l := newLabIn(t, "r8p")
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("daemon log:\n%s", tail(l.dlog.String(), 60))
			t.Logf("sshd log:\n%s", tail(l.sshdLog.String(), 40))
		}
	})
	for _, u := range []string{"alice", "ned"} {
		l.pw[u] = password()
	}
	ca := filepath.Join(l.work, "lab_ca")
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "lab-ca", "-f", ca)
	ukey := filepath.Join(l.work, "alice_cert_key")
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "alice-cert", "-f", ukey)
	run(t, "ssh-keygen", "-q", "-s", ca, "-I", "lab-alice", "-n", "alice", "-V", "-5m:+2h", ukey+".pub")
	if _, err := os.Stat(ukey + "-cert.pub"); err != nil {
		t.Fatalf("no certificate: %v", err)
	}
	caPub := strings.TrimSpace(string(must2(os.ReadFile(ca + ".pub"))))
	userPub := strings.TrimSpace(string(must2(os.ReadFile(ukey + ".pub"))))
	l.rootOK(
		"/interface/ethernet add default-name=m6h",
		"/ip/address add interface=m6h address="+srv4+"/24",
		"/ip/address add interface=m6h address="+srv6+"/48",
		"/system/user/group add name=netops path-rules=/system:read,/system:write permissions=commit login-channels=ssh",
		// alice is held to the two client addresses: cli4b and cli6far are outside, inside the box's subnet.
		"/system/user add name=alice group=full allowed-address=192.0.2.10/32,2001:db8:1::10/128 password="+l.pw["alice"],
		"/system/user add name=ned group=netops allowed-address=192.0.2.0/24,2001:db8:1::/48 password="+l.pw["ned"],
		"/system/service/ssh set port="+m6Port+" log-level=VERBOSE",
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
	asNed := func(from string, lines ...string) sshResult {
		return l.ssh("ned", from, l.pw["ned"], "", strings.Join(lines, "\n")+"\n/discard\n")
	}
	certLogin := func(from string) sshResult {
		return l.ssh("alice", from, "key:"+ukey, "/system/identity get name", "")
	}
	in := func(r sshResult) bool { return r.code == 0 && strings.TrimSpace(r.out) == "flintwall" }
	get := func(field string) string {
		out, _ := l.root("/system/service/ssh get " + field)
		return strings.TrimSpace(out)
	}

	// 1. ned sets the CA: refused, and the certificate does not log in.
	for _, from := range []string{cli4, cli6} {
		r := asNed(from, "/system/service/ssh set trusted-user-ca=\""+caPub+"\"", "/commit")
		check("ned from "+from+" setting trusted-user-ca is E-GROUP-5", strings.Contains(r.out+r.stderr, "E-GROUP-5"), r)
		check("ned from "+from+": nothing stored", !strings.Contains(get("trusted-user-ca"), "ssh-ed25519"), get("trusted-user-ca"))
	}
	for _, from := range []string{cli4, cli6} {
		check("alice's certificate from "+from+" with no CA trusted is refused", certLogin(from).code == 255, certLogin(from))
	}

	// 2. Control: root trusts the CA.
	l.rootOK("/system/service/ssh set trusted-user-ca=\""+caPub+"\"", "/commit confirm=10m message=ca", "/confirm")
	waitSSHD := func(want bool, from string) sshResult {
		var r sshResult
		for i := 0; i < 40; i++ {
			if r = certLogin(from); in(r) == want {
				return r
			}
			time.Sleep(500 * time.Millisecond)
		}
		return r
	}
	for _, from := range []string{cli4, cli6} {
		r := waitSSHD(true, from)
		check("control: alice's certificate from "+from+" logs in once root trusts the CA", in(r), r)
	}
	for _, from := range []string{cli4b, cli6far} {
		r := certLogin(from)
		check("alice's certificate from "+from+", outside her allowed-address, is refused", r.code == 255, r)
	}

	// 3. revoked-keys.
	l.rootOK("/system/service/ssh set revoked-keys=\""+userPub+"\"", "/commit confirm=10m message=revoke", "/confirm")
	for _, from := range []string{cli4, cli6} {
		r := waitSSHD(false, from)
		check("control: the revoked certificate from "+from+" is refused", r.code == 255, r)
	}
	for _, from := range []string{cli4, cli6} {
		r := asNed(from, "/system/service/ssh unset revoked-keys", "/commit")
		check("ned from "+from+" emptying revoked-keys is E-GROUP-5", strings.Contains(r.out+r.stderr, "E-GROUP-5"), r)
	}
	check("revoked-keys still holds the key", strings.Contains(get("revoked-keys"), "ssh-ed25519"), get("revoked-keys"))
	for _, from := range []string{cli4, cli6} {
		check("the revoked certificate from "+from+" is still refused after ned's try", certLogin(from).code == 255, certLogin(from))
	}
	l.rootOK("/system/service/ssh unset revoked-keys", "/commit confirm=10m message=unrevoke", "/confirm")
	for _, from := range []string{cli4, cli6} {
		r := waitSSHD(true, from)
		check("control: the certificate from "+from+" logs in again once root empties revoked-keys", in(r), r)
	}

	// 4. ned pairs the box.
	pin := strings.Repeat("ab", 32)
	for _, sync := range []struct{ fam, local, peer string }{{"IPv4", "192.0.2.1", "192.0.2.99"}, {"IPv6", "2001:db8:1::1", "2001:db8:1::99"}} {
		r := asNed(cli4, "/system/ha set disabled=no config-role=secondary peer-certificate="+pin,
			"/system/ha/sync set interface=m6h local-address="+sync.local+" peer-address="+sync.peer, "/commit")
		check("ned pairing the box with a "+sync.fam+" sync link is E-GROUP-5", strings.Contains(r.out+r.stderr, "E-GROUP-5"), r)
	}
	role, _ := l.root("/system/ha get config-role")
	pinNow, _ := l.root("/system/ha get peer-certificate")
	check("nothing of the pairing is stored", !strings.Contains(role, "secondary") && !strings.Contains(pinNow, "abab"), role+" "+pinNow)
	r := asNed(cli6, "/system/ha set failover-hold-down=60", "/commit")
	check("control: ned from "+cli6+" changing failover-hold-down is applied", !strings.Contains(r.out+r.stderr, "E-") && r.code == 0, r)
	hold, _ := l.root("/system/ha get failover-hold-down")
	check("control: failover-hold-down is 60", strings.Contains(hold, "60"), hold)

	t.Logf("r8-perm lab: %d checks passed, %d failed", passed, failed)
}

func must2(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
