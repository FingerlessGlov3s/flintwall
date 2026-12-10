package e2e

import (
	"strings"
	"testing"
	"time"
)

// A password set through the CLI works for a login the moment the action has returned: the reply is not
// sent before the account files hold the new hash. 50 rounds over IPv4 and 50 over IPv6, each logging in
// with no retry and no wait, and a control at the end that a wrong password is refused (a login
// that always succeeds, or always fails, cannot pass).
func TestM6PasswordWorksTheMomentSetPasswordReturns(t *testing.T) {
	l := newLab(t)
	l.setup()
	for i := 0; i < 100; i++ {
		from := cli4
		if i%2 == 1 {
			from = cli6
		}
		next := password()
		l.rootOK("/system/user action set-password carol password=" + next)
		r := l.ssh("carol", from, next, "/system/identity get name", "")
		if r.code != 0 || strings.TrimSpace(r.out) != "flintwall" {
			// Say how long it stays refused, then fail: a number is worth more than a bare failure.
			t0 := time.Now()
			for time.Since(t0) < 10*time.Second {
				time.Sleep(100 * time.Millisecond)
				if r2 := l.ssh("carol", from, next, "/system/identity get name", ""); r2.code == 0 {
					break
				}
			}
			t.Fatalf("round %d from %s: the new password was refused straight after the action returned: %+v; it worked after %s", i, from, r, time.Since(t0))
		}
		l.pw["carol"] = next
	}
	// The control: a password that is not the current one is refused, so a login that always succeeds cannot pass.
	if r := l.ssh("carol", cli4, password(), "/system/identity get name", ""); r.code == 0 {
		t.Fatal("a wrong password logged in")
	}
	t.Logf("100 rounds (50 IPv4, 50 IPv6): every new password worked at once; a wrong one refused")
}
