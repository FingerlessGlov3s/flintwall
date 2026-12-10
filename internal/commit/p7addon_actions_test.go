package commit_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// The actions on a user or a token answer someone who may not touch users the same whether
// the row is there or not: an addon (which may never read /system/user) cannot learn which users and
// tokens exist. The control is a user-admin, who is told there is no such row, and a row that exists.
func TestUserActionsDoNotSayWhoExists(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	c := b.Candidate(a)
	b.Add(a, c, system.UserPath, F{"name": "dave", "group": "read", "allowed-address": strs("192.0.2.0/24")})
	b.Add(a, c, system.TokenPath, F{"name": "t1", "user": "dave", "scope": strs("/test:read"), "allowed-from": strs("192.0.2.0/24")})
	b.MustApply(a, c)
	probe := commit.Actor{User: "addon:probe", Via: "addon", Owner: "addon:probe", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true, commit.PermCommit: true},
		Allow: func(path, verb string) bool { return !strings.HasPrefix(path, "/system/user") && !strings.HasPrefix(path, "/system/token") }}
	ask := func(who commit.Actor, path, sel, name string) string {
		var args F
		if name == "set-password" {
			args = F{"password": "x"}
		}
		_, err := b.Engine.RunAction(bg, who, path, sel, name, args)
		if err == nil {
			return "ok"
		}
		return problemCodeOf(err) + ": " + err.Error()
	}
	for _, act := range []struct{ path, name, there, gone string }{
		{system.UserPath, "set-password", "dave", "nosuch"},
		{system.UserPath, "expire-password", "dave", "nosuch"},
		{system.UserPath, "reset-totp", "dave", "nosuch"},
		{system.UserPath, "enrol-totp", "dave", "nosuch"},
		{system.TokenPath, "rotate", "t1", "nosuch"},
		{system.TokenPath, "revoke", "t1", "nosuch"},
	} {
		there, gone := ask(probe, act.path, act.there, act.name), ask(probe, act.path, act.gone, act.name)
		if there != gone {
			t.Errorf("%s: for a row that exists %q, for one that does not %q", act.name, there, gone)
		}
		if there == "ok" || strings.Contains(there, "E-ROW") {
			t.Errorf("%s: the probe was not refused as forbidden: %q", act.name, there)
		}
		// The controls: someone who may is told the row isn't there, and is served for the one that is.
		if act.name == "enrol-totp" {
			continue // another user's TOTP is refused whether or not the row is there: nothing of a row to tell
		}
		if got := ask(a, act.path, act.gone, act.name); !strings.Contains(got, "E-ROW") {
			t.Errorf("control, %s by an administrator on a missing row: %q", act.name, got)
		}
		if got := ask(a, act.path, act.there, act.name); strings.Contains(got, "E-ROW") {
			t.Errorf("control, %s by an administrator on the row that is there: %q", act.name, got)
		}
	}
}

// Set-ports from an addon on a service that is not there says what it says for one that is
// there and not granted to it ("isn't granted"), never "there's no service": the addon learns nothing of
// the services it has no grant on. (The firewall's service list is not in this test box; the granted-or-
// not branch for a row that exists has the same text by construction, and the apisock tests cover it.)
func TestSetPortsDoesNotSayWhichServicesExist(t *testing.T) {
	b, _, _ := addonBox(t, nil)
	_, err := b.Engine.AddonSetPorts(bg, "addon:vpn", "nosuch", []string{"8080"})
	if err == nil || err.Error() != "service nosuch isn't granted to addon:vpn: none of its running config rows names it" {
		t.Errorf("set-ports on a service that is not there: %v", err)
	}
}
