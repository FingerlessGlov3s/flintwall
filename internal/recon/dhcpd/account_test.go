package dhcpd

import (
	"errors"
	"os/user"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
)

// Kea run as a helper user would have its DHCPv6 answers dropped by the firewall's helper chain, with
// the server's status still running (A-5651): such an account is refused, by name or by number, and
// the refusal names the helper. Controls: the image's own kea account, by name and by number, and an
// account of no helper's, are taken with their ids; an account that is not there is still its own error.
func TestKeaAccountRefusesAHelperUID(t *testing.T) {
	old := userLookup
	t.Cleanup(func() { userLookup = old })
	accounts := map[string]*user.User{
		"kea":       {Username: "kea", Uid: "103", Gid: "104"},
		"kea-alpha": {Username: "kea-alpha", Uid: "107", Gid: "108"},
	}
	userLookup = func(name string) (*user.User, error) {
		if u, ok := accounts[name]; ok {
			return u, nil
		}
		return nil, user.UnknownUserError(name)
	}
	if len(nft.HelperUsers) == 0 {
		t.Fatal("no helper users to test against")
	}
	for _, h := range nft.HelperUsers {
		id := strconv.Itoa(h.UID) + ":" + strconv.Itoa(h.UID)
		uid, gid, err := keaAccount(id)
		if err == nil || !strings.Contains(err.Error(), h.Name+" helper's") || !strings.Contains(err.Error(), "--kea-user") {
			t.Errorf("--kea-user %s (the %s helper): %d %d %v, want a refusal naming the helper", id, h.Name, uid, gid, err)
		}
		if uid != 0 || gid != 0 {
			t.Errorf("--kea-user %s: refused, but gave ids %d:%d", id, uid, gid)
		}
	}
	// By name: an account a distribution numbered as the pairing helper is refused too.
	if _, _, err := keaAccount("kea-alpha"); err == nil || !strings.Contains(err.Error(), "uid 107") {
		t.Errorf("an account named kea-alpha with uid 107: %v, want refused", err)
	}
	// Controls.
	for _, c := range []struct {
		name     string
		uid, gid int
	}{{"kea", 103, 104}, {"103:104", 103, 104}, {"4242:4243", 4242, 4243}} {
		uid, gid, err := keaAccount(c.name)
		if err != nil || uid != c.uid || gid != c.gid {
			t.Errorf("--kea-user %s: %d:%d %v, want %d:%d", c.name, uid, gid, err, c.uid, c.gid)
		}
	}
	if _, _, err := keaAccount("nobody-here"); err == nil || !strings.Contains(err.Error(), "doesn't exist") {
		t.Errorf("a missing account: %v, want doesn't exist", err)
	}
	var unknown user.UnknownUserError
	if _, _, err := keaAccount("nobody-here"); !errors.As(err, &unknown) {
		t.Errorf("a missing account: %v, want the lookup's error wrapped", err)
	}
	for _, bad := range []string{"x:1", "1:", "-1:5"} {
		if _, _, err := keaAccount(bad); err == nil {
			t.Errorf("--kea-user %q: taken, want refused", bad)
		}
	}
}

// The subsystem keeps the refusal, so a commit that starts Kea is refused with it, and a usable
// account (the control) leaves none.
func TestNewKeepsTheKeaAccountRefusal(t *testing.T) {
	s, err := New(Options{User: "107:108"})
	if err != nil {
		t.Fatal(err)
	}
	if s.userErr == nil || !strings.Contains(s.userErr.Error(), "pairing helper's") {
		t.Errorf("Kea as uid 107: userErr %v, want the pairing helper named", s.userErr)
	}
	s, err = New(Options{User: "103:104"})
	if err != nil {
		t.Fatal(err)
	}
	if s.userErr != nil || s.o.uid != 103 || s.o.gid != 104 {
		t.Errorf("Kea as 103:104: userErr %v, ids %d:%d", s.userErr, s.o.uid, s.o.gid)
	}
}
