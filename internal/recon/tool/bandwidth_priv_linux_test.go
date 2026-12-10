//go:build linux

package tool

import (
	"fmt"
	"os/exec"
	"os/user"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
)

// The account iperf3 gets is the one named, never root, and carries no capabilities: a Credential and
// no ambient set. Controls: the capture user's own command does get CAP_NET_RAW, and root is refused.
func TestBandwidthCredentialsCarryNoCapabilities(t *testing.T) {
	noIperf(t)
	s := New(Options{CaptureUser: "64999:64998"})
	c, err := s.bandwidthCred()
	if err != nil || c.uid != 64999 || c.gid != 64998 {
		t.Fatalf("%v %v", c, err)
	}
	cmd := exec.Command("iperf3")
	s.dropPlain(cmd, c)
	if cmd.SysProcAttr == nil || cmd.SysProcAttr.Credential == nil || cmd.SysProcAttr.Credential.Uid != 64999 || len(cmd.SysProcAttr.AmbientCaps) != 0 || !cmd.SysProcAttr.Setpgid {
		t.Errorf("%+v", cmd.SysProcAttr)
	}
	cap := exec.Command("tcpdump")
	s.drop(cap, c)
	if len(cap.SysProcAttr.AmbientCaps) == 0 {
		t.Error("control: the capture command should keep CAP_NET_RAW")
	}
	// A separate account for iperf3 wins over the capture user; root is refused.
	s = New(Options{CaptureUser: "64999:64998", BandwidthUser: "64001:64002"})
	if c, err := s.bandwidthCred(); err != nil || c.uid != 64001 {
		t.Errorf("%v %v", c, err)
	}
	for _, u := range []string{"0:0", "no-such-account-here"} {
		if _, err := New(Options{BandwidthUser: u}).bandwidthCred(); err == nil {
			t.Errorf("%s was accepted", u)
		}
	}
}

// iperf3 never runs as one of the helper users whose output the firewall drops (the capture user, the
// connection log, the web side): a server run as one would say its port is open and answer nothing.
// The capture user it falls back to on a host with no flintiperf is refused when it is one of them, and
// so is one set by --bandwidth-user, by name or by number, on both counts saying why. Controls: the
// same fallback with a capture user of another uid works, and so does an account of its own.
func TestBandwidthRefusesADeniedHelperUser(t *testing.T) {
	noIperf(t)
	for _, h := range nft.HelperUsers {
		id := fmt.Sprintf("%d:%d", h.UID, h.UID)
		if c, err := New(Options{CaptureUser: id}).bandwidthCred(); err == nil || !strings.Contains(err.Error(), "drops") {
			t.Errorf("fallback to the %s helper's uid %s: %v %v", h.Name, id, c, err)
		}
		if c, err := New(Options{CaptureUser: "64999:64998", BandwidthUser: id}).bandwidthCred(); err == nil || !strings.Contains(err.Error(), "drops") {
			t.Errorf("--bandwidth-user %s (the %s helper): %v %v", id, h.Name, c, err)
		}
	}
	if len(nft.HelperUsers) == 0 {
		t.Fatal("no helper users: this test checks nothing")
	}
	if c, err := New(Options{CaptureUser: "64999:64998"}).bandwidthCred(); err != nil || c.uid != 64999 {
		t.Errorf("control: a capture user that is no helper should still be the fallback: %v %v", c, err)
	}
	if c, err := New(Options{CaptureUser: "989:989", BandwidthUser: "987:987"}).bandwidthCred(); err != nil || c.uid != 987 {
		t.Errorf("control: an account of its own beside the image's capture user: %v %v", c, err)
	}
}

// noIperf makes the host have no flintiperf account, whatever the test host is.
func noIperf(t *testing.T) {
	t.Helper()
	old := userLookup
	userLookup = func(name string) (*user.User, error) { return nil, user.UnknownUserError(name) }
	t.Cleanup(func() { userLookup = old })
}

// A-2378: with no account set, iperf3 runs as flintiperf when the image has it, and as the capture
// user only when it does not. Controls: an account set by name that isn't there is an error, never a
// fallback; a flintiperf that is there but is root is an error, not a fallback; and with it there the
// capture user is not used.
func TestBandwidthDefaultsToFlintiperf(t *testing.T) {
	old := userLookup
	t.Cleanup(func() { userLookup = old })
	has := map[string]*user.User{"flintiperf": {Uid: "64003", Gid: "64004"}}
	userLookup = func(name string) (*user.User, error) {
		if u, ok := has[name]; ok {
			return u, nil
		}
		return nil, user.UnknownUserError(name)
	}
	for _, set := range []string{"", "flintiperf"} {
		s := New(Options{CaptureUser: "64999:64998", BandwidthUser: set})
		if c, err := s.bandwidthCred(); err != nil || c.uid != 64003 || c.gid != 64004 {
			t.Errorf("set %q: %v %v", set, c, err)
		}
	}
	// The image without the account: the capture user.
	delete(has, "flintiperf")
	if c, err := New(Options{CaptureUser: "64999:64998"}).bandwidthCred(); err != nil || c.uid != 64999 {
		t.Errorf("no flintiperf: %v %v", c, err)
	}
	// Nothing to fall back to.
	if _, err := New(Options{}).bandwidthCred(); err == nil {
		t.Error("no account at all was accepted")
	}
	// A named account that isn't there is refused, whatever the capture user is.
	if c, err := New(Options{CaptureUser: "64999:64998", BandwidthUser: "no-such-account-here"}).bandwidthCred(); err == nil {
		t.Errorf("an account that isn't there fell back: %v", c)
	}
	// flintiperf there but root: refused, not replaced by the capture user.
	has["flintiperf"] = &user.User{Uid: "0", Gid: "0"}
	if c, err := New(Options{CaptureUser: "64999:64998"}).bandwidthCred(); err == nil {
		t.Errorf("a root flintiperf fell back: %v", c)
	}
}
