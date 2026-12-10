//go:build linux

package kaddr

import (
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/testenv"
)

func ip(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func has(addrs []string, want string) bool {
	for _, a := range addrs {
		if a == want {
			return true
		}
	}
	return false
}

func addrs(t *testing.T, iface string) []string {
	var out []string
	for _, a := range Read(iface) {
		out = append(out, a.Addr.String())
	}
	return out
}

// On the kernel: a tentative address and one that failed duplicate detection are not held. Run as
// root on a lab VM (it makes two veth pairs, and removes them). Controls: the same
// addresses once held (detection off, or the second end's address that did not collide) are read, in
// both families, by Read and by ReadAll.
func TestTentativeAndDuplicateAddressesAreNotRead(t *testing.T) {
	testenv.NeedRoot(t, "root is needed")
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs ip")
	}
	t.Cleanup(func() {
		exec.Command("ip", "link", "del", "kdtent0").Run() // the peer goes with it
		exec.Command("ip", "link", "del", "kddup0").Run()
	})
	// Tentative: on a link that is up, with many detection probes to send, a new address stays tentative.
	ip(t, "link", "add", "kdtent0", "type", "veth", "peer", "name", "kdtent1")
	ip(t, "link", "set", "kdtent1", "up")
	if out, err := exec.Command("sysctl", "-qw", "net.ipv6.conf.kdtent0.accept_dad=1", "net.ipv6.conf.kdtent0.dad_transmits=30").CombinedOutput(); err != nil {
		t.Fatalf("sysctl: %v %s", err, out)
	}
	ip(t, "link", "set", "kdtent0", "up")
	ip(t, "-6", "addr", "add", "2001:db8:7::1/64", "dev", "kdtent0")
	ip(t, "-4", "addr", "add", "192.0.2.77/24", "dev", "kdtent0")
	flags := ip(t, "-6", "addr", "show", "dev", "kdtent0")
	if !strings.Contains(flags, "tentative") {
		t.Skipf("the kernel does not hold the new address tentative: %s", flags)
	}
	got := addrs(t, "kdtent0")
	if has(got, "2001:db8:7::1") {
		t.Errorf("a tentative address was read as held: %v", got)
	}
	if !has(got, "192.0.2.77") {
		t.Errorf("control: the IPv4 address is missing: %v", got)
	}
	all, err := ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range all["kdtent0"] {
		if a.Addr == netip.MustParseAddr("2001:db8:7::1") {
			t.Errorf("ReadAll returned a tentative address")
		}
	}
	// With detection off the address is held as soon as the link is up.
	ip(t, "-6", "addr", "del", "2001:db8:7::1/64", "dev", "kdtent0")
	if out, err := exec.Command("sysctl", "-qw", "net.ipv6.conf.kdtent0.accept_dad=0").CombinedOutput(); err != nil {
		t.Fatalf("sysctl: %v %s", err, out)
	}
	ip(t, "-6", "addr", "add", "2001:db8:7::2/64", "dev", "kdtent0")
	if got := addrs(t, "kdtent0"); !has(got, "2001:db8:7::2") {
		t.Errorf("control: a held IPv6 address is not read: %v", got)
	}
	// Duplicate: two ends of a veth, the second adding what the first holds.
	ip(t, "link", "add", "kddup0", "type", "veth", "peer", "name", "kddup1")
	t.Cleanup(func() { exec.Command("ip", "link", "del", "kddup1").Run() })
	for _, n := range []string{"kddup0", "kddup1"} {
		exec.Command("sysctl", "-qw", "net.ipv6.conf."+n+".accept_dad=1", "net.ipv6.conf."+n+".dad_transmits=1").Run()
		ip(t, "link", "set", n, "up")
	}
	ip(t, "-6", "addr", "add", "2001:db8:8::5/64", "dev", "kddup0")
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && strings.Contains(ip(t, "-6", "addr", "show", "dev", "kddup0"), "tentative") {
		time.Sleep(200 * time.Millisecond)
	}
	if !has(addrs(t, "kddup0"), "2001:db8:8::5") {
		t.Fatalf("control: the first holder's address is not read: %v (%s)", addrs(t, "kddup0"), ip(t, "-6", "addr", "show", "dev", "kddup0"))
	}
	ip(t, "-6", "addr", "add", "2001:db8:8::5/64", "dev", "kddup1")
	for time.Now().Before(deadline.Add(10*time.Second)) && !strings.Contains(ip(t, "-6", "addr", "show", "dev", "kddup1"), "dadfailed") {
		time.Sleep(200 * time.Millisecond)
	}
	if !strings.Contains(ip(t, "-6", "addr", "show", "dev", "kddup1"), "dadfailed") {
		t.Skip("duplicate detection did not fail here")
	}
	if got := addrs(t, "kddup1"); has(got, "2001:db8:8::5") {
		t.Errorf("an address that failed duplicate detection was read as held: %v", got)
	}
	all, _ = ReadAll()
	for _, a := range all["kddup1"] {
		if a.Addr == netip.MustParseAddr("2001:db8:8::5") {
			t.Errorf("ReadAll returned a duplicate-failed address")
		}
	}
}
