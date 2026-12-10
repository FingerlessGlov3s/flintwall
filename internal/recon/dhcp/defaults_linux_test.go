//go:build linux

package dhcp

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/testenv"
)

// A-1658: the DHCP client's read of which interfaces have an IPv6 default route parses only the
// defaults of the dump, and still finds each: a plain one, one in another table, and a multipath one's
// every hop. The controls: a route that isn't a default, a blackhole default and an IPv4 default
// count for nothing. It runs as root, in a network namespace of its own that it makes.
func TestDefaultsReadsOnlyIPv6UnicastDefaults(t *testing.T) {
	testenv.NeedRoot(t, "and makes a network namespace of its own")
	if os.Getenv("FLINTWALL_OWN_NETNS") != "1" {
		cmd := exec.Command("unshare", "-n", os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), "FLINTWALL_OWN_NETNS=1")
		out, err := cmd.CombinedOutput()
		t.Logf("in a namespace of its own:\n%s", out)
		if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
			t.Fatalf("failed in its own namespace: %v", err)
		}
		return
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	ip("link", "set", "lo", "up")
	for i, n := range []string{"wa", "wb", "wc", "wd", "we"} {
		ip("link", "add", n, "type", "dummy")
		ip("link", "set", n, "up")
		ip("-6", "addr", "add", "2001:db8:"+string(rune('a'+i))+"::1/64", "dev", n, "nodad")
	}
	ip("addr", "add", "192.0.2.1/24", "dev", "we")
	ip("-6", "route", "add", "default", "via", "2001:db8:a::2", "dev", "wa")
	ip("-6", "route", "add", "default", "via", "2001:db8:b::2", "dev", "wb", "table", "100")
	ip("-6", "route", "add", "default", "table", "200", "nexthop", "via", "2001:db8:c::2", "dev", "wc", "nexthop", "via", "2001:db8:d::2", "dev", "wd")
	// What counts for nothing.
	ip("-6", "route", "add", "2001:db8:7::/48", "via", "2001:db8:e::2", "dev", "we")
	ip("-6", "route", "add", "blackhole", "default", "table", "300")
	ip("route", "add", "default", "via", "192.0.2.2", "dev", "we")
	got := (&proc{}).Defaults()
	for _, n := range []string{"wa", "wb", "wc", "wd"} {
		if !got[n] {
			t.Errorf("%s has an IPv6 default and wasn't found: %v", n, got)
		}
	}
	if got["we"] || len(got) != 4 {
		t.Errorf("found %v, want wa to wd only", got)
	}
}
