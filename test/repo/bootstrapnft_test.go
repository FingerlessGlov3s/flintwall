package repotest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The bootstrap table filters from boot until the core takes over, and for good if it never
// does. On a switch that snoops, IPv6 management needs the multicast listener messages answered, as
// the core's table and the failsafe do (RFC 2710, 3810: query 130, report 131, done 132, v2 report
// 143, from link-local sources), and neighbour discovery is only valid with a hop limit of 255
// (RFC 4861). Both are held to the management port, so no other port gets either. The control is the
// set of lines that must stay: the port's ssh and the DHCP replies.
func TestBootstrapTableAnswersListenerQueriesOnTheManagementPort(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, "image/overlay/etc/flintwall/bootstrap.nft.in"))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	has := func(want string) bool {
		for _, l := range lines {
			if l == want {
				return true
			}
		}
		return false
	}
	for _, want := range []string{
		`iifname "@IF@" tcp dport 22 accept`,
		`iifname "@IF@" udp sport 67 udp dport 68 accept`,
		`iifname "@IF@" ip6 saddr fe80::/10 icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } accept`,
		`iifname "@IF@" icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept`,
	} {
		if !has(want) {
			t.Errorf("the bootstrap table lacks: %s", want)
		}
	}
	for _, l := range lines {
		if strings.Contains(l, "mld") && !strings.HasPrefix(l, `iifname "@IF@" `) {
			t.Errorf("a listener rule that isn't held to the management port: %s", l)
		}
		if strings.Contains(l, "nd-neighbor") && !strings.Contains(l, "hoplimit 255") {
			t.Errorf("neighbour discovery without a hop limit of 255: %s", l)
		}
	}
}
