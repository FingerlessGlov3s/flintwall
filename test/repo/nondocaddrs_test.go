package repotest

import (
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A-4220: documents, the docs site, help text and comments name addresses from the documentation
// ranges only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32). The files under test/
// that carry the lab's private test-bridge addresses are the named exception (docs/spec/12-testing.md).
var quad = regexp.MustCompile(`(?:^|[^0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(/[0-9]{1,2})?(\.in-addr\.arpa|\.[^0-9]|[^0-9.]|\.?$)`)

// Ranges that are not a network's address: the documentation blocks, "this network", loopback,
// link-local, the shared CGNAT block and the benchmarking block (both named by what they are), the
// protocol-assigned block, multicast and above.
var okQuad = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "0.0.0.0/8", "127.0.0.0/8",
		"169.254.0.0/16", "100.64.0.0/10", "198.18.0.0/15", "192.0.0.0/24", "192.88.99.0/24", "224.0.0.0/3"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// The private ranges themselves, written as the range (a definition, not an address on a network),
// and the placeholder the PPP client takes for a peer that tells no address.
var okText = map[string]bool{"10.0.0.0/8": true, "172.16.0.0/12": true, "192.168.0.0/16": true, "10.64.64.64": true,
	// package versions and RFC section numbers that have four parts
	"5.9.5.2": true, "2.15.0.0": true, "0.6.1.1": true, "1.2.0.1": true, "2.5.5.2": true, "4.2.1.10": true,
	"5.1.1.3": true, "9.2.1.5": true}

// nonDocAddrs returns the IPv4 addresses in s that are not from an allowed range, one per match.
func nonDocAddrs(s string) []string {
	var out []string
	for _, m := range quad.FindAllStringSubmatch(s, -1) {
		a, err := netip.ParseAddr(m[1])
		if err != nil {
			continue // not an address, such as 999.1.1.1 or a version
		}
		if okText[m[1]+m[2]] || okText[m[1]] && m[2] == "" {
			continue
		}
		if m[3] == ".in-addr.arpa" { // a reverse name: the address is written backwards
			o := strings.Split(m[1], ".")
			a, _ = netip.ParseAddr(o[3] + "." + o[2] + "." + o[1] + "." + o[0])
		}
		ok := false
		for _, p := range okQuad {
			if p.Contains(a) {
				ok = true
			}
		}
		if !ok {
			out = append(out, m[1]+m[2])
		}
	}
	return out
}

// addrExceptions are the files that carry the lab's private test-bridge addresses on purpose: the
// OS tests and the lab scripts run on bridges of the lab's own bench, not on a real network.
func addrException(rel string) bool {
	return strings.HasPrefix(rel, "test/os/tests/") || strings.HasPrefix(rel, "test/lab/") && !strings.HasSuffix(rel, ".md") ||
		rel == "test/os/README.md" || rel == "test/os/update-lib.sh" || rel == "test/os/run-all.sh"
}

// IPv6: an address is a run of hex groups with at least two colons. A candidate that is only bytes written
// with colons (a MAC, a DUID, a hash: no "::" and every group at most two digits) is not an address.
var sext = regexp.MustCompile(`(?i)(?:^|[^0-9a-z:.%_/-])((?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:\.[0-9.]+)?)(/[0-9]{1,3})?(?:$|[^0-9a-z_:])`)

// okSext are the ranges allowed in text: the documentation block, the unspecified address and loopback
// (written ::/128 or ::1), link-local, multicast, and the well-known NAT64 prefix, which is a protocol's
// own and names no network. Unique-local addresses are not here except fd00:db8::/32, the one ULA example the docs use (a ULA with the global ID 0:db8, never routed): a ULA example is that, or the range definition below.
var okSext = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"2001:db8::/32", "::/127", "fe80::/10", "ff00::/8", "64:ff9b::/96", "fd00:db8::/32"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// okRanges6 are the special-purpose blocks of the registry written as the range itself, like the IPv4
// private ranges: a definition (what a rule strips, what a check refuses), not an address on a network.
var okRanges6 = map[string]bool{"fc00::/7": true, "fc00::/8": true, "fd00::/8": true, "2002::/16": true, "2001::/32": true,
	"100::/64": true, "64:ff9b:1::/48": true, "3fff::/20": true, "fec0::/10": true, "3ffe::/16": true, "2001:2::/48": true, "2001:10::/28": true}

// nonDocAddrs6 returns the IPv6 addresses in s that are not from an allowed range, one per match.
func nonDocAddrs6(s string) []string {
	var out []string
	for _, m := range sext.FindAllStringSubmatch(s, -1) {
		a, err := netip.ParseAddr(m[1])
		if err != nil {
			continue
		}
		if okRanges6[m[1]+m[2]] {
			continue
		}
		if strings.HasPrefix(m[1], "::") && a.Is6() && !a.Is4In6() { // a host part (an interface identifier, a pool's suffix): ::/64
			continue
		}
		if !strings.Contains(m[1], "::") {
			bytesOnly := true
			for _, g := range strings.Split(m[1], ":") {
				if len(g) > 2 {
					bytesOnly = false
				}
			}
			if bytesOnly {
				continue
			}
		}
		if a.Is4In6() {
			a = a.Unmap() // judged by its IPv4 address
			ok := false
			for _, p := range okQuad {
				ok = ok || p.Contains(a)
			}
			if ok {
				continue
			}
		}
		ok := false
		for _, p := range okSext {
			ok = ok || p.Contains(a)
		}
		if !ok {
			out = append(out, m[1]+m[2])
		}
	}
	return out
}

func addrScanned(rel string) bool {
	switch {
	case strings.HasPrefix(rel, "docs/"), strings.HasPrefix(rel, "site/content/"), strings.HasPrefix(rel, "site/layouts/"):
		return true
	case strings.HasSuffix(rel, ".md") && !strings.Contains(rel, "/vendor/"):
		return true
	case strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go"):
		for _, d := range []string{"internal/", "addons/", "cmd/", "sdk/", "image/"} {
			if strings.HasPrefix(rel, d) {
				return !strings.Contains(rel, "/testdata/")
			}
		}
	case strings.HasSuffix(rel, ".rs") && strings.HasPrefix(rel, "rust/") && strings.Contains(rel, "/src/"):
		return true
	}
	return false
}

func TestDocsAndHelpUseDocumentationAddresses(t *testing.T) {
	// The detector can fail: a private address, a lab address and a real-looking one are found, and each
	// allowed form is not (the positive controls).
	for _, bad := range []string{"host 10.1.2.3 is up", "via 172.30.3.12.", "gw 192.168.1.1/24", "dns 8.8.8.8", "5.2.0.10.in-addr.arpa", "(203.0.114.1)", "10.0.0.0/9"} {
		if len(nonDocAddrs(bad)) != 1 {
			t.Errorf("%q: not found", bad)
		}
	}
	for _, good := range []string{"192.0.2.1/24 and 198.51.100.7", "203.0.113.200", "100.2.0.192.in-addr.arpa", "1.0.0.5.0.0.0.0.0.0.0.0", "strips 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16",
		"0.0.0.0/0 or 127.0.0.1 or 169.254.1.1", "224.0.0.251 and 255.255.255.255", "198.18.0.1 and 100.64.0.1", "10.64.64.64"} {
		if got := nonDocAddrs(good); len(got) != 0 {
			t.Errorf("%q: allowed form found: %v", good, got)
		}
	}
	// The same for IPv6: each form must be found, and each allowed form must not.
	for _, bad := range []string{"host 2001:4860:4860::8888 is up", "gw fd00::1", "fd00:db9::1", "net fc00:1::/32", "a ULA fd77::2/64", "prefix 2001:db9::/32", "via fd12:3456:789a::1/64.", "(2001:db7:1::1)",
		"::ffff:10.1.2.3", "2a00:1450::1 and 2001:db8::1"} {
		if len(nonDocAddrs6(bad)) != 1 {
			t.Errorf("%q: not found: %v", bad, nonDocAddrs6(bad))
		}
	}
	for _, good := range []string{"2001:db8::1/64 and 2001:db8:ffff::7", "::1 and ::", "ULA fd00:db8:1::/48 and fd00:db8:9:1::1", "suffix ::10 and ::1000/64 and ::1:2:3:4", "strip fc00::/7, fd00::/8 and 2002::/16", "Db::open", "fe80::1%eth0 and fe80::/10", "ff02::1:2",
		"mac 02:66:77:00:00:01", "duid 00:03:00:01:02:00:00:00", "::ffff:192.0.2.1", "rust std::fmt::Result and Foo::bar", "time 12:30:45"} {
		if got := nonDocAddrs6(good); len(got) != 0 {
			t.Errorf("%q: allowed form found: %v", good, got)
		}
	}
	if !addrException("test/os/tests/62-x.sh") || addrException("docs/spec/00-overview.md") || addrException("test/os/other.md") {
		t.Error("the exception list is wrong")
	}
	walkRepoAll(t, func(rel string, b []byte) {
		if !addrScanned(rel) || addrException(rel) {
			return
		}
		for i, l := range strings.Split(string(b), "\n") {
			for _, a := range nonDocAddrs6(l) {
				t.Errorf("%s:%d names %s, which is not a documentation address", rel, i+1, a)
			}
			for _, a := range nonDocAddrs(l) {
				t.Errorf("%s:%d names %s, which is not a documentation address", rel, i+1, a)
			}
		}
	})
}

// walkRepoAll visits every tracked-looking file outside vendor, third_party and .git.
func walkRepoAll(t testing.TB, visit func(rel string, b []byte)) {
	t.Helper()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "third_party", "node_modules", "target", ".build", "public":
				return filepath.SkipDir
			}
			return nil
		}
		if !addrScanned(rel) || addrException(rel) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		visit(rel, b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
