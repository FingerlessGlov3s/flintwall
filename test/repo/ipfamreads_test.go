package repotest

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A-5226: IPv4 and IPv6 addresses and neighbours are in a table per family, and a reader that wants an
// interface's addresses wants both. So every read of the address and neighbour tables goes through package
// ipfam, which knows the tables, and a raw read of one table by its path is a failing test: it would see one
// family and miss the other without a word.
var rawFamilyRead = regexp.MustCompile(`\.Rows\(("/ipv?6?/(address|neighbor)"|ipcfg\.(Address6?|Neighbor6?)\.Path|ipfam\.(Address|Neighbor)[46]|(liveaddr|wan|nd|dhcp)\.AddressPath|addressPath|addrPath)\)`)

func rawFamilyReads(src string) []int {
	var out []int
	for i, l := range strings.Split(src, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "//") {
			continue
		}
		if rawFamilyRead.MatchString(l) {
			out = append(out, i+1)
		}
	}
	return out
}

func TestAddressesAreReadThroughIPFam(t *testing.T) {
	// The detector can fail: a raw read of either table is found, the helper's isn't.
	for _, bad := range []string{`for _, r := range c.Rows("/ip/address") {`, `e.Rows("/ipv6/neighbor")`, `c.Config.Rows(addressPath)`, `e.Rows(ipcfg.Address.Path)`} {
		if len(rawFamilyReads(bad)) != 1 {
			t.Fatalf("a raw read isn't found: %s", bad)
		}
	}
	if got := rawFamilyReads("for _, r := range ipfam.Addresses(c) {\n"); len(got) != 0 {
		t.Fatalf("the helper is taken for a raw read: %v", got)
	}
	for _, dir := range []string{"internal", "cmd", "image"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			if strings.Contains(filepath.ToSlash(p), "internal/schema/ipfam/") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, n := range rawFamilyReads(string(b)) {
				t.Errorf("%s:%d reads one family's address or neighbour table by its path; read both through package ipfam", filepath.ToSlash(p), n)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
