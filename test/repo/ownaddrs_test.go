package repotest

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A-4067: a guard that refuses a connection to the box's own addresses read them with
// net.InterfaceAddrs and took a failed read as no addresses, in three places (the notify senders, the
// lookup tool's DoH check, the container fetch's redirect check). The box's own addresses are read
// through internal/netguard alone, whose functions return the error, so a guard can fail closed. A read
// elsewhere needs a reason, a comment "own-addrs:" on its line or the line above saying what it does on a
// failed read, so each one has been looked at and a new one is a failing test.
func TestTheBoxsOwnAddressesAreReadWhereAFailedReadIsSeen(t *testing.T) {
	bare := func(src string) []int {
		lines := strings.Split(src, "\n")
		var out []int
		for i, l := range lines {
			if !strings.Contains(l, "net.InterfaceAddrs()") || strings.HasPrefix(strings.TrimSpace(l), "//") {
				continue
			}
			if strings.Contains(l, "own-addrs: ") || i > 0 && strings.Contains(lines[i-1], "own-addrs: ") {
				continue
			}
			out = append(out, i+1)
		}
		return out
	}
	// The detector can fail: a bare read is found, one with a reason is not.
	if got := bare("as, err := net.InterfaceAddrs()\n"); len(got) != 1 {
		t.Fatalf("a bare read isn't found: %v", got)
	}
	if got := bare("// own-addrs: the error is returned to the caller\nas, err := net.InterfaceAddrs()\n"); len(got) != 0 {
		t.Fatalf("a read with a reason is found: %v", got)
	}
	for _, dir := range []string{"internal", "cmd", "image", "sdk"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "vendor" || d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			if filepath.ToSlash(filepath.Dir(rel)) == "internal/netguard" {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, n := range bare(string(b)) {
				t.Errorf("%s:%d reads the box's own addresses outside internal/netguard with no own-addrs: reason", filepath.ToSlash(rel), n)
			}
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
}
