package repotest

import (
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// A module replaced by a path in this repo (third_party/*) is copied into vendor/, and `go build` reads the
// copy. A patch made in third_party and not vendored is built without: go-l2tp's patch 13 was out of the
// binaries for a day and a half. modules.txt does not notice, since it names the replacement, not its
// bytes. This compares every file of every vendored package of a path-replaced module with the file in
// the replacement, as `go mod vendor` copies them (every file of the package's directory except tests
// and test data, and the module's licence), and both ways, so a missing file and an extra one fail too.


// replacedModules reads vendor/modules.txt for `# module version => ./path` lines and the packages
// listed under each.
func replacedModules(t *testing.T, root string) (mods map[string]string, pkgs map[string][]string) {
	t.Helper()
	mods, pkgs = map[string]string{}, map[string][]string{}
	data, err := os.ReadFile(filepath.Join(root, "vendor", "modules.txt"))
	if err != nil {
		t.Fatal(err)
	}
	cur := ""
	for _, l := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		switch {
		case strings.HasPrefix(l, "# "):
			cur = ""
			if i := strings.Index(l, " => ./"); i > 0 && strings.Count(l[:i], " ") >= 2 {
				fields := strings.Fields(l[2:i])
				cur = fields[0]
				mods[cur] = strings.TrimSpace(l[i+len(" => "):])
			}
		case strings.HasPrefix(l, "## "), l == "":
		default:
			if cur != "" && (l == cur || strings.HasPrefix(l, cur+"/")) {
				pkgs[cur] = append(pkgs[cur], l)
			}
		}
	}
	return
}

// vendorDrift lists what differs between the vendored copy and the replacement.
func vendorDrift(t *testing.T, root string) []string {
	t.Helper()
	mods, pkgs := replacedModules(t, root)
	var out []string
	files := func(dir string) map[string][]byte {
		m := map[string][]byte{}
		ents, err := os.ReadDir(dir)
		if err != nil {
			return m
		}
		for _, e := range ents {
			n := e.Name()
			if e.IsDir() || strings.HasSuffix(n, "_test.go") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, n))
			if err != nil {
				t.Fatal(err)
			}
			m[n] = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
		}
		return m
	}
	for mod, rel := range mods {
		src := filepath.Join(root, filepath.FromSlash(rel))
		dirs := map[string]string{}
		for _, p := range pkgs[mod] {
			dirs[filepath.Join(root, "vendor", filepath.FromSlash(p))] = filepath.Join(src, filepath.FromSlash(strings.TrimPrefix(strings.TrimPrefix(p, mod), "/")))
		}
		for v, s := range dirs {
			have, want := files(v), files(s)
			var names []string
			for n := range want {
				names = append(names, n)
			}
			for n := range have {
				if _, ok := want[n]; !ok {
					names = append(names, n)
				}
			}
			sort.Strings(names)
			for _, n := range names {
				switch {
				case have[n] == nil:
					out = append(out, mod+": "+filepath.ToSlash(strings.TrimPrefix(filepath.Join(s, n), root))+" is not vendored")
				case want[n] == nil:
					out = append(out, mod+": vendored "+filepath.ToSlash(strings.TrimPrefix(filepath.Join(v, n), root))+" is not in "+rel)
				case !bytes.Equal(have[n], want[n]):
					out = append(out, mod+": "+filepath.ToSlash(strings.TrimPrefix(filepath.Join(v, n), root))+" differs from "+rel)
				}
			}
		}
		lic := filepath.Join(src, "LICENSE")
		if want, err := os.ReadFile(lic); err == nil {
			got, _ := os.ReadFile(filepath.Join(root, "vendor", filepath.FromSlash(mod), "LICENSE"))
			if !bytes.Equal(bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n")), bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))) {
				out = append(out, mod+": LICENSE differs from "+rel)
			}
		}
	}
	sort.Strings(out)
	return out
}

func TestVendorMatchesPathReplacedModules(t *testing.T) {
	root := repoRoot(t)
	mods, pkgs := replacedModules(t, root)
	// The reader found the module this test exists for, and its packages.
	if _, ok := mods["github.com/katalix/go-l2tp"]; !ok || len(pkgs["github.com/katalix/go-l2tp"]) < 2 {
		t.Fatalf("the reader of modules.txt found %v %v", mods, pkgs)
	}
	if d := vendorDrift(t, root); len(d) > 0 {
		t.Errorf("vendor/ is not what `go mod vendor` makes from the path-replaced modules (run it, and keep only the changes under the replaced module):\n%s", strings.Join(d, "\n"))
	}
}

// The control: one byte changed in a vendored copy is found, as is a file taken away and one added.
func TestVendorDriftIsSeen(t *testing.T) {
	root := repoRoot(t)
	tmp := t.TempDir()
	copyTree := func(from, to string) {
		filepath.Walk(from, func(p string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			rel, _ := filepath.Rel(from, p)
			if info.IsDir() {
				return os.MkdirAll(filepath.Join(to, rel), 0o755)
			}
			b, _ := os.ReadFile(p)
			return os.WriteFile(filepath.Join(to, rel), b, 0o644)
		})
	}
	copyTree(filepath.Join(root, "third_party"), filepath.Join(tmp, "third_party"))
	copyTree(filepath.Join(root, "vendor", "github.com", "katalix"), filepath.Join(tmp, "vendor", "github.com", "katalix"))
	b, _ := os.ReadFile(filepath.Join(root, "vendor", "modules.txt"))
	os.WriteFile(filepath.Join(tmp, "vendor", "modules.txt"), b, 0o644)
	if d := vendorDrift(t, tmp); len(d) != 0 {
		t.Fatalf("control: an exact copy drifts: %v", d)
	}
	f := filepath.Join(tmp, "vendor", "github.com", "katalix", "go-l2tp", "l2tp", "transport.go")
	data, _ := os.ReadFile(f)
	data[len(data)/2] ^= 1
	os.WriteFile(f, data, 0o644)
	if d := vendorDrift(t, tmp); len(d) != 1 || !strings.Contains(d[0], "transport.go differs") {
		t.Errorf("a one-byte edit: %v", d)
	}
	data[len(data)/2] ^= 1 // put the byte back
	os.WriteFile(f, data, 0o644)
	os.Remove(filepath.Join(tmp, "vendor", "github.com", "katalix", "go-l2tp", "l2tp", "rx_flintwall.go"))
	os.WriteFile(filepath.Join(tmp, "vendor", "github.com", "katalix", "go-l2tp", "l2tp", "extra.go"), []byte("package l2tp\n"), 0o644)
	d := vendorDrift(t, tmp)
	if len(d) != 2 || !strings.Contains(strings.Join(d, "\n"), "rx_flintwall.go is not vendored") || !strings.Contains(strings.Join(d, "\n"), "extra.go is not in") {
		t.Errorf("a missing and an extra file: %v", d)
	}
}
