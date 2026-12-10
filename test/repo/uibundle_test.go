package repotest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// UI-BUNDLE-1 (A-4241): there is no Node on the box, so the web interface is committed as built, in
// internal/web/ui, which the web process embeds. These checks need no Node: the bundle's build record must name
// the hash of the UI's sources as they stand (the same hash ui/scripts/srchash.mjs works out), and every file in
// the bundle must be one the build recorded, unchanged. A change to ui/ without a rebuild, or a hand edit of a
// built file, fails here. That the sources build to exactly these bytes is checked where Node is, by
// `node ui/scripts/build.mjs --check`.

// uiSkipDirs are the top-level directories under ui/ that are not the build's inputs: dependencies, the
// intermediate build and the browser tour.
var uiSkipDirs = map[string]bool{"node_modules": true, "build": true, "e2e": true}

// uiSourceHash is srchash.mjs's sourceHash: every input file, sorted by path, as "<path>\0<sha256 of its bytes
// with CRLF made LF>\n", hashed together.
func uiSourceHash(dir string) (string, []string, error) {
	var files []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if !strings.Contains(rel, "/") && uiSkipDirs[rel] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() && !strings.HasSuffix(d.Name(), ".test.ts") {
			files = append(files, rel)
		}
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	sort.Strings(files)
	h := sha256.New()
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f)))
		if err != nil {
			return "", nil, err
		}
		sum := sha256.Sum256(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")))
		fmt.Fprintf(h, "%s\x00%s\n", f, hex.EncodeToString(sum[:]))
	}
	return hex.EncodeToString(h.Sum(nil)), files, nil
}

type uiBuildInfo struct {
	Sources string            `json:"sources"`
	Files   map[string]string `json:"files"`
}

// bundleProblems says what is wrong with a built bundle against the source hash it should have been built from.
func bundleProblems(bundle, sources string) []string {
	data, err := os.ReadFile(filepath.Join(bundle, "build-info.json"))
	if err != nil {
		return []string{fmt.Sprintf("the bundle has no build record: run node ui/scripts/build.mjs (%v)", err)}
	}
	var info uiBuildInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return []string{"the build record can't be read: " + err.Error()}
	}
	var out []string
	if info.Sources != sources {
		out = append(out, fmt.Sprintf("internal/web/ui was built from other sources than ui/ holds now (%.12s, the tree is %.12s): run node ui/scripts/build.mjs and commit the result", info.Sources, sources))
	}
	seen := map[string]bool{}
	filepath.WalkDir(bundle, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(bundle, p)
		rel = filepath.ToSlash(rel)
		if rel == "build-info.json" {
			return nil
		}
		seen[rel] = true
		b, _ := os.ReadFile(p)
		sum := sha256.Sum256(b)
		switch rec, ok := info.Files[rel]; {
		case !ok:
			out = append(out, "internal/web/ui/"+rel+" is not a file the build made")
		case rec != hex.EncodeToString(sum[:]):
			out = append(out, "internal/web/ui/"+rel+" is not what the build made: it was changed by hand, or by a line-ending conversion")
		}
		return nil
	})
	for f := range info.Files {
		if !seen[f] {
			out = append(out, "internal/web/ui/"+f+" was built but is missing")
		}
	}
	sort.Strings(out)
	return out
}

func TestUIBundleIsBuiltFromTheSources(t *testing.T) {
	want, inputs, err := uiSourceHash(filepath.Join(root, "ui"))
	if err != nil {
		t.Fatal(err)
	}
	if len(inputs) < 10 {
		t.Fatalf("found %d UI source files: the check is looking at the wrong thing", len(inputs))
	}
	for _, p := range bundleProblems(filepath.Join(root, "internal", "web", "ui"), want) {
		t.Error(p)
	}
}

// The control for the bundle check: a bundle as built passes, and an edited, added or missing file, or another
// source hash, each fails it.
func TestUIBundleCheckCanFail(t *testing.T) {
	make := func() string {
		dir := t.TempDir()
		os.MkdirAll(filepath.Join(dir, "assets"), 0o755)
		files := map[string]string{"index.html": "<p>x</p>", "assets/a.0123abcd.js": "js"}
		rec := map[string]string{}
		for p, body := range files {
			os.WriteFile(filepath.Join(dir, filepath.FromSlash(p)), []byte(body), 0o644)
			sum := sha256.Sum256([]byte(body))
			rec[p] = hex.EncodeToString(sum[:])
		}
		data, _ := json.Marshal(uiBuildInfo{Sources: "abc", Files: rec})
		os.WriteFile(filepath.Join(dir, "build-info.json"), data, 0o644)
		return dir
	}
	if p := bundleProblems(make(), "abc"); len(p) != 0 {
		t.Fatalf("a bundle as built: %v", p)
	}
	for name, c := range map[string]struct {
		change  func(dir string)
		sources string
		want    string
	}{
		"edited":        {func(d string) { os.WriteFile(filepath.Join(d, "index.html"), []byte("<p>y</p>"), 0o644) }, "abc", "changed by hand"},
		"added":         {func(d string) { os.WriteFile(filepath.Join(d, "extra.js"), []byte("x"), 0o644) }, "abc", "not a file the build made"},
		"missing":       {func(d string) { os.Remove(filepath.Join(d, "assets", "a.0123abcd.js")) }, "abc", "missing"},
		"other sources": {func(string) {}, "abd", "other sources"},
		"no record":     {func(d string) { os.Remove(filepath.Join(d, "build-info.json")) }, "abc", "no build record"},
	} {
		dir := make()
		c.change(dir)
		got := strings.Join(bundleProblems(dir, c.sources), "; ")
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// The control: the hash moves with a source's content and with a new source, not with a line-ending conversion
// or with anything under the directories that are not inputs.
func TestUISourceHashCanFail(t *testing.T) {
	dir := t.TempDir()
	write := func(p, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755)
		os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644)
	}
	write("package.json", "{}\n")
	write("src/a.ts", "export const a = 1;\nexport const b = 2;\n")
	h0, _, _ := uiSourceHash(dir)
	write("src/a.ts", "export const a = 1;\r\nexport const b = 2;\r\n")
	if h, _, _ := uiSourceHash(dir); h != h0 {
		t.Error("a line-ending conversion changed the hash")
	}
	for _, p := range []string{"node_modules/x/index.js", "build/dist/index.html", "e2e/tour.mjs", "src/a.test.ts"} {
		write(p, "anything")
		if h, _, _ := uiSourceHash(dir); h != h0 {
			t.Errorf("%s, which is not an input, changed the hash", p)
		}
	}
	write("src/a.ts", "export const a = 2;\nexport const b = 2;\n")
	h1, _, _ := uiSourceHash(dir)
	if h1 == h0 {
		t.Error("a changed source left the hash as it was")
	}
	write("src/new.ts", "x")
	if h, _, _ := uiSourceHash(dir); h == h1 {
		t.Error("a new source left the hash as it was")
	}
	write("src/sub/node_modules/y.ts", "y") // only the top level's node_modules is skipped
	if h, _, _ := uiSourceHash(dir); h == h1 {
		t.Error("a source in a nested directory named node_modules was not counted")
	}
}

var exactVersion = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

// The build is reproducible only from exact versions: every dependency in ui/package.json is pinned, and the
// lockfile holds the same version for each.
func TestUIDependenciesArePinned(t *testing.T) {
	var pkg struct {
		License string            `json:"license"`
		Deps    map[string]string `json:"dependencies"`
		Dev     map[string]string `json:"devDependencies"`
	}
	data, err := os.ReadFile(filepath.Join(root, "ui", "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		t.Fatal(err)
	}
	if !agpl[pkg.License] {
		t.Errorf("ui/package.json declares %q, and the project is AGPL-3.0", pkg.License)
	}
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
	}
	data, err = os.ReadFile(filepath.Join(root, "ui", "package-lock.json"))
	if err != nil {
		t.Fatal("ui/package-lock.json is missing: the build is not reproducible without it")
	}
	json.Unmarshal(data, &lock)
	n := 0
	for _, m := range []map[string]string{pkg.Deps, pkg.Dev} {
		for name, v := range m {
			n++
			if !exactVersion.MatchString(v) {
				t.Errorf("ui/package.json: %s is %q, not an exact version", name, v)
			}
			if got := lock.Packages["node_modules/"+name].Version; got != v {
				t.Errorf("ui/package-lock.json has %s at %q, package.json %q", name, got, v)
			}
		}
	}
	if n < 5 {
		t.Errorf("found %d dependencies: the check is looking at the wrong thing", n)
	}
	if exactVersion.MatchString("^1.2.3") || !exactVersion.MatchString("1.2.3") {
		t.Error("the exact-version pattern is wrong")
	}
}
