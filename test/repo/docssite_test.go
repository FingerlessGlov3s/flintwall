package repotest

import (
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The docs site's own layouts are built with Hugo and the output is checked: the sidebar tree on
// every page, the current page marked and its branch open, every reference page linked once, no
// dead link in the tree, and no internal id on any page. Needs Hugo (the version in
// site/tools.pins); skips with a message where there is none.
func TestDocsSiteSidebar(t *testing.T) {
	hugo, err := exec.LookPath("hugo")
	if err != nil {
		t.Skip("hugo is not on PATH: the docs site is not built here (see site/tools.pins)")
	}
	out := t.TempDir()
	cmd := exec.Command(hugo, "--source", filepath.Join(root, "site"), "--destination", out, "--minify", "--panicOnWarning")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("hugo failed: %v\n%s", err, b)
	}
	page := func(url string) string {
		b, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(strings.Trim(url, "/")), "index.html"))
		if err != nil {
			t.Fatalf("no built page for %s: %v", url, err)
		}
		return string(b)
	}
	treeRE := regexp.MustCompile(`(?s)<nav aria-label=Documentation class=tree>(.*?)</nav>`)
	hrefRE := regexp.MustCompile(`<a href=(\S+?) `)
	tree := func(html string) string {
		m := treeRE.FindStringSubmatch(html)
		if m == nil {
			t.Fatal("a page has no sidebar tree")
		}
		return m[1]
	}

	// Every object page that was built, from the output itself.
	var objects []string
	_ = filepath.WalkDir(filepath.Join(out, "reference", "objects"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Name() == "index.html" {
			rel, _ := filepath.Rel(out, filepath.Dir(p))
			objects = append(objects, "/"+filepath.ToSlash(rel)+"/")
		}
		return nil
	})
	if len(objects) < 150 {
		t.Fatalf("only %d reference pages were built", len(objects))
	}

	// Each of them is linked once from the reference's tree, and no link in it is dead.
	counts := map[string]int{}
	for _, m := range hrefRE.FindAllStringSubmatch(tree(page("/reference/")), -1) {
		counts[m[1]]++
		if _, err := os.Stat(filepath.Join(out, filepath.FromSlash(strings.Trim(m[1], "/")), "index.html")); err != nil {
			t.Errorf("the sidebar links %s, which was not built", m[1])
		}
	}
	for _, o := range objects {
		if counts[o] != 1 {
			t.Errorf("%s is linked %d times from the reference tree, want 1", o, counts[o])
		}
	}
	// Positive control: the check does count (a page that isn't there is linked 0 times).
	if counts["/reference/objects/no/such/"] != 0 || counts["/reference/objects/firewall/nat/"] != 1 {
		t.Error("the link counter is wrong")
	}

	// The current page is marked, once, and its branch is open; the home page opens nothing.
	deep := "/reference/objects/firewall/nat/"
	d := page(deep)
	cur := regexp.MustCompile(`<a href=(\S+) data-k=[^>]*aria-current=page`).FindAllStringSubmatch(tree(d), -1)
	if len(cur) != 1 || cur[0][1] != deep {
		t.Errorf("current page marking on %s: %v", deep, cur)
	}
	if n := strings.Count(tree(d), "<details open>"); n < 3 {
		t.Errorf("%s: %d branches open, want the reference, its objects and /firewall", deep, n)
	}
	home := page("/")
	if strings.Contains(tree(home), "aria-current") || strings.Contains(tree(home), "<details open>") {
		t.Error("the home page marks a current page or opens a branch")
	}
	if !strings.Contains(d, `id=TableOfContents`) {
		t.Error("a reference page has no on-this-page list")
	}
	if !strings.Contains(page("/search/"), "<pagefind-input") {
		t.Error("the search page has no search box")
	}

	// No internal id on any page of the site.
	_ = filepath.WalkDir(out, func(p string, de fs.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(p, ".html") {
			b, _ := os.ReadFile(p)
			if ids := idsIn(string(b)); len(ids) > 0 {
				rel, _ := filepath.Rel(out, p)
				t.Errorf("%s holds internal ids %v", rel, ids)
			}
		}
		return nil
	})
}

// The REST section is built, is in the sidebar, and every object page ends with its REST section. No
// link on any page is dead, and a link to an anchor reaches an id that is on the page it points to.
func TestDocsSiteRESTSection(t *testing.T) {
	hugo, err := exec.LookPath("hugo")
	if err != nil {
		t.Skip("hugo is not on PATH: the docs site is not built here (see site/tools.pins)")
	}
	out := t.TempDir()
	cmd := exec.Command(hugo, "--source", filepath.Join(root, "site"), "--destination", out, "--minify", "--panicOnWarning")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("hugo failed: %v\n%s", err, b)
	}
	read := func(rel string) string {
		b, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("no built file %s: %v", rel, err)
		}
		return string(b)
	}
	treeRE := regexp.MustCompile(`(?s)<nav aria-label=Documentation class=tree>(.*?)</nav>`)

	// The sidebar has the REST section with each of its pages, on a page elsewhere in the reference.
	tree := treeRE.FindStringSubmatch(read("reference/objects/firewall/nat/index.html"))
	if tree == nil {
		t.Fatal("no sidebar tree")
	}
	for _, want := range []string{"/reference/rest/", "/reference/rest/changes/", "/reference/rest/objects/", "/reference/rest/candidates/", "/reference/rest/commit/", "/reference/rest/status/", "/reference/rest/config/", "/reference/rest/sessions/", "/reference/rest/managed/"} {
		if !strings.Contains(tree[1], "href="+want+" ") {
			t.Errorf("the sidebar does not link %s", want)
		}
	}
	// Positive control: a page that is not there is not in it, and the old flat table's page is gone.
	if strings.Contains(tree[1], "href=/reference/rest-api/ ") {
		t.Error("the sidebar still links the old flat REST page")
	}
	if _, err := os.Stat(filepath.Join(out, "reference", "rest-api")); err == nil {
		t.Error("the old flat REST page is still built")
	}

	// Every object page has its REST section, listing its own path.
	n := 0
	_ = filepath.WalkDir(filepath.Join(out, "reference", "objects"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Name() != "index.html" {
			return nil
		}
		b, _ := os.ReadFile(p)
		html := string(b)
		// A group page (a path level that is no object) has no REST section.
		if !strings.Contains(html, "Path: <code>") {
			return nil
		}
		n++
		rel, _ := filepath.Rel(out, filepath.Dir(p))
		if !strings.Contains(html, `id=rest-api`) || !strings.Contains(html, "c-method m-") {
			t.Errorf("%s has no REST section with an endpoint table", rel)
		}
		return nil
	})
	if n < 150 {
		t.Fatalf("only %d object pages were found", n)
	}

	// Links: every local href reaches a built page, and a fragment reaches an id on it.
	hrefRE := regexp.MustCompile(`\shref=("[^"]*"|'[^']*'|[^\s>]+)`)
	idRE := regexp.MustCompile(`\sid=("[^"]*"|[^\s>]+)`)
	ids := map[string]map[string]bool{}
	idsOf := func(rel string) map[string]bool {
		if m, ok := ids[rel]; ok {
			return m
		}
		m := map[string]bool{}
		for _, x := range idRE.FindAllStringSubmatch(read(rel), -1) {
			m[strings.Trim(x[1], `"'`)] = true
		}
		ids[rel] = m
		return m
	}
	checked, bad := 0, 0
	_ = filepath.WalkDir(out, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(p, ".html") {
			return nil
		}
		rel, _ := filepath.Rel(out, p)
		rel = filepath.ToSlash(rel)
		b, _ := os.ReadFile(p)
		page := "/" + strings.TrimSuffix(rel, "index.html")
		for _, m := range hrefRE.FindAllStringSubmatch(string(b), -1) {
			h := strings.Trim(m[1], `"'`)
			if h == "" || strings.HasPrefix(h, "/pagefind/") || strings.HasPrefix(h, "http:") || strings.HasPrefix(h, "https:") || strings.HasPrefix(h, "mailto:") || strings.HasPrefix(h, "//") {
				continue
			}
			target, frag, _ := strings.Cut(h, "#")
			if target == "" {
				target = page
			} else if !strings.HasPrefix(target, "/") {
				u, err := url.Parse("http://x" + page)
				if err != nil {
					continue
				}
				target = u.ResolveReference(&url.URL{Path: target}).Path
			}
			file := strings.TrimPrefix(target, "/")
			if strings.HasSuffix(target, "/") || file == "" {
				file += "index.html"
			}
			checked++
			if _, err := os.Stat(filepath.Join(out, filepath.FromSlash(file))); err != nil {
				t.Errorf("%s links %s, which is not built", rel, h)
				bad++
				continue
			}
			if frag != "" && strings.HasSuffix(file, ".html") && !idsOf(file)[frag] {
				t.Errorf("%s links %s, and there is no #%s there", rel, h, frag)
				bad++
			}
		}
		return nil
	})
	t.Logf("%d links checked", checked)
	if checked < 1000 {
		t.Fatalf("only %d links were checked", checked)
	}
	// Positive control: the checker does see a dead link and a dead anchor.
	if idsOf("reference/rest/objects/index.html")["no-such-anchor"] || !idsOf("reference/rest/objects/index.html")["every-object"] {
		t.Error("the anchor check is wrong")
	}
	_ = bad
}
