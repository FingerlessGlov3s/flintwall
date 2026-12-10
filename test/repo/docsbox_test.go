package repotest

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/all"
)

// The docs site as the box serves it (A-4373): built under /docs/<version>/, held to the box's own policy, and every
// help link the web interface makes (docs.ts: /docs/<version>/reference/objects<path>/#<field>) reaching a page and an
// anchor that exist. Needs Hugo (the version in site/tools.pins); skips with a message where there is none.

const docsTestBase = "/docs/9.9.9/"

func buildDocsSite(t *testing.T) string {
	t.Helper()
	hugo, err := exec.LookPath("hugo")
	if err != nil {
		t.Skip("hugo is not on PATH: the docs site is not built here (see site/tools.pins)")
	}
	out := t.TempDir()
	cmd := exec.Command(hugo, "--source", filepath.Join(root, "site"), "--destination", out, "--baseURL", docsTestBase, "--minify", "--panicOnWarning")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("hugo failed: %v\n%s", err, b)
	}
	return out
}

var (
	reTag      = regexp.MustCompile(`(?is)<([a-z][a-z0-9]*)\b([^>]*)>`)
	reAttr     = regexp.MustCompile(`(?is)\s([a-z][a-z0-9:-]*)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	reInlineSt = regexp.MustCompile(`(?is)<style\b`)
)

// cspViolations lists what a page holds that the box's policy (default-src 'self', no inline script or style) would
// refuse or that would reach another host: an inline script, a style element or attribute, an event handler, a
// javascript: address, a load from another host, and a form that posts away.
func cspViolations(html string) []string {
	var out []string
	if reInlineSt.MatchString(html) {
		out = append(out, "a style element")
	}
	for _, m := range reTag.FindAllStringSubmatch(html, -1) {
		tag, attrs := strings.ToLower(m[1]), m[2]
		has := map[string]string{}
		for _, a := range reAttr.FindAllStringSubmatch(" "+attrs, -1) {
			has[strings.ToLower(a[1])] = strings.Trim(a[2], `"'`)
		}
		if tag == "script" {
			if has["src"] == "" {
				out = append(out, "an inline script")
			}
		}
		for k, v := range has {
			if strings.HasPrefix(k, "on") {
				out = append(out, "an event handler "+k)
			}
			if k == "style" {
				out = append(out, "a style attribute")
			}
			lv := strings.ToLower(strings.TrimSpace(v))
			if (k == "src" || k == "href" || k == "action" || k == "srcset" || k == "data") && (strings.HasPrefix(lv, "javascript:") || strings.HasPrefix(lv, "data:")) {
				out = append(out, "a "+lv[:strings.Index(lv, ":")]+": address")
			}
			// Anything loaded must be on this host. A link a reader follows (an a element) may leave it.
			if (k == "src" || (k == "href" && tag == "link") || k == "action" || k == "data") && (strings.HasPrefix(lv, "http:") || strings.HasPrefix(lv, "https:") || strings.HasPrefix(lv, "//")) {
				out = append(out, "a "+tag+" that loads from another host: "+v)
			}
		}
	}
	if regexp.MustCompile(`(?i)(?:@import|url\(\s*["']?https?:)`).MatchString(html) {
		out = append(out, "a style that loads from another host")
	}
	return out
}

func TestDocsPolicyGateCatches(t *testing.T) {
	// The control first: a page the policy accepts.
	ok := `<!doctype html><html><head><meta charset=utf-8><link rel=stylesheet href=/docs/9.9.9/style.css><script src=/docs/9.9.9/site.js defer></script></head><body><a href=https://example.net/>out</a><a href=#x>x</a></body></html>`
	if v := cspViolations(ok); len(v) != 0 {
		t.Fatalf("the gate refuses a good page: %v", v)
	}
	for name, bad := range map[string]string{
		"an inline script":      `<script>x()</script>`,
		"a style element":       `<style>a{}</style>`,
		"a style attribute":     `<p style="color:red">x</p>`,
		"an event handler":      `<button onclick="x()">b</button>`,
		"a javascript: address": `<a href="javascript:x()">b</a>`,
		"another host":          `<script src="https://cdn.example.net/x.js"></script>`,
		"a stylesheet":          `<link rel=stylesheet href=https://cdn.example.net/x.css>`,
		"an image":              `<img src=//cdn.example.net/x.png>`,
		"a data: address":       `<img src="data:image/png;base64,AAAA">`,
		"an import":             `<p>x</p><b>@import url(x)</b>`,
	} {
		if len(cspViolations(bad)) == 0 {
			t.Errorf("the gate misses %s", name)
		}
	}
}

func TestDocsSiteHoldsTheBoxsPolicy(t *testing.T) {
	out := buildDocsSite(t)
	n := 0
	reLocal := regexp.MustCompile(`(?is)\s(?:href|src|action)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	_ = filepath.WalkDir(out, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(p, ".html") {
			return nil
		}
		n++
		rel, _ := filepath.Rel(out, p)
		rel = filepath.ToSlash(rel)
		b, _ := os.ReadFile(p)
		html := string(b)
		if v := cspViolations(html); len(v) > 0 {
			t.Errorf("%s: %v", rel, v)
		}
		// No address from the root of the host: the box serves the site under /docs/<version>/, and a link that
		// ignores that base is a dead link there.
		for _, m := range reLocal.FindAllStringSubmatch(html, -1) {
			h := strings.Trim(m[1], `"'`)
			if strings.HasPrefix(h, "/") && !strings.HasPrefix(h, "//") && !strings.HasPrefix(h, docsTestBase) {
				t.Errorf("%s holds %q, which is not under %s", rel, h, docsTestBase)
			}
		}
		return nil
	})
	if n < 200 {
		t.Fatalf("only %d pages were built", n)
	}
	// The sidebar tree is drawn under the base too (a menu entry found by its address instead of its page was empty
	// there): every object page is in it, once, and the current page is marked.
	b, _ := os.ReadFile(filepath.Join(out, "reference", "objects", "firewall", "nat", "index.html"))
	tree := regexp.MustCompile(`(?s)<nav aria-label=Documentation class=tree>(.*?)</nav>`).FindStringSubmatch(string(b))
	if tree == nil || strings.Count(tree[1], "<a href="+docsTestBase+"reference/objects/") < 150 || strings.Count(tree[1], "aria-current=page") != 1 {
		t.Errorf("the sidebar tree under %s is empty or not marked", docsTestBase)
	}
	if !strings.Contains(string(b), "<a href="+docsTestBase+"install/>") {
		t.Errorf("the section links in the header are not under %s", docsTestBase)
	}
}

// Every address under the base reaches a built file, and a fragment reaches an id on its page.
func TestDocsSiteLinksResolveUnderTheBase(t *testing.T) {
	out := buildDocsSite(t)
	reHref := regexp.MustCompile(`(?is)\s(?:href|src)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	reID := regexp.MustCompile(`(?is)\sid\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	idsOf := map[string]map[string]bool{}
	ids := func(rel string) map[string]bool {
		if m, ok := idsOf[rel]; ok {
			return m
		}
		b, _ := os.ReadFile(filepath.Join(out, filepath.FromSlash(rel)))
		m := map[string]bool{}
		for _, x := range reID.FindAllStringSubmatch(string(b), -1) {
			m[strings.Trim(x[1], `"'`)] = true
		}
		idsOf[rel] = m
		return m
	}
	checked := 0
	_ = filepath.WalkDir(out, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(p, ".html") {
			return nil
		}
		b, _ := os.ReadFile(p)
		for _, m := range reHref.FindAllStringSubmatch(string(b), -1) {
			h := strings.Trim(m[1], `"'`)
			if !strings.HasPrefix(h, docsTestBase) {
				continue
			}
			target, frag, _ := strings.Cut(strings.TrimPrefix(h, docsTestBase), "#")
			target, _, _ = strings.Cut(target, "?")
			// The search index is made by the indexer after the build, so its own files are not here.
			if strings.HasPrefix(target, "pagefind/") {
				continue
			}
			file := target
			if file == "" || strings.HasSuffix(file, "/") {
				file += "index.html"
			}
			checked++
			if _, err := os.Stat(filepath.Join(out, filepath.FromSlash(file))); err != nil {
				rel, _ := filepath.Rel(out, p)
				t.Errorf("%s links %s, which is not built", filepath.ToSlash(rel), h)
				continue
			}
			if frag != "" && !ids(file)[frag] {
				rel, _ := filepath.Rel(out, p)
				t.Errorf("%s links %s, and %s has no id %q", filepath.ToSlash(rel), h, file, frag)
			}
		}
		return nil
	})
	if checked < 2000 {
		t.Errorf("only %d links under the base were checked", checked)
	}
}

// The interface's help links (ui/src/docs/docs.ts) made from the schema: every object has a page, every field of it an
// anchor, and no page has an id twice (a repeated id sends a link to the first one, which may be another field).
func TestDocsSiteHasEverySchemaLink(t *testing.T) {
	out := buildDocsSite(t)
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	reID := regexp.MustCompile(`(?is)\sid\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	pageIDs := func(objPath string) (map[string]int, bool) {
		b, err := os.ReadFile(filepath.Join(out, "reference", "objects", filepath.FromSlash(strings.TrimPrefix(objPath, "/")), "index.html"))
		if err != nil {
			return nil, false
		}
		m := map[string]int{}
		for _, x := range reID.FindAllStringSubmatch(string(b), -1) {
			m[strings.Trim(x[1], `"'`)]++
		}
		return m, true
	}
	// Controls: a made-up object has no page, and a made-up field no anchor, so the checks below can fail.
	if _, ok := pageIDs("/no/such/object"); ok {
		t.Fatal("a page for an object that does not exist")
	}
	if m, ok := pageIDs("/firewall/nat"); !ok || m["action"] != 1 || m["no-such-field"] != 0 {
		t.Fatalf("the NAT page: %v %v", ok, m["action"])
	}
	objects, fields := 0, 0
	for _, m := range reg.Meta() {
		ids, ok := pageIDs(m.Path)
		if !ok {
			t.Errorf("%s has no page in the site", m.Path)
			continue
		}
		objects++
		// The link the interface makes for a field is /docs/<version>/reference/objects<path>/#<field>.
		for _, f := range m.Fields {
			fields++
			if ids[f.Name] != 1 {
				t.Errorf("%s: the field %q has %d anchors, want 1", m.Path, f.Name, ids[f.Name])
			}
		}
		for id, n := range ids {
			if n > 1 && id != "fw-mark" {
				t.Errorf("%s: the id %q is on the page %d times", m.Path, id, n)
			}
		}
	}
	if objects < 150 || fields < 1000 {
		t.Errorf("only %d objects and %d fields were checked", objects, fields)
	}
}
