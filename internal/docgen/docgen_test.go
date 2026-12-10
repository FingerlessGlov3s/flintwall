package docgen

import (
	"flintwall.org/flintwall/internal/cli"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// Written apart from the generator's own pattern, so a gap in one is caught by the other: decision,
// review, test and question ids. E- and W- codes are product codes and stay.
var idRE = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])((?:[ADNS]-[0-9]+|R[0-9]{2}-[0-9]+|T-[A-Z0-9]+(?:-[A-Z0-9]+)*-[0-9]+|[A-Z]{2,}(?:-[A-Z]+)*-[0-9]+))\b`)

var notIDs = map[string]bool{"SHA-1": true, "SHA-256": true, "SHA-384": true, "SHA-512": true, "UTF-8": true, "AES-128": true, "AES-256": true, "RSA-2048": true, "RSA-4096": true, "ISO-8601": true, "SHA-224": true, "AES-192": true, "ULA-5": true}

func idsIn(s string) []string {
	var out []string
	for _, m := range idRE.FindAllStringSubmatch(s, -1) {
		if notIDs[m[1]] || strings.HasPrefix(m[1], "E-") || strings.HasPrefix(m[1], "W-") {
			continue
		}
		out = append(out, m[1])
	}
	return out
}

func generate(t *testing.T) (*schema.Registry, map[string]string) {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	codes, err := LoadCodes("../../docs/spec/settings")
	if err != nil {
		t.Fatal(err)
	}
	files, err := Generate(reg, codes)
	if err != nil {
		t.Fatal(err)
	}
	return reg, files
}

func TestEveryObjectHasAPage(t *testing.T) {
	reg, files := generate(t)
	n := 0
	for _, m := range reg.Meta() {
		n++
		page, ok := files[PagePath(m.Path)]
		if !ok {
			t.Errorf("%s has no page", m.Path)
			continue
		}
		if !strings.Contains(page, "`"+m.Path+"`") {
			t.Errorf("%s: the page doesn't name the path", m.Path)
		}
	}
	if n < 100 {
		t.Fatalf("only %d objects: the registry is not the product's", n)
	}
	// Positive control for the check above: a path that isn't an object has no page.
	if _, ok := files[PagePath("/no/such/object")]; ok {
		t.Error("a page for an object that doesn't exist")
	}
	if _, ok := files[ObjectsDir+"/_index.md"]; !ok {
		t.Error("no index page")
	}
	if _, ok := files[RESTDir+"/_index.md"]; !ok {
		t.Error("no REST page")
	}
}

func TestEveryFieldStatusAndActionIsOnItsPage(t *testing.T) {
	reg, files := generate(t)
	fields := 0
	for _, m := range reg.Meta() {
		page := files[PagePath(m.Path)]
		check := func(kind string, f schema.FieldMeta) {
			fields++
			if !strings.Contains(page, "| `"+f.Name+"` |") && !strings.Contains(page, "### `"+f.Name+"`") {
				t.Errorf("%s: %s %q is not on the page", m.Path, kind, f.Name)
			}
			if h := cell(f.Help); h != "" && !strings.Contains(page, h) {
				t.Errorf("%s: help of %q is not on the page: %q", m.Path, f.Name, f.Help)
			}
		}
		for _, f := range m.Fields {
			check("field", f)
		}
		for _, s := range m.Status {
			if !strings.Contains(page, "| `"+s.Name+"` |") || (cell(s.Help) != "" && !strings.Contains(page, cell(s.Help))) {
				t.Errorf("%s: status %q or its help is not on the page", m.Path, s.Name)
			}
		}
		for _, a := range m.Actions {
			if !strings.Contains(page, "### `"+a.Name+"`") || (a.Help != "" && !strings.Contains(page, prose(strings.TrimSpace(a.Help)))) {
				t.Errorf("%s: action %q or its help is not on the page", m.Path, a.Name)
			}
			for _, f := range a.Args {
				check("argument", f)
			}
		}
	}
	if fields < 1000 {
		t.Fatalf("only %d fields checked", fields)
	}
}

func TestDefaultsRangesAndImpactAreShown(t *testing.T) {
	reg, files := generate(t)
	m := findMeta(t, reg, "/ip/dns")
	page := files[PagePath("/ip/dns")]
	for _, f := range m.Fields {
		if f.Default == nil {
			continue
		}
		if !strings.Contains(page, "`"+defaultText(*f.Default)+"`") {
			t.Errorf("default of %q missing", f.Name)
		}
	}
	// A value read straight off the schema, not from the generator: dnssec is on by default and a
	// restart (the module list is read only at start), and prefetch is off by default and live.
	if !strings.Contains(page, "| `dnssec` | yes or no | `true` | restart |") {
		t.Error("the dnssec row is not as the schema says")
	}
	if !strings.Contains(page, "| `prefetch` | yes or no | `false` | live |") {
		t.Error("the prefetch row is not as the schema says")
	}
	// And one that is not live, so the impact column can't be a constant.
	if !strings.Contains(page, "| `disabled` | yes or no | `false` | restart |") {
		t.Error("the disabled row is not as the schema says")
	}
	if strings.Contains(page, "| `dnssec` | yes or no | `false` |") {
		t.Error("control: a wrong default must not appear")
	}
}

func findMeta(t *testing.T, reg *schema.Registry, path string) schema.ObjectMeta {
	t.Helper()
	for _, m := range reg.Meta() {
		if m.Path == path {
			return m
		}
	}
	t.Fatalf("no object %s", path)
	return schema.ObjectMeta{}
}

// Every directory of the reference has its own page, so the site's section tree follows the object
// paths, and the sidebar groups /firewall, /routing/bgp and the rest.
func TestEveryPathLevelHasAPage(t *testing.T) {
	_, files := generate(t)
	for name := range files {
		if !strings.HasPrefix(name, ObjectsDir+"/") {
			continue
		}
		for d := filepath.ToSlash(filepath.Dir(name)); d != ObjectsDir && d != "."; d = filepath.ToSlash(filepath.Dir(d)) {
			if _, ok := files[d+"/_index.md"]; !ok {
				t.Errorf("%s has no page, above %s", d, name)
			}
		}
	}
	// Positive control: the groups exist, and an object is not turned into one.
	g, ok := files[PagePath("/firewall")]
	if !ok || !strings.Contains(g, "group: true") {
		t.Error("no group page for /firewall")
	}
	if p := files[PagePath("/firewall/nat")]; strings.Contains(p, "group: true") {
		t.Error("an object page marked as a group")
	}
}

func TestNoInternalIDInAnyPage(t *testing.T) {
	_, files := generate(t)
	for name, page := range files {
		if ids := idsIn(page); len(ids) > 0 {
			t.Errorf("%s holds internal ids %v", name, ids)
		}
	}
	// Positive control: the detector sees an id, and leaves a product code alone.
	if len(idsIn("see A-1367 and T-HA-4")) != 2 || len(idsIn("E-FW-01 W-HA-9")) != 0 {
		t.Error("the id detector is wrong")
	}
}

func TestOutputIsStable(t *testing.T) {
	_, a := generate(t)
	_, b := generate(t)
	if len(a) != len(b) {
		t.Fatalf("%d pages, then %d", len(a), len(b))
	}
	for k, v := range a {
		if b[k] != v {
			t.Errorf("%s differs between runs", k)
		}
	}
	for k, v := range a {
		if strings.Contains(v, "\r") {
			t.Errorf("%s has a carriage return", k)
		}
	}
}

func TestCodesComeFromTheCatalogue(t *testing.T) {
	_, files := generate(t)
	zone := files[PagePath("/firewall/zone")]
	if !strings.Contains(zone, "| `E-FW-01` | Interface") || !strings.Contains(zone, "`W-FW-01`") {
		t.Errorf("the zone page lacks its codes:\n%s", zone)
	}
	// A near-miss: a code of another area is not on it.
	if strings.Contains(zone, "E-HA-") {
		t.Error("a code of another area on the zone page")
	}
}

func TestLoadCodesTakesMessagesNotProse(t *testing.T) {
	dir := t.TempDir()
	md := "## /x/y\n\n### Validation\n" +
		"- **E-X-1:** a rule, from A-12. `Fix {it}.`\n" +
		"- **E-X-2:** a rule that names A-99 and has no message.\n" +
		"- **W-X-1:** a plain rule with no message.\n" +
		"- **W-X-2:** `field=yes` with no zone. It needs `force`.\n" +
		"- **E-X-4:** `scope` goes past the group. `the rule {rule} goes past the group`\n" +
		"\n## /other\n\n### Settings\n- **E-X-3:** not under validation. `no`\n"
	if err := os.WriteFile(filepath.Join(dir, "a.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := LoadCodes(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := got["/x/y"]
	if len(c) != 5 || c[0].Message != "Fix {it}." || c[1].Message != "" || c[2].Message != "A plain rule with no message." ||
		c[3].Message != "`field=yes` with no zone. It needs `force`." || c[4].Message != "the rule {rule} goes past the group" {
		t.Errorf("codes: %+v", c)
	}
	if len(got["/other"]) != 0 {
		t.Error("a code outside Validation was taken")
	}
}

func TestWriteAndDiff(t *testing.T) {
	_, files := generate(t)
	dir := t.TempDir()
	if err := Write(dir, files); err != nil {
		t.Fatal(err)
	}
	if d, err := Diff(dir, files); err != nil || len(d) != 0 {
		t.Fatalf("fresh output differs: %v %v", d, err)
	}
	// Each kind of drift is seen.
	page := filepath.Join(dir, filepath.FromSlash(PagePath("/ip/dns")))
	if err := os.WriteFile(page, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(dir, filepath.FromSlash(ObjectsDir), "gone", "_index.md")
	if err := os.MkdirAll(filepath.Dir(extra), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extra, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, filepath.FromSlash(PagePath("/ip/dhcp-client")))); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	d, _ := Diff(dir, files)
	joined := strings.Join(d, "\n")
	for _, want := range []string{"differs: " + PagePath("/ip/dns"), "extra: " + ObjectsDir + "/gone/_index.md"} {
		if !strings.Contains(joined, want) {
			t.Errorf("diff lacks %q:\n%s", want, joined)
		}
	}
	// Write puts it right again, and removes the stale page.
	if err := Write(dir, files); err != nil {
		t.Fatal(err)
	}
	if d, _ := Diff(dir, files); len(d) != 0 {
		t.Errorf("still differs: %v", d)
	}
}

// rawHTML finds what a Markdown renderer would take for raw HTML and leave out of the page: an
// unescaped angle bracket that opens a tag, outside a code span.
func rawHTML(page string) []string {
	noCode := regexp.MustCompile("`[^`\n]*`").ReplaceAllString(page, "")
	return regexp.MustCompile(`(^|[^\\])<[A-Za-z/!][^ \n]*`).FindAllString(noCode, -1)
}

// Help text says things like port-map=<name>. Written as it is, the site's renderer drops <name>
// from the page without a word (the first real site build found 36 such pages), so the generator
// escapes it.
func TestNoPageLosesTextAsRawHTML(t *testing.T) {
	_, files := generate(t)
	for name, page := range files {
		if got := rawHTML(page); len(got) > 0 {
			t.Errorf("%s: a renderer would drop %q", name, got)
		}
	}
	// The detector can see one, and the escape is what hides it.
	if len(rawHTML("use port-map=<name> here")) != 1 || len(rawHTML(prose("use port-map=<name> here"))) != 0 {
		t.Error("the raw HTML detector or the escape does not work")
	}
	if len(rawHTML("a `<name>` in code")) != 0 {
		t.Error("a code span is not raw HTML")
	}
}

// DOCS-CLI-1: the command line has a reference page made from the table the CLI's help reads, with
// every command of both kinds on it. A command nobody has is not.
func TestCLIPageListsEveryCommand(t *testing.T) {
	_, files := generate(t)
	page := files[CLIDir+"/_index.md"]
	for _, c := range cli.CommandTable() {
		if !strings.Contains(page, "| `"+c.Name+"` |") {
			t.Errorf("the page lacks %s", c.Name)
		}
	}
	if strings.Contains(page, "`no-such-command`") {
		t.Error("a command nobody has is on the page")
	}
	if !strings.Contains(page, "ordered collections") {
		t.Errorf("move's scope is not said:\n%s", page)
	}
}
