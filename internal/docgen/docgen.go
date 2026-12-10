// Package docgen writes the user docs' reference section from the schema registry, so the
// reference can't drift from the product. Its output is deterministic: stable order, no times,
// no machine-specific text. The reference is committed, and a test fails when the committed
// pages differ from what Generate returns now.
package docgen

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// Code is one error or warning code of an object, as the settings catalogue lists it.
type Code struct {
	Code    string // E-FW-01 or W-FW-01
	Message string // the text the operator sees, with {placeholders}. May be empty
}

// ObjectsDir is where the object pages live, relative to the site's content directory. Every
// file under it is generated, and Write replaces the whole directory.
const ObjectsDir = "reference/objects"

// generatedDirs are the directories the generator owns whole.
var generatedDirs = []string{ObjectsDir, RESTDir, CLIDir, CodesDir, MCPDir}

var (
	codeLine = regexp.MustCompile("^- \\*\\*([EW]-[A-Z0-9]+-[0-9]+):\\*\\*(.*)$")
	message  = regexp.MustCompile("`([^`]+)`")
	heading  = regexp.MustCompile(`^## (/[a-z0-9/-]*)$`)
	// internalID matches the forms of internal ids a reader must never see: decision, review, test
	// and question ids. E- and W- codes are product codes and stay.
	internalID = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])(?:[ADNS]-[0-9]+|R[0-9]{2}-[0-9]+|T-[A-Z0-9]+(?:-[A-Z0-9]+)*-[0-9]+|[A-Z]{2,}(?:-[A-Z]+)*-[0-9]+)\b`)
)

// LoadCodes reads the error and warning codes of each object from the settings catalogue in dir:
// the bullets under "### Validation" of each "## /path" section. Only the code and its message
// are taken. The rule text is prose for the spec and can name internal ids, so it is used only
// when a code has no message and the text has no id.
func LoadCodes(dir string) (map[string][]Code, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.md"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	out := map[string][]Code{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		path, inValidation := "", false
		for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
			switch {
			case strings.HasPrefix(l, "## "):
				path, inValidation = "", false
				if m := heading.FindStringSubmatch(l); m != nil {
					path = m[1]
				}
			case strings.HasPrefix(l, "### "):
				inValidation = strings.TrimSpace(l) == "### Validation"
			case path != "" && inValidation:
				m := codeLine.FindStringSubmatch(l)
				if m == nil {
					continue
				}
				c := Code{Code: m[1], Message: codeMessage(m[2])}
				out[path] = append(out[path], c)
			}
		}
	}
	return out, nil
}

// trailingSpan is the message: a backtick span that ends a bullet, after the rule's last sentence (a span that
// ends a sentence of the rule, such as "so this needs `force`.", is not one).
var trailingSpan = regexp.MustCompile("(?:^|[.:]\\s+)`([^`]+)`\\.?\\s*$")

// sentenceEnd splits prose into sentences at a full stop followed by a space.
var sentenceEnd = regexp.MustCompile(`\.\s+`)

// codeMessage is what a bullet says to the reader. The catalogue's form is the rule, then the message
// the operator sees in backticks at the end. A bullet that has no such message is shown as its rule,
// without the sentences that name an internal id: the rule's own words are the best account of when the
// code fires, and a field name alone (a backtick span at the start of the rule) says nothing.
func codeMessage(text string) string {
	text = strings.TrimSpace(text)
	if m := trailingSpan.FindStringSubmatch(text); m != nil {
		return plainLinks(m[1])
	}
	var keep []string
	for _, sent := range sentenceEnd.Split(strings.TrimSpace(strings.TrimRight(text, " ")), -1) {
		sent = strings.TrimSpace(sent)
		if sent == "" || internalID.MatchString(sent) {
			continue
		}
		keep = append(keep, strings.TrimRight(sent, "."))
	}
	if len(keep) == 0 {
		return ""
	}
	out := strings.Join(keep, ". ") + "."
	if r := []rune(out); r[0] >= 'a' && r[0] <= 'z' {
		out = strings.ToUpper(string(r[0])) + string(r[1:])
	}
	return plainLinks(out)
}

// Generate returns every generated page: path under the content directory, to contents.
func Generate(reg *schema.Registry, codes map[string][]Code) (map[string]string, error) {
	metas := reg.Meta()
	sort.Slice(metas, func(i, j int) bool { return metas[i].Path < metas[j].Path })
	out := map[string]string{}
	for _, m := range metas {
		out[PagePath(m.Path)] = objectPage(reg, m, codes[m.Path])
	}
	out[ObjectsDir+"/_index.md"] = indexPage(metas)
	// A path level that is not an object itself (/firewall, /routing/bgp) gets a page that lists
	// what is under it, so the site has a group to hang the sidebar tree on.
	have := map[string]bool{}
	for _, m := range metas {
		have[m.Path] = true
	}
	for _, m := range metas {
		for i := 1; i < len(m.Path); i++ {
			if m.Path[i] != '/' {
				continue
			}
			g := m.Path[:i]
			if !have[g] {
				have[g] = true
				out[PagePath(g)] = groupPage(g)
			}
		}
	}
	for k, v := range cliFiles() {
		out[k] = v
	}
	for k, v := range restFiles(reg) {
		out[k] = v
	}
	for k, v := range codesFiles() {
		out[k] = v
	}
	for k, v := range mcpFiles(reg) {
		out[k] = v
	}
	return out, nil
}

// PagePath is the page of an object path, under the content directory. The web UI links here.
func PagePath(objectPath string) string {
	return ObjectsDir + objectPath + "/_index.md"
}

// URL is where the page of an object path is served, relative to the site's root.
func URL(objectPath string) string { return "/" + ObjectsDir + objectPath + "/" }

// Write replaces the generated files under content with files.
func Write(content string, files map[string]string) error {
	for _, d := range generatedDirs {
		if err := os.RemoveAll(filepath.Join(content, filepath.FromSlash(d))); err != nil {
			return err
		}
	}
	for _, name := range sortedKeys(files) {
		p := filepath.Join(content, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(files[name]), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// Diff compares files with what is on disk under content and returns one line per difference.
// Only the generated places are looked at: the objects directory and the REST section.
func Diff(content string, files map[string]string) ([]string, error) {
	var out []string
	for _, name := range sortedKeys(files) {
		b, err := os.ReadFile(filepath.Join(content, filepath.FromSlash(name)))
		switch {
		case os.IsNotExist(err):
			out = append(out, "missing: "+name)
		case err != nil:
			return nil, err
		case strings.ReplaceAll(string(b), "\r\n", "\n") != files[name]:
			out = append(out, "differs: "+name)
		}
	}
	for _, dir := range generatedDirs {
		root := filepath.Join(content, filepath.FromSlash(dir))
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			if d.IsDir() {
				return nil
			}
			rel, _ := filepath.Rel(content, p)
			rel = filepath.ToSlash(rel)
			if _, ok := files[rel]; !ok {
				out = append(out, "extra: "+rel)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func sortedKeys(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for n := range m {
		k = append(k, n)
	}
	sort.Strings(k)
	return k
}

// jsonStr writes s as a YAML double-quoted scalar, which a JSON string is.
func jsonStr(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// prose makes help text safe as Markdown prose. Help says things like port-map=<name>, and a
// Markdown renderer takes <name> for raw HTML and leaves it out of the page, so the angle bracket
// is escaped. Code spans do not need it and do not get it.
func prose(s string) string {
	return strings.ReplaceAll(s, "<", `\<`)
}

// cell makes text safe inside a table cell.
func cell(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	return prose(s)
}

func code(s string) string {
	if s == "" {
		return ""
	}
	return "`" + strings.ReplaceAll(strings.Join(strings.Fields(s), " "), "|", `\|`) + "`"
}

func indexPage(metas []schema.ObjectMeta) string {
	var b strings.Builder
	b.WriteString("---\ntitle: \"Settings reference\"\ndescription: \"Every object Flintwall can configure, with its fields, types, defaults and codes.\"\ngenerated: true\nhidechildren: true\n---\n\n")
	b.WriteString("This reference is generated from the schema the product itself runs on, so it always matches the version it was built for. Each page is one object, named by its path in the CLI and the REST API.\n\n")
	b.WriteString("| Path | What it is |\n|---|---|\n")
	for _, m := range metas {
		fmt.Fprintf(&b, "| [`%s`](%s) | %s |\n", m.Path, "."+m.Path+"/", cell(firstSentence(m.Help)))
	}
	return b.String()
}

// groupPage is the page of a path level that no object sits on. The site lists its children.
func groupPage(path string) string {
	return fmt.Sprintf("---\ntitle: %s\ndescription: %s\ngenerated: true\ngroup: true\n---\n\nThe objects under `%s`.\n",
		jsonStr(path), jsonStr("The objects under "+path+"."), path)
}

func firstSentence(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if i := strings.Index(s, ". "); i >= 0 {
		return s[:i+1]
	}
	return s
}

func objectPage(reg *schema.Registry, m schema.ObjectMeta, codes []Code) string {
	var b strings.Builder
	title := m.Title
	if title == "" {
		title = m.Path
	}
	fmt.Fprintf(&b, "---\ntitle: %s\ndescription: %s\nobject: %s\ngenerated: true\n---\n\n", jsonStr(title), jsonStr(firstSentence(m.Help)), jsonStr(m.Path))
	fmt.Fprintf(&b, "Path: `%s`\n\n", m.Path)
	if m.Help != "" {
		b.WriteString(prose(strings.TrimSpace(m.Help)) + "\n\n")
	}
	var facts []string
	switch m.Kind {
	case schema.Singleton:
		facts = append(facts, "There is exactly one of these, and it always exists.")
	case schema.Ordered:
		facts = append(facts, "Any number of rows, in an order that matters.")
	default:
		facts = append(facts, "Any number of rows.")
	}
	if m.Key != "" {
		facts = append(facts, fmt.Sprintf("A row is named by `%s`.", m.Key))
	}
	if m.View {
		facts = append(facts, "A view: it has no stored rows, it shows what the system reports, and it can't be written.")
	}
	if m.Personal {
		facts = append(facts, "Each user's own: it is stored per user, takes effect when written, and is not part of the configuration or its history.")
	}
	if m.Runs != "" {
		facts = append(facts, runsFact(m))
	}
	b.WriteString(strings.Join(facts, " ") + "\n\n")

	if len(m.Fields) > 0 {
		b.WriteString("## Fields\n\n")
		writeFields(&b, m.Fields, "")
	}
	if len(m.Status) > 0 {
		b.WriteString("## Status\n\nRead-only values the system reports. They are never stored.\n\n| Field | Type | Notes |\n|---|---|---|\n")
		for _, s := range m.Status {
			note := s.Help
			if s.Watchable {
				note = strings.TrimSpace(note + " Can be used as a trigger condition.")
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s |\n", s.Name, cell(typeText(s.Type)), cell(note))
		}
		b.WriteString("\n")
	}
	if len(m.Actions) > 0 {
		b.WriteString("## Actions\n\n")
		for _, a := range m.Actions {
			fmt.Fprintf(&b, "### `%s` {#action-%s}\n\n", a.Name, slug(a.Name))
			if a.Help != "" {
				b.WriteString(prose(strings.TrimSpace(a.Help)) + "\n\n")
			}
			if len(a.Args) > 0 {
				b.WriteString("Arguments:\n\n")
				writeFields(&b, a.Args, "-"+slug(a.Name))
			}
		}
	}
	if len(codes) > 0 {
		b.WriteString("## Errors and warnings\n\nCodes that refuse a commit (`E-`) or warn about it (`W-`).\n\n| Code | Message |\n|---|---|\n")
		for _, c := range codes {
			fmt.Fprintf(&b, "| `%s` | %s |\n", c.Code, cell(c.Message))
		}
		b.WriteString("\n")
	}
	b.WriteString(restSection(reg, m))
	return b.String()
}

// runsFact says a command menu's CLI form (A-5500): its path runs the action, with the positional argument as a
// bare word, and it has none of the standard commands.
func runsFact(m schema.ObjectMeta) string {
	line := m.Path
	for _, a := range m.Actions {
		if a.Name != m.Runs {
			continue
		}
		for _, f := range a.Args {
			if f.Positional {
				line += " <" + f.Name + ">"
			}
		}
	}
	return fmt.Sprintf("A command, not a table: in the CLI `%s [argument=value ...]` runs it, as `%s %s` does, and it has none of the standard commands such as print, set or monitor. Over REST it is the `%s` action, and a read of the path gives the last run's status.", line, m.Path, m.Runs, m.Runs)
}

// slug is a heading's anchor from its words: lower case, runs of anything else as one hyphen. A field's own anchor on
// the page is its bare name (the web interface's help links open it), so a group's and an action's carry a prefix and
// can never be taken for a field. scope is added to a group heading inside an action, whose arguments are tables of their own.
func slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	return strings.TrimSuffix(b.String(), "-")
}

// writeFields writes fields as tables, one per group, the groups in the order they first appear.
// A schema may interleave groups, which would give a page several tables with one heading.
func writeFields(b *strings.Builder, fields []schema.FieldMeta, scope string) {
	var order []string
	byGroup := map[string][]schema.FieldMeta{}
	for _, f := range fields {
		if _, seen := byGroup[f.Group]; !seen {
			order = append(order, f.Group)
		}
		byGroup[f.Group] = append(byGroup[f.Group], f)
	}
	for _, group := range order {
		if group != "" {
			fmt.Fprintf(b, "### %s {#group-%s%s}\n\n", group, slug(group), scope)
		}
		b.WriteString("| Field | Type | Default | Changing it | Notes |\n|---|---|---|---|---|\n")
		for _, f := range byGroup[group] {
			def := ""
			if f.Default != nil {
				def = code(defaultText(*f.Default))
			}
			fmt.Fprintf(b, "| `%s` | %s | %s | %s | %s |\n", f.Name, cell(typeText(f.Type)), def, f.Impact.String(), cell(fieldNotes(f)))
		}
		b.WriteString("\n")
	}
}

func defaultText(v schema.Value) string {
	if s := v.Str(); s != "" && strings.HasPrefix(v.String(), `"`) {
		return s
	}
	return v.String()
}

func fieldNotes(f schema.FieldMeta) string {
	n := strings.TrimSpace(f.Help)
	var labels, tags []string
	if f.Required && f.Default == nil {
		labels = append(labels, "**required**")
	}
	if f.Immutable {
		labels = append(labels, "**fixed after creation**")
	}
	if f.Positional {
		labels = append(labels, "**positional**")
	}
	if f.NodeSpecific {
		tags = append(tags, "Stays on this box and isn't sent to an HA peer.")
	}
	if f.Secret {
		tags = append(tags, "A secret: shown as a reference, never as its value.")
	}
	if f.SecretText {
		tags = append(tags, "A secret typed each time: asked for with no echo, and kept out of history, logs and error text.")
	}
	for _, w := range f.When {
		var parts []string
		for _, c := range []struct {
			word string
			vs   []schema.Value
		}{{"is", w.Is}, {"is not", w.IsNot}} {
			if len(c.vs) == 0 {
				continue
			}
			var is []string
			for _, v := range c.vs {
				is = append(is, "`"+defaultText(v)+"`")
			}
			parts = append(parts, fmt.Sprintf("`%s` %s %s", w.Field, c.word, strings.Join(is, " or ")))
		}
		tags = append(tags, "Applies when "+strings.Join(parts, " and ")+".")
	}
	return strings.TrimSpace(strings.Join(labels, " ") + " " + n + " " + strings.Join(tags, " "))
}

// typeText describes a type for a reader.
func typeText(t schema.TypeMeta) string {
	rng := func() string {
		switch {
		case t.Min != nil && t.Max != nil:
			return fmt.Sprintf(", %d to %d", *t.Min, *t.Max)
		case t.Min != nil:
			return fmt.Sprintf(", at least %d", *t.Min)
		case t.Max != nil:
			return fmt.Sprintf(", at most %d", *t.Max)
		}
		return ""
	}
	fam := func(noun string) string {
		switch t.Family {
		case "4", "ip4", "v4", "ipv4":
			return "IPv4 " + noun
		case "6", "ip6", "v6", "ipv6":
			return "IPv6 " + noun
		case "":
			return noun
		}
		return t.Family + " " + noun
	}
	unit := ""
	if t.Unit != "" {
		unit = " " + t.Unit
	}
	switch t.Kind {
	case "int", "size", "rate":
		return t.Kind + rng() + unit
	case "bool":
		return "yes or no"
	case "string":
		s := "text"
		if t.MaxLen > 0 {
			s += fmt.Sprintf(", up to %d characters", t.MaxLen)
		}
		return s
	case "label":
		return fmt.Sprintf("label, %d to %d characters", t.MinLen, t.MaxLen)
	case "enum":
		return "one of " + strings.Join(t.Values, ", ")
	case "duration":
		return fmt.Sprintf("duration, %s to %s", t.MinText, t.MaxText)
	case "ip":
		return fam("address")
	case "prefix":
		return fam("prefix")
	case "range":
		return fam("address range")
	case "endpoint":
		return fam("address and port")
	case "host":
		return fam("address or name")
	case "ref":
		return "reference to `" + t.Ref + "`"
	case "list":
		s := "list of " + typeText(*t.Elem)
		if t.Unique {
			s += ", no repeats"
		}
		if t.MinLen > 0 {
			s += fmt.Sprintf(", at least %d", t.MinLen)
		}
		if t.MaxLen > 0 {
			s += fmt.Sprintf(", at most %d", t.MaxLen)
		}
		return s
	case "or":
		return typeText(*t.Elem) + ", or one of " + strings.Join(t.Values, ", ")
	case "secret":
		return "secret"
	case "mac":
		return "MAC address"
	case "gateway":
		return "gateway address or interface"
	case "addr-match":
		return "address match"
	case "nat-target":
		return "NAT target address"
	case "record":
		// A record names its parts, so a reader knows the columns a list of them has (A-4660).
		parts := make([]string, len(t.Fields))
		for i, f := range t.Fields {
			parts[i] = f.Name
		}
		return "record of " + strings.Join(parts, ", ")
	}
	return t.Kind
}

var specLink = regexp.MustCompile(`\[([^\]]+)\]\(([^)]*)\)`)

// plainLinks takes the links out of a catalogue message and keeps their text. The catalogue is
// written for the spec, so its links point at the spec's own anchors and files (`#firewallhelper`,
// `qos.md`), which are not pages of the site; left in, each is a dead link. A link to an address on
// the web is kept.
func plainLinks(s string) string {
	return specLink.ReplaceAllStringFunc(s, func(m string) string {
		parts := specLink.FindStringSubmatch(m)
		if strings.Contains(parts[2], "://") {
			return m
		}
		return parts[1]
	})
}
