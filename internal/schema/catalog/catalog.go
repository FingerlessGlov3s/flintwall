// Package catalog parses the settings catalogue in docs/spec/settings and compares it
// with the schema (T-SCHEMA-3). The catalogue is the definition of done for a feature,
// so this is what stops the two drifting apart (R-40).
package catalog

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// Kind says which table a row came from.
type Kind string

const (
	Setting Kind = "setting"
	Status  Kind = "status"
	Action  Kind = "action"
)

// Row is one row of a catalogue table.
type Row struct {
	File    string
	Line    int
	Path    string // empty for shared tables, such as match properties
	Heading string // the section a shared table belongs to
	Kind    Kind
	Name    string
	Type    string
	Default string
	Tier    string
	Live    string
}

func (r Row) where() string { return fmt.Sprintf("%s:%d", r.File, r.Line) }

var firstPath = regexp.MustCompile("/[a-z0-9][a-z0-9/-]*")

// Parse reads every catalogue file in a directory, apart from the README, whose only
// table is an example of the format.
func Parse(dir string) ([]Row, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.md"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var out []Row
	for _, f := range files {
		if filepath.Base(f) == "README.md" {
			continue
		}
		rows, err := parseFile(f)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		out = append(out, rows...)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no catalogue rows in %s", dir)
	}
	return out, nil
}

func parseFile(name string) ([]Row, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Row
	base := filepath.Base(name)
	path, heading := "", ""
	var kind Kind
	var cols []string
	inFence := false
	line := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<16), 1<<22)
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(text, "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		switch {
		case strings.HasPrefix(text, "## "):
			heading = strings.TrimSpace(strings.TrimPrefix(text, "## "))
			path = ""
			if strings.HasPrefix(heading, "/") {
				path = firstPath.FindString(heading)
			}
			kind, cols = "", nil
			continue
		case strings.HasPrefix(text, "### "):
			kind, cols = "", nil
			// A subsection can say it describes another path:
			// "### Settings, on `/firewall/settings`".
			if sub := strings.TrimPrefix(text, "### "); strings.Contains(sub, ", on `/") {
				path = firstPath.FindString(sub[strings.Index(sub, ", on `/")+5:])
			}
			continue
		}
		if !strings.HasPrefix(text, "|") {
			kind, cols = "", nil
			continue
		}
		cells := splitRow(text)
		if cols == nil {
			switch {
			case len(cells) >= 2 && cells[0] == "Setting" && cells[1] == "Type and range":
				kind = Setting
			case len(cells) >= 2 && cells[0] == "Field" && cells[1] == "Source":
				kind = Status
			case len(cells) >= 2 && cells[0] == "Action":
				kind = Action
			default:
				kind = ""
			}
			cols = cells
			continue
		}
		if kind == "" || isSeparator(cells) || len(cells) == 0 {
			continue
		}
		cell := func(col string) string {
			if i := slices.Index(cols, col); i >= 0 && i < len(cells) {
				return cells[i]
			}
			return ""
		}
		var names []string
		switch kind {
		case Setting:
			names = splitNames(cell("Setting"))
		case Status:
			names = splitNames(cell("Field"))
		case Action:
			names = splitNames(cell("Action"))
		}
		for _, n := range names {
			out = append(out, Row{File: base, Line: line, Path: path, Heading: heading, Kind: kind, Name: n,
				Type: cell("Type and range"), Default: cell("Default"), Tier: cell("Tier"), Live: cell("Live?")})
		}
	}
	return out, sc.Err()
}

// splitRow splits a Markdown table row, keeping an escaped \| inside a cell.
func splitRow(text string) []string {
	text = strings.TrimPrefix(strings.TrimSuffix(text, "|"), "|")
	var cells []string
	var cur strings.Builder
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' && i+1 < len(text) && text[i+1] == '|' {
			cur.WriteByte('|')
			i++
			continue
		}
		if text[i] == '|' {
			cells = append(cells, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(text[i])
	}
	return append(cells, strings.TrimSpace(cur.String()))
}

func isSeparator(cells []string) bool {
	for _, c := range cells {
		if strings.Trim(c, "-: ") != "" {
			return false
		}
	}
	return true
}

var plainName = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

// splitNames reads the name cell. One row can name several settings, as in
// "old-value, new-value". Cells that aren't plain names ("None", or prose) name nothing.
func splitNames(cell string) []string {
	var out []string
	for _, part := range strings.Split(cell, ",") {
		part = strings.Trim(strings.TrimSpace(part), "`")
		if plainName.MatchString(part) {
			out = append(out, part)
		}
	}
	return out
}

// Tier is a row's tier cell, read.
type Tier struct {
	Name string // MVP, Later or Omit
	// Milestone is the later milestone an MVP row waits for, from "MVP (M7)": it needs something that
	// milestone builds. 0 for a plain tier.
	Milestone int
}

var milestoneTier = regexp.MustCompile(`^MVP \(M([0-9]{1,2})\)$`)

// ParseTier reads a tier cell: MVP, Later, Omit (or Omitted), or MVP (Mn) for a row that's MVP and
// waits for milestone n (A-170).
func ParseTier(cell string) (Tier, bool) {
	c := strings.TrimSpace(cell)
	switch {
	case strings.EqualFold(c, "MVP"):
		return Tier{Name: "MVP"}, true
	case strings.EqualFold(c, "Later"):
		return Tier{Name: "Later"}, true
	case strings.EqualFold(c, "Omit"), strings.EqualFold(c, "Omitted"):
		return Tier{Name: "Omit"}, true
	}
	if m := milestoneTier.FindStringSubmatch(c); m != nil {
		n, _ := strconv.Atoi(m[1])
		return Tier{Name: "MVP", Milestone: n}, true
	}
	return Tier{}, false
}

var doneRow = regexp.MustCompile(`^\|\s*M([0-9]{1,2})\s*\|\s*(Done|Built)\b`)

// DoneMilestones reads the roadmap's Progress table for the milestones it says are done: a row whose
// status begins "Done" or "Built" ("| M5 | Done: ...", "| M10 | Built, merged ..."). "Mostly built",
// "In progress" and the like are not done. A row that waits for one of these has to be built.
func DoneMilestones(roadmap string) (map[int]bool, error) {
	b, err := os.ReadFile(roadmap)
	if err != nil {
		return nil, err
	}
	done := map[int]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if m := doneRow.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			n, _ := strconv.Atoi(m[1])
			done[n] = true
		}
	}
	if len(done) == 0 {
		return nil, fmt.Errorf("%s: no milestone is marked done, so its Progress table wasn't found", roadmap)
	}
	return done, nil
}

// Result is the outcome of comparing the catalogue with the schema.
type Result struct {
	// Failures are real disagreements. Any of these fails the check.
	Failures []string
	// NotYet lists catalogue rows for object types not built yet: expected for now,
	// and the list shrinks to nothing by 1.0.
	NotYet []Row
	// LaterMissing lists Later-tier rows on built objects, which needn't exist yet.
	LaterMissing []Row
	// Waiting lists rows marked MVP (Mn) on built objects, missing, for a milestone not done yet.
	// Once Progress says that milestone is done, each is a failure instead.
	Waiting []Row
	// Known lists MVP rows on objects not built, each object allowed as a known gap.
	Known []Row
	// Matched counts rows that exist in the schema and agree.
	Matched int
	// Unchecked lists cells that are prose this check can't compare, so a person
	// knows what it didn't prove.
	Unchecked []string
	// Unranged lists int settings the schema bounds and the catalogue cell gives no range for. A
	// test holds the count from growing (R13-B4).
	Unranged []string

	done map[int]bool
	gaps map[string]Gap
	used map[string]bool // known gaps that excused a row
}

// Check compares, with no milestone done, so every MVP (Mn) row waits. See CheckDone.
func Check(reg *schema.Registry, rows []Row) Result { return CheckDone(reg, rows, nil) }

// Gap is an MVP catalogue row, or a whole object's rows, that isn't built, and is allowed to stand
// only with a reason and an owner-visible todo. A list of them is keyed "/path" for an object that isn't
// in the schema, or "/path name" for one row of an object that is. The check fails once the entry
// excuses nothing (it was built, or the rows went), so the list can't outlive the gap.
type Gap struct {
	Reason string // why it isn't built, and what builds it
	Todo   string // the owner-visible next step, such as the open question that holds the decision
}

// CheckDone compares without any known gaps. See CheckWith.
func CheckDone(reg *schema.Registry, rows []Row, done map[int]bool) Result {
	return CheckWith(reg, rows, done, nil)
}

// CheckDone compares. Every schema field must be in the catalogue, with the same type,
// default and impact. An object that exists must have all its MVP rows, because a
// feature is complete or not included. A row marked MVP (Mn) waits while milestone n
// isn't in done, and is like any MVP row once it is. Every tier must be one of those
// the README defines. An object with catalogue rows and no schema object fails on its MVP rows
// unless it is a known gap (a plain MVP row is "implemented or omitted", so it can't wait without
// saying so), and MVP (Mn) rows on it wait or fail with the milestone, as on a built object.
func CheckWith(reg *schema.Registry, rows []Row, done map[int]bool, gaps map[string]Gap) Result {
	var res Result
	res.done = done
	res.gaps = gaps
	res.used = map[string]bool{}
	for _, r := range rows {
		if _, ok := ParseTier(r.Tier); !ok {
			res.Failures = append(res.Failures, fmt.Sprintf("%s: %s %s %s has tier %q, which isn't MVP, MVP (Mn), Later or Omit", r.where(), r.Path, r.Kind, r.Name, r.Tier))
		}
	}
	byPath := map[string][]Row{}
	shared := map[string][]Row{}
	for _, r := range rows {
		if r.Path == "" {
			shared[r.File] = append(shared[r.File], r)
			continue
		}
		byPath[r.Path] = append(byPath[r.Path], r)
	}
	built := map[string]bool{}
	// Which fields the built objects of each file have, for a shared row that waits.
	fileFields := map[string]map[string]bool{}
	for _, m := range reg.Meta() {
		built[m.Path] = true
		catRows, listed := byPath[m.Path]
		if !listed && !pathMentioned(rows, m.Path) {
			res.Failures = append(res.Failures, fmt.Sprintf("%s is in the schema, and not in the catalogue", m.Path))
			continue
		}
		var inherited []Row
		// The rate and counter fields are in /interface's table, which says they apply to
		// every interface type, rather than being repeated on each.
		if strings.HasPrefix(m.Path, "/interface/") {
			inherited = byPath["/interface"]
		}
		var settingsFrom []Row
		// A template holds any of its peers' settings, unset by default, so they're the peer's rows (A-353).
		if from, ok := settingsFromPath[m.Path]; ok {
			settingsFrom = byPath[from]
		}
		res.checkObject(m, catRows, sharedFor(shared, catRows), inherited, settingsFrom)
		if len(catRows) > 0 {
			if fileFields[catRows[0].File] == nil {
				fileFields[catRows[0].File] = map[string]bool{}
			}
			for _, f := range m.Fields {
				fileFields[catRows[0].File][f.Name] = true
			}
		}
	}
	// A shared table, such as the firewall's match properties, says what several objects take, so a
	// row of it that waits for a milestone is built once any object of its file has it.
	for file, srows := range shared {
		for _, r := range srows {
			t, _ := ParseTier(r.Tier)
			if t.Milestone == 0 || fileFields[file][r.Name] {
				continue
			}
			if res.done[t.Milestone] {
				res.Failures = append(res.Failures, fmt.Sprintf("%s: shared %s %s is MVP for M%d, which Progress says is done, and no object of %s has it", r.where(), r.Kind, r.Name, t.Milestone, file))
			} else {
				res.Waiting = append(res.Waiting, r)
			}
		}
	}
	hasRows := map[string]bool{}
	// One failure for each unbuilt object, counting its rows, rather than a line for each of hundreds.
	type tally struct {
		n     int
		first Row
		ms    map[int]bool
	}
	plain, late := map[string]*tally{}, map[string]*tally{}
	for _, r := range rows {
		hasRows[r.Path] = true
		t, _ := ParseTier(r.Tier)
		if r.Path == "" || built[r.Path] || t.Name == "Omit" {
			continue
		}
		res.NotYet = append(res.NotYet, r)
		if t.Name != "MVP" {
			continue
		}
		_, known := gaps[r.Path]
		if known {
			res.used[r.Path] = true
		}
		bucket := plain
		switch {
		case t.Milestone != 0 && !res.done[t.Milestone]:
			res.Waiting = append(res.Waiting, r)
			continue
		case known:
			res.Known = append(res.Known, r)
			continue
		case t.Milestone != 0:
			bucket = late
		}
		if bucket[r.Path] == nil {
			bucket[r.Path] = &tally{first: r, ms: map[int]bool{}}
		}
		bucket[r.Path].n++
		bucket[r.Path].ms[t.Milestone] = true
	}
	for p, x := range plain {
		res.Failures = append(res.Failures, fmt.Sprintf("%s: %s has %d MVP rows (first: %s %s) and isn't in the schema: build it, mark the rows Later or Omit, or list the object as a known gap with a reason", x.first.where(), p, x.n, x.first.Kind, x.first.Name))
	}
	for p, x := range late {
		res.Failures = append(res.Failures, fmt.Sprintf("%s: %s has %d MVP (Mn) rows (first: %s %s) for a milestone Progress says is done, and isn't in the schema", x.first.where(), p, x.n, x.first.Kind, x.first.Name))
	}
	for p, g := range gaps {
		switch {
		case strings.TrimSpace(g.Reason) == "" || strings.TrimSpace(g.Todo) == "":
			res.Failures = append(res.Failures, fmt.Sprintf("known gap %q needs both a reason and a todo", p))
		case built[p]:
			res.Failures = append(res.Failures, fmt.Sprintf("known gap %q is in the schema now: remove it from the list", p))
		case !res.used[p]:
			res.Failures = append(res.Failures, fmt.Sprintf("known gap %q excuses no MVP row any more: remove it from the list", p))
		}
	}
	sort.Strings(res.Failures)
	sort.SliceStable(res.Waiting, func(i, j int) bool {
		a, b := res.Waiting[i], res.Waiting[j]
		return a.File < b.File || a.File == b.File && a.Line < b.Line
	})
	return res
}

// pathMentioned covers a heading that names a path with no table rows of its own.
func pathMentioned(rows []Row, path string) bool {
	return slices.ContainsFunc(rows, func(r Row) bool { return r.Path == path })
}

func sharedFor(shared map[string][]Row, rows []Row) []Row {
	if len(rows) == 0 {
		return nil
	}
	return shared[rows[0].File]
}

func find(rows []Row, kind Kind, name string) (Row, bool) {
	i := slices.IndexFunc(rows, func(r Row) bool { return r.Kind == kind && r.Name == name })
	if i < 0 {
		return Row{}, false
	}
	return rows[i], true
}

// settingsFromPath names an object whose settings are another's, with no defaults of their own.
var settingsFromPath = map[string]string{"/routing/bgp/template": "/routing/bgp/peer"}

func (res *Result) checkObject(m schema.ObjectMeta, rows, shared, inherited, settingsFrom []Row) {
	uniform := map[string]bool{}
	for _, u := range schema.UniformFields() {
		uniform[u.Name] = true
	}
	fieldNames := map[string]bool{}
	for _, f := range m.Fields {
		fieldNames[f.Name] = true
		r, ok := find(rows, Setting, f.Name)
		if !ok {
			r, ok = find(shared, Setting, f.Name)
		}
		if !ok && !uniform[f.Name] {
			if r, ok := find(settingsFrom, Setting, f.Name); ok {
				before := len(res.Failures)
				if err := compareType(f.Type, r.Type); err != nil {
					_, prose := err.(unchecked)
					_, open := err.(unranged)
					if !prose && !open {
						res.Failures = append(res.Failures, fmt.Sprintf("%s: %s %s type: %v", r.where(), m.Path, f.Name, err))
					}
				}
				if err := compareImpact(f.Impact, r.Live); err != nil {
					res.Failures = append(res.Failures, fmt.Sprintf("%s: %s %s impact: %v", r.where(), m.Path, f.Name, err))
				}
				if f.Default != nil {
					res.Failures = append(res.Failures, fmt.Sprintf("%s %s takes its peer's row, and has a default of its own", m.Path, f.Name))
				}
				if len(res.Failures) == before {
					res.Matched++
				}
				continue
			}
		}
		if !ok {
			// Every row of a collection has these, so a table needn't list them.
			if !uniform[f.Name] {
				res.Failures = append(res.Failures, fmt.Sprintf("%s %s is in the schema, and not in the catalogue", m.Path, f.Name))
			}
			continue
		}
		before := len(res.Failures)
		res.compareField(m.Path, f, r)
		if len(res.Failures) == before {
			res.Matched++
		}
	}
	statusNames := map[string]bool{}
	for _, s := range m.Status {
		statusNames[s.Name] = true
		_, ok := find(rows, Status, s.Name)
		if !ok {
			_, ok = find(inherited, Status, s.Name)
		}
		if !ok {
			res.Failures = append(res.Failures, fmt.Sprintf("%s status %s is in the schema, and not in the catalogue", m.Path, s.Name))
			continue
		}
		res.Matched++
	}
	actionNames := map[string]bool{}
	for _, a := range m.Actions {
		actionNames[a.Name] = true
		if _, ok := find(rows, Action, a.Name); !ok {
			res.Failures = append(res.Failures, fmt.Sprintf("%s action %s is in the schema, and not in the catalogue", m.Path, a.Name))
			continue
		}
		res.Matched++
	}
	for _, r := range rows {
		var have bool
		switch r.Kind {
		case Setting:
			have = fieldNames[r.Name]
		case Status:
			have = statusNames[r.Name]
		case Action:
			have = actionNames[r.Name]
		}
		if have {
			continue
		}
		t, _ := ParseTier(r.Tier)
		key := m.Path + " " + r.Name
		_, known := res.gaps[key]
		switch {
		case t.Name == "MVP" && t.Milestone > 0 && !res.done[t.Milestone]:
			res.Waiting = append(res.Waiting, r)
		case t.Name == "MVP" && known:
			res.used[key] = true
			res.Known = append(res.Known, r)
		case t.Name == "MVP" && t.Milestone > 0:
			res.Failures = append(res.Failures, fmt.Sprintf("%s: %s %s %s is MVP for M%d, which Progress says is done, and the object exists without it", r.where(), m.Path, r.Kind, r.Name, t.Milestone))
		case t.Name == "MVP":
			res.Failures = append(res.Failures, fmt.Sprintf("%s: %s %s %s is MVP in the catalogue, and the object exists without it", r.where(), m.Path, r.Kind, r.Name))
		case t.Name == "Later":
			res.LaterMissing = append(res.LaterMissing, r)
		}
	}
}

func (res *Result) compareField(path string, f schema.FieldMeta, r Row) {
	// A row marked Later says it is not built. One the schema has is a catalogue that is not true
	// Retier it MVP.
	if t, ok := ParseTier(r.Tier); ok && t.Name == "Later" {
		res.Failures = append(res.Failures, fmt.Sprintf("%s: %s %s is Later in the catalogue, and the schema has it: it is built, so its tier is MVP", r.where(), path, f.Name))
	}
	if err := compareType(f.Type, r.Type); err != nil {
		var u unchecked
		if ur, ok := err.(unranged); ok {
			res.Unranged = append(res.Unranged, fmt.Sprintf("%s %s: %v", path, f.Name, ur))
		} else if asUnchecked(err, &u) {
			res.Unchecked = append(res.Unchecked, fmt.Sprintf("%s %s type: %q", path, f.Name, r.Type))
		} else {
			res.Failures = append(res.Failures, fmt.Sprintf("%s: %s %s type: the catalogue says %q, the schema says %s: %v", r.where(), path, f.Name, r.Type, f.Type.Kind, err))
		}
	}
	if err := compareDefault(f, r.Default); err != nil {
		var u unchecked
		if asUnchecked(err, &u) {
			res.Unchecked = append(res.Unchecked, fmt.Sprintf("%s %s default: %q", path, f.Name, r.Default))
		} else {
			res.Failures = append(res.Failures, fmt.Sprintf("%s: %s %s default: %v", r.where(), path, f.Name, err))
		}
	}
	if err := compareImpact(f.Impact, r.Live); err != nil {
		res.Failures = append(res.Failures, fmt.Sprintf("%s: %s %s impact: %v", r.where(), path, f.Name, err))
	}
}

// unchecked marks a cell written as prose, which can't be compared by a program.
type unchecked struct{}

func (unchecked) Error() string { return "prose" }

// unranged marks an int the schema bounds and the catalogue cell gives no range for.
type unranged struct{ lo, hi int64 }

func (u unranged) Error() string {
	return fmt.Sprintf("bounded %d-%d in the schema, no range in the cell", u.lo, u.hi)
}

func asUnchecked(err error, out *unchecked) bool {
	u, ok := err.(unchecked)
	if ok {
		*out = u
	}
	return ok
}

var orMore = regexp.MustCompile(`(-?\d+) or more\b`)

var intRange = regexp.MustCompile(`(-?\d+)\s*-\s*(-?\d+)`)

func compareType(t schema.TypeMeta, cell string) error {
	c := strings.ToLower(strings.ReplaceAll(cell, "`", ""))
	switch t.Kind {
	case "int":
		if !strings.Contains(c, "int") {
			return fmt.Errorf("expected an int")
		}
		if m := intRange.FindStringSubmatch(c); m != nil {
			lo, _ := strconv.ParseInt(m[1], 10, 64)
			hi, _ := strconv.ParseInt(m[2], 10, 64)
			if t.Min == nil || t.Max == nil || *t.Min != lo || *t.Max != hi {
				return fmt.Errorf("range %d-%d doesn't match %v-%v", lo, hi, deref(t.Min), deref(t.Max))
			}
		} else if t.Min != nil && t.Max != nil && (*t.Min > math.MinInt32 || *t.Max < math.MaxInt32) {
			// R13-B4: an int the schema bounds, and the catalogue doesn't, passed before. Most of
			// these are cells like "int, seconds"; they are counted, and the count can't grow
			// (maxUnranged in the test). A bound written as prose, "N or more", is compared.
			if m := orMore.FindStringSubmatch(c); m != nil {
				if lo, _ := strconv.ParseInt(m[1], 10, 64); lo != *t.Min {
					return fmt.Errorf("the catalogue says %s or more and the schema's minimum is %d", m[1], *t.Min)
				}
			}
			return unranged{lo: *t.Min, hi: *t.Max}
		}
	case "bool":
		if c != "yes, no" && c != "bool" {
			return fmt.Errorf("expected yes, no")
		}
	case "label":
		if !strings.Contains(c, "dns label") {
			return fmt.Errorf("expected a DNS label")
		}
		if m := intRange.FindStringSubmatch(c); m != nil {
			if lo, _ := strconv.Atoi(m[1]); lo != t.MinLen {
				return fmt.Errorf("minimum length %d, not %d", lo, t.MinLen)
			}
			if hi, _ := strconv.Atoi(m[2]); hi != t.MaxLen {
				return fmt.Errorf("maximum length %d, not %d", hi, t.MaxLen)
			}
		}
	case "enum":
		var words []string
		for _, w := range strings.Split(strings.TrimPrefix(c, "enum: "), ",") {
			words = append(words, strings.TrimSpace(w))
		}
		want := make([]string, len(t.Values))
		for i, v := range t.Values {
			want[i] = strings.ToLower(v)
		}
		slices.Sort(want)
		slices.Sort(words)
		if !slices.Equal(want, words) {
			return fmt.Errorf("values %v don't match %v", words, want)
		}
	case "duration":
		if !strings.Contains(c, "duration") {
			return fmt.Errorf("expected a duration")
		}
		if m := regexp.MustCompile(`(\d+\w+)\s*-\s*(\d+\w+)`).FindStringSubmatch(c); m != nil {
			if !sameDuration(m[1], t.MinText) || !sameDuration(m[2], t.MaxText) {
				return fmt.Errorf("range %s-%s doesn't match %s-%s", m[1], m[2], t.MinText, t.MaxText)
			}
		}
	case "string":
		if !strings.HasPrefix(c, "string") {
			return unchecked{}
		}
	case "size":
		if !strings.Contains(c, "size") && !strings.Contains(c, "bytes") {
			return fmt.Errorf("expected a size")
		}
		return compareScaledRange(t, c, 1024)
	case "rate":
		if !strings.Contains(c, "rate") && !strings.Contains(c, "bit") {
			return fmt.Errorf("expected a rate")
		}
		return compareScaledRange(t, c, 1000)
	case "secret":
		if !strings.Contains(c, "write-only") && !strings.Contains(c, "secret") {
			return fmt.Errorf("expected a write-only secret")
		}
	case "or":
		// A value of one type, or a few words. Each word has to be in the cell, and a range
		// has to agree. The rest of the cell is prose.
		for _, w := range t.Values {
			if !strings.Contains(c, strings.ToLower(w)) {
				return fmt.Errorf("the word %s isn't in the cell", w)
			}
		}
		if t.Elem != nil && t.Elem.Kind == "int" {
			if m := intRange.FindStringSubmatch(c); m != nil {
				lo, _ := strconv.ParseInt(m[1], 10, 64)
				hi, _ := strconv.ParseInt(m[2], 10, 64)
				if *t.Elem.Min != lo || *t.Elem.Max != hi {
					return fmt.Errorf("range %d-%d doesn't match %d-%d", lo, hi, *t.Elem.Min, *t.Elem.Max)
				}
			}
		}
	case "mac":
		if !strings.Contains(c, "mac") {
			return fmt.Errorf("expected a MAC address")
		}
	case "host":
		if !strings.Contains(c, "hostname") && !strings.Contains(c, "host") {
			return fmt.Errorf("expected an address or a hostname")
		}
	case "gateway":
		if !strings.Contains(c, "ip") && !strings.Contains(c, "interface") {
			return fmt.Errorf("expected a next hop")
		}
	case "ip", "prefix", "range", "endpoint":
		if !strings.Contains(c, "ip") && !strings.Contains(c, "address") && !strings.Contains(c, "prefix") {
			return fmt.Errorf("expected an address")
		}
	case "list":
		if !strings.Contains(c, "list") && !strings.Contains(c, "two ints") {
			return fmt.Errorf("expected a list")
		}
	case "ref":
		if !strings.Contains(c, "name") && !strings.Contains(c, "reference") {
			return unchecked{}
		}
	}
	return nil
}

var scaledRange = regexp.MustCompile(`(\d+)\s*([kmgt])?i?b?\s*-\s*(\d+)\s*([kmgt])?i?b?`)

// compareScaledRange checks a range written in a size or rate cell, such as "size 4K-1M", against
// the schema's bounds. Sizes scale by 1024 and rates by 1000, as the types themselves do. A cell with
// no range says nothing about it, and isn't compared (R13-B4).
func compareScaledRange(t schema.TypeMeta, c string, base int64) error {
	m := scaledRange.FindStringSubmatch(c)
	if m == nil {
		return nil
	}
	scale := func(n, suffix string) int64 {
		v, _ := strconv.ParseInt(n, 10, 64)
		for _, x := range []string{"k", "m", "g", "t"} {
			if suffix == "" {
				break
			}
			v *= base
			if suffix == x {
				break
			}
		}
		return v
	}
	lo, hi := scale(m[1], m[2]), scale(m[3], m[4])
	if t.Min == nil || t.Max == nil || *t.Min != lo || *t.Max != hi {
		return fmt.Errorf("range %d-%d doesn't match %v-%v", lo, hi, deref(t.Min), deref(t.Max))
	}
	return nil
}

func deref(p *int64) any {
	if p == nil {
		return "unset"
	}
	return *p
}

func sameDuration(a, b string) bool {
	da, err1 := schema.ParseDuration(a)
	db, err2 := schema.ParseDuration(b)
	return err1 == nil && err2 == nil && time.Duration(da) == time.Duration(db)
}

func compareDefault(f schema.FieldMeta, cell string) error {
	c := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(cell, "`", "")))
	// A secret has no default in the schema. Its auto or none is what writing that word
	// does, and a row with nothing set.
	if f.Secret {
		return unchecked{}
	}
	// These say the kernel or the driver decides, so there's no value to compare.
	if f.Default == nil && (c == "driver" || strings.HasPrefix(c, "ifla_")) {
		return unchecked{}
	}
	switch c {
	case "required":
		if !f.Required {
			return fmt.Errorf("the catalogue says required, and the schema doesn't")
		}
		return nil
	case "none", "empty", "unset", "any", "", "-":
		if f.Required {
			return fmt.Errorf("the catalogue says %q, and the schema says required", cell)
		}
		if f.Default != nil && f.Default.Str() != c {
			return fmt.Errorf("the catalogue says %q, and the schema's default is %s", cell, f.Default.String())
		}
		return nil
	}
	if f.Required {
		return fmt.Errorf("the catalogue gives default %q, and the schema says required", cell)
	}
	if strings.ContainsAny(c, " ,;:") {
		// Prose. R13-B4: it still has to name the schema's default, so a changed default or a stale
		// sentence is caught; what is left is only a cell that says it in other words.
		if f.Default != nil && !proseNamesDefault(f, c) {
			return fmt.Errorf("the catalogue says %q, which doesn't mention the schema's default %s", cell, f.Default.String())
		}
		return unchecked{}
	}
	if f.Default == nil {
		return fmt.Errorf("the catalogue gives default %q, and the schema has none", cell)
	}
	got := f.Default.Str()
	if got == "" {
		got = f.Default.String()
		switch got {
		case "true":
			got = "yes"
		case "false":
			got = "no"
		}
	}
	if f.Type.Kind == "duration" && sameDuration(got, c) {
		return nil
	}
	if !strings.EqualFold(got, c) {
		return fmt.Errorf("the catalogue says %q, and the schema says %q", cell, got)
	}
	return nil
}

// proseNamesDefault says whether a prose default cell holds the schema's default, in the schema's
// form, as yes or no for a bool, or as the same duration written differently.
var plainWord = regexp.MustCompile(`^[a-z0-9]+$`)

func proseNamesDefault(f schema.FieldMeta, c string) bool {
	if strings.Contains(c, "kernel default") {
		return true // the kernel's own value, which the schema writes out
	}
	got := f.Default.Str()
	if got == "" {
		got = f.Default.String()
	}
	// A list default: every element has to be in the cell.
	var elems []any
	if err := json.Unmarshal([]byte(got), &elems); err == nil && strings.HasPrefix(got, "[") {
		for _, e := range elems {
			if !strings.Contains(c, strings.ToLower(fmt.Sprint(e))) {
				return false
			}
		}
		return true
	}
	forms := []string{strings.ToLower(got)}
	switch got {
	case "true":
		forms = append(forms, "yes", "on", "enabled")
	case "false":
		forms = append(forms, "no", "off", "disabled")
	}
	for _, form := range forms {
		if plainWord.MatchString(form) {
			// A short word such as no or on is a word, and not the inside of "none".
			if regexp.MustCompile(`\b` + form + `\b`).MatchString(c) {
				return true
			}
		} else if strings.Contains(c, form) {
			return true
		}
	}
	for _, w := range regexp.MustCompile(`[a-z0-9_.:/%-]+`).FindAllString(c, -1) {
		if f.Type.Kind == "duration" && sameDuration(strings.Trim(w, ".,;:"), got) {
			return true
		}
	}
	// A number with its unit written out, such as "16 MiB" for a size, is left to a person.
	switch f.Type.Kind {
	case "size", "rate", "duration":
		return regexp.MustCompile(`\d`).MatchString(c)
	}
	return false
}

func compareImpact(i schema.Impact, cell string) error {
	ok := false
	word := strings.ToLower(strings.TrimSpace(cell))
	switch word {
	case "yes":
		ok = i == schema.Live || i == schema.Peer
	case "flap":
		ok = i == schema.Flap
	case "restart":
		ok = i == schema.Restart
	case "boot":
		// Read when the module loads: the schema has no class for it, and applies the value live
		// with an alarm until the next boot (A-251).
		ok = i == schema.Live
	case "recreate":
		// R13-B4: recreating an interface changes its ifindex, which a restart does not.
		ok = i == schema.Recreate
	case "":
		// A row with no Live? cell, such as a read-only table's, says nothing about impact.
		return nil
	default:
		return fmt.Errorf("the Live? cell %q isn't yes, flap, restart, recreate or boot", cell)
	}
	if !ok {
		return fmt.Errorf("the catalogue says %q, and the schema says %s", cell, i)
	}
	return nil
}
