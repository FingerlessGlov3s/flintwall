package catalog

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

const (
	specDir = "../../../docs/spec/settings"
	roadmap = "../../../docs/spec/13-roadmap.md"
)

// maxUnranged is how many int settings the schema bounds and the catalogue cell gives no range for
// (R13-B4). It only goes down.
const maxUnranged = 183

// T-SCHEMA-3 against the real catalogue and the real schema.
func TestSchemaMatchesCatalogue(t *testing.T) {
	rows, err := Parse(specDir)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	done, err := DoneMilestones(roadmap)
	if err != nil {
		t.Fatal(err)
	}
	res := CheckWith(reg, rows, done, KnownGaps)
	for _, f := range res.Failures {
		t.Error(f)
	}
	if res.Matched == 0 {
		t.Error("nothing matched: this check isn't checking anything")
	}
	// A-170: these are MVP, and wait for a later milestone that builds what they need. Each fails
	// here once Progress says its milestone is done.
	for _, r := range res.Waiting {
		t.Logf("waits for %s: %s %s %s %s", r.Tier, r.where(), r.Path, r.Kind, r.Name)
	}
	// Expected for now. Each milestone shrinks this.
	mvp := 0
	paths := map[string]bool{}
	for _, r := range res.NotYet {
		paths[r.Path] = true
		if strings.EqualFold(r.Tier, "MVP") {
			mvp++
		}
	}
	// R13-B4: ints the schema bounds and the catalogue gives no range for. The count is a ratchet: a
	// new row states its range, and a row that gains one lowers maxUnranged.
	t.Logf("%d int settings are bounded in the schema with no range in the catalogue (limit %d)", len(res.Unranged), maxUnranged)
	if len(res.Unranged) > maxUnranged {
		t.Errorf("%d int settings have no range in the catalogue, more than the %d already known: give the new row its range. The last one: %s", len(res.Unranged), maxUnranged, res.Unranged[len(res.Unranged)-1])
	}
	if len(res.Unranged) < maxUnranged {
		t.Errorf("%d int settings have no range, and maxUnranged says %d: lower it", len(res.Unranged), maxUnranged)
	}
	t.Logf("catalogue: %d rows parsed, %d matched in the schema", len(rows), res.Matched)
	t.Logf("expected for now: %d rows not built, %d of them MVP, across %d object types", len(res.NotYet), mvp, len(paths))
	for _, u := range res.Unchecked {
		t.Logf("prose this check can't compare: %s", u)
	}
	// R13-B2: an MVP row of an object that isn't built fails, unless the object is a known gap with a
	// reason. These are the ones standing, so the owner sees the size of it in every run.
	t.Logf("known gaps: %d MVP rows of %d entries, each with a reason in gaps.go", len(res.Known), len(KnownGaps))
}

// The parser has to really be reading the real tables, or the check above proves
// nothing. These facts are read from the files by hand.
func TestParserReadsRealCatalogue(t *testing.T) {
	rows, err := Parse(specDir)
	if err != nil {
		t.Fatal(err)
	}
	get := func(kind Kind, path, name string) Row {
		t.Helper()
		i := slices.IndexFunc(rows, func(r Row) bool { return r.Kind == kind && r.Path == path && r.Name == name })
		if i < 0 {
			t.Fatalf("%s %s %s wasn't parsed", kind, path, name)
		}
		return rows[i]
	}
	if r := get(Setting, "/system/identity", "name"); r.Type != "DNS label, 1-63 characters" || r.Default != "flintwall" || r.Tier != "MVP" || r.Live != "yes" {
		t.Errorf("%+v", r)
	}
	if r := get(Setting, "/interface/wireguard", "mtu"); !strings.Contains(r.Type, "1280") {
		t.Errorf("%+v", r)
	}
	get(Status, "/interface/wireguard/peer", "last-handshake")
	get(Action, "/system/certificate", "create-csr")
	// A table with no Settings heading, and a path with several settings on one row.
	get(Setting, "/system/settings", "safe-mode-grace")
	get(Status, "/system/logging/audit", "first-seq")
	get(Status, "/system/logging/audit", "last-seq")
	// A subsection that redirects to another path.
	if i := slices.IndexFunc(rows, func(r Row) bool { return r.Path == "/firewall/settings" && r.Kind == Setting }); i < 0 {
		t.Error("the subsection saying it's about /firewall/settings wasn't followed")
	}
	// A tier that names the milestone a row waits for (A-170), read as the milestone and not as prose.
	// The rows that were its examples, NPTv6's pools and connection-type, were built at M7 (A-227,
	// A-250), and are MVP now, so the tier itself is read here from a cell.
	if tier, ok := ParseTier("MVP (M7)"); !ok || tier != (Tier{Name: "MVP", Milestone: 7}) {
		t.Errorf("MVP (M7) read as %+v", tier)
	}
	for _, r := range []Row{get(Setting, "/firewall/nat", "outside-pool"), get(Setting, "/firewall/nat", "inside-pool")} {
		if tier, ok := ParseTier(r.Tier); !ok || tier != (Tier{Name: "MVP"}) {
			t.Errorf("%+v read as %+v", r, tier)
		}
	}
	if i := slices.IndexFunc(rows, func(r Row) bool {
		return r.Path == "" && r.Heading == "Shared match properties" && r.Name == "connection-type"
	}); i < 0 || rows[i].Tier != "MVP" {
		t.Error("connection-type, MVP in the firewall's shared match properties, wasn't read as such")
	}
	// The format example in the README isn't a real row.
	for _, r := range rows {
		if r.File == "README.md" {
			t.Fatalf("the README's example was parsed: %+v", r)
		}
	}
}

func write(t *testing.T, content string) []Row {
	t.Helper()
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "x.md"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	rows, err := Parse(d)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

const header = "| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |\n|---|---|---|---|---|---|---|---|\n"

// oneRow is a catalogue for /a/b with one Settings row.
func oneRow(row string) string { return "## /a/b\n\n" + header + row + "\n" }

func regOf(t *testing.T, o *schema.Object) *schema.Registry {
	t.Helper()
	r, err := schema.NewRegistry([]*schema.Object{o})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func thing(fields ...schema.Field) *schema.Object {
	return &schema.Object{Path: "/a/b", Title: "T", Help: "H", Kind: schema.Singleton, Fields: fields}
}

func mtu() schema.Field {
	return schema.Field{Name: "mtu", Type: schema.Int(1280, 9000), Default: 1500, Impact: schema.Live, Help: "h"}
}

// Each of these is a way the check has to fail. A check that can't fail is worse than
// none.
func TestCheckFailsWhenItShould(t *testing.T) {
	good := "## /a/b\n\n### Settings\n" + header + "| mtu | int, 1280-9000 | 1500 | mtu | x | MVP | yes | |\n"
	t.Run("positive control", func(t *testing.T) {
		res := Check(regOf(t, thing(mtu())), write(t, good))
		if len(res.Failures) != 0 || res.Matched != 1 {
			t.Fatalf("%+v", res)
		}
	})
	cases := []struct {
		name    string
		obj     *schema.Object
		catalog string
		want    string
	}{
		{"a schema field missing from the catalogue", thing(mtu(), schema.Field{Name: "extra", Type: schema.Bool, Help: "h"}), good, "extra is in the schema, and not in the catalogue"},
		{"a whole object missing", &schema.Object{Path: "/c/d", Title: "T", Help: "H", Kind: schema.Singleton, Fields: []schema.Field{mtu()}}, good, "/c/d is in the schema, and not in the catalogue"},
		{"an MVP row the object lacks", thing(mtu()), good + "| ttl | int, 1-255 | 64 | ttl | x | MVP | yes | |\n", "ttl is MVP in the catalogue"},
		{"a range that disagrees", thing(mtu()), strings.Replace(good, "1280-9000", "1280-9216", 1), "range"},
		{"a kind that disagrees", thing(mtu()), strings.Replace(good, "int, 1280-9000", "yes, no", 1), "expected an int"},
		{"a default that disagrees", thing(mtu()), strings.Replace(good, "| 1500 |", "| 1420 |", 1), "default"},
		{"required against a default", thing(mtu()), strings.Replace(good, "| 1500 |", "| required |", 1), "required"},
		{"no default against a default", thing(mtu()), strings.Replace(good, "| 1500 |", "| none |", 1), "default"},
		{"an impact that disagrees", thing(mtu()), strings.Replace(good, "| MVP | yes |", "| MVP | flap |", 1), "impact"},
		{"a status field missing", &schema.Object{Path: "/a/b", Title: "T", Help: "H", Kind: schema.Singleton, Fields: []schema.Field{mtu()},
			Status: []schema.StatusField{{Name: "up", Type: schema.Bool}}}, good, "status up is in the schema"},
		{"an action missing", &schema.Object{Path: "/a/b", Title: "T", Help: "H", Kind: schema.Singleton, Fields: []schema.Field{mtu()},
			Actions: []schema.Action{{Name: "kick", Scope: schema.ScopeRow}}}, good, "action kick is in the schema"},
		{"an enum that disagrees", thing(schema.Field{Name: "mode", Type: schema.Enum("a", "b"), Default: "a", Help: "h"}),
			"## /a/b\n\n" + header + "| mode | a, c | a | - | x | MVP | yes | |\n", "values"},
		{"a prose default that names another value", thing(mtu()), strings.Replace(good, "| 1500 |", "| about 1420 bytes |", 1), "doesn't mention the schema's default"},
		{"a Live? cell of restart for an interface that is recreated", thing(schema.Field{Name: "mtu", Type: schema.Int(1280, 9000), Default: 1500, Impact: schema.Recreate, Help: "h"}), good, "impact"},
		{"a Live? cell outside the vocabulary", thing(mtu()), strings.Replace(good, "| MVP | yes |", "| MVP | sometimes |", 1), "isn't yes, flap"},
		{"a size range that disagrees", thing(schema.Field{Name: "rs", Type: schema.Size(4096, 1<<20), Help: "h"}),
			oneRow("| rs | size 4K-2M | none | - | x | MVP | yes | |"), "range"},
		{"a rate range that disagrees", thing(schema.Field{Name: "r", Type: schema.Rate(1000, 1000000), Help: "h"}),
			oneRow("| r | rate 1k-2M | none | - | x | MVP | yes | |"), "range"},
		{"a minimum written as prose that disagrees", thing(schema.Field{Name: "n", Type: schema.Int(0, 10), Default: 1, Help: "h"}),
			oneRow("| n | int, 1 or more | 1 | - | x | MVP | yes | |"), "1 or more"},
		{"a Later row the schema has", thing(mtu()), strings.Replace(good, "| MVP | yes |", "| Later | yes |", 1), "is Later in the catalogue, and the schema has it"},
		{"a duration range that disagrees", thing(schema.Field{Name: "t", Type: schema.Duration(0, 1e9), Help: "h"}),
			"## /a/b\n\n" + header + "| t | duration, 10s-10m | none | - | x | MVP | yes | |\n", "range"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := Check(regOf(t, c.obj), write(t, c.catalog))
			if len(res.Failures) == 0 {
				t.Fatalf("should have failed: %+v", res)
			}
			if !strings.Contains(strings.Join(res.Failures, "\n"), c.want) {
				t.Fatalf("wrong failure, want %q: %v", c.want, res.Failures)
			}
		})
	}
}

// R13-B4: the positive controls for the tightened comparisons. The same shapes, agreeing, pass; an
// int with no range in its cell is listed, not failed.
func TestTightenedChecksAcceptWhatAgrees(t *testing.T) {
	pass := func(name string, f schema.Field, row string) Result {
		t.Helper()
		res := Check(regOf(t, thing(f)), write(t, oneRow(row)))
		if len(res.Failures) != 0 || res.Matched != 1 {
			t.Errorf("%s: %v matched %d", name, res.Failures, res.Matched)
		}
		return res
	}
	pass("recreate", schema.Field{Name: "x", Type: schema.Int(1, 9), Default: 1, Impact: schema.Recreate, Help: "h"}, "| x | int, 1-9 | 1 | - | x | MVP | recreate | |")
	pass("boot", schema.Field{Name: "x", Type: schema.Int(1, 9), Default: 1, Help: "h"}, "| x | int, 1-9 | 1 | - | x | MVP | boot | |")
	pass("size", schema.Field{Name: "x", Type: schema.Size(4096, 1<<20), Help: "h"}, "| x | size 4K-1M | none | - | x | MVP | yes | |")
	pass("rate", schema.Field{Name: "x", Type: schema.Rate(1000, 2000000), Help: "h"}, "| x | rate 1k-2M | none | - | x | MVP | yes | |")
	pass("a prose default that names it", schema.Field{Name: "x", Type: schema.Int(1, 9999), Default: 1500, Help: "h"}, "| x | int, 1-9999 | 1500 bytes, as the link carries | - | x | MVP | yes | |")
	pass("a minimum as prose", schema.Field{Name: "x", Type: schema.Int(1, 99), Default: 1, Help: "h"}, "| x | int, 1 or more | 1 | - | x | MVP | yes | |")
	res := pass("no range", schema.Field{Name: "x", Type: schema.Int(1, 99), Default: 1, Help: "h"}, "| x | int, seconds | 1 | - | x | MVP | yes | |")
	if len(res.Unranged) != 1 {
		t.Errorf("an int with no range should be listed: %v", res.Unranged)
	}
}

func TestLaterAndUnbuiltRowsAreExpectedForNow(t *testing.T) {
	cat := "## /a/b\n\n" + header + "| mtu | int, 1280-9000 | 1500 | mtu | x | MVP | yes | |\n" +
		"| ttl | int, 1-255 | 64 | ttl | x | Later | yes | |\n\n" +
		"## /c/d\n\n" + header + "| y | int, 1-2 | 1 | y | x | Later | yes | |\n"
	res := Check(regOf(t, thing(mtu())), write(t, cat))
	if len(res.Failures) != 0 {
		t.Fatalf("%v", res.Failures)
	}
	if len(res.LaterMissing) != 1 || res.LaterMissing[0].Name != "ttl" {
		t.Errorf("%+v", res.LaterMissing)
	}
	if len(res.NotYet) != 1 {
		t.Errorf("%+v", res.NotYet)
	}
}

// R13-B2: "implemented or listed as omitted". An MVP row of an object that isn't in the schema is a
// failure, whatever the milestone, unless the object is a known gap with a reason and a todo.
func TestUnbuiltMVPObjectsFailUnlessKnown(t *testing.T) {
	cat := "## /a/b\n\n" + header + "| mtu | int, 1280-9000 | 1500 | mtu | x | MVP | yes | |\n\n" +
		"## /c/d\n\n" + header + "| x | int, 1-2 | 1 | x | x | MVP | yes | |\n| y | int, 1-2 | 1 | y | x | Later | yes | |\n"
	reg := regOf(t, thing(mtu()))
	rows := write(t, cat)
	contains := func(res Result, want string) bool { return strings.Contains(strings.Join(res.Failures, "\n"), want) }

	res := CheckWith(reg, rows, nil, nil)
	if !contains(res, "/c/d has 1 MVP rows") {
		t.Fatalf("an unbuilt MVP object passed: %v", res.Failures)
	}
	ok := map[string]Gap{"/c/d": {Reason: "not built yet", Todo: "open-questions.md"}}
	if res = CheckWith(reg, rows, nil, ok); len(res.Failures) != 0 || len(res.Known) != 1 {
		t.Errorf("a known gap failed: %v %+v", res.Failures, res.Known)
	}
	// An entry without a reason, or without a todo, doesn't excuse anything.
	for _, g := range []Gap{{Todo: "t"}, {Reason: "  ", Todo: "t"}, {Reason: "r"}} {
		if res = CheckWith(reg, rows, nil, map[string]Gap{"/c/d": g}); !contains(res, "needs both a reason and a todo") {
			t.Errorf("%+v was accepted: %v", g, res.Failures)
		}
	}
	// A stale entry fails: nothing under it is MVP any more, or it isn't there.
	stale := map[string]Gap{"/c/d": ok["/c/d"], "/e/f": {Reason: "r", Todo: "t"}, "/a/b": {Reason: "r", Todo: "t"}}
	res = CheckWith(reg, rows, nil, stale)
	if !contains(res, `"/e/f" excuses no MVP row`) || !contains(res, `"/a/b" is in the schema now`) {
		t.Errorf("stale entries passed: %v", res.Failures)
	}
	// A milestone tag doesn't excuse it once the milestone is done, and waits while it isn't.
	late := strings.Replace(cat, "| x | int, 1-2 | 1 | x | x | MVP |", "| x | int, 1-2 | 1 | x | x | MVP (M7) |", 1)
	rows = write(t, late)
	if res = CheckWith(reg, rows, map[int]bool{7: true}, nil); !contains(res, "/c/d has 1 MVP (Mn) rows") {
		t.Errorf("M7 done, and the unbuilt object's MVP (M7) row passed: %v", res.Failures)
	}
	if res = CheckWith(reg, rows, map[int]bool{}, nil); len(res.Failures) != 0 || len(res.Waiting) != 1 {
		t.Errorf("M7 not done, and the row should wait: %v %+v", res.Failures, res.Waiting)
	}
	// One row of a built object can be a known gap too, and the entry goes stale when it is built.
	cat = "## /a/b\n\n" + header + "| mtu | int, 1280-9000 | 1500 | mtu | x | MVP | yes | |\n| ttl | int, 1-255 | 64 | ttl | x | MVP (M7) | yes | |\n"
	rows = write(t, cat)
	row := map[string]Gap{"/a/b ttl": {Reason: "r", Todo: "t"}}
	if res = CheckWith(reg, rows, map[int]bool{7: true}, nil); !contains(res, "ttl is MVP for M7") {
		t.Fatalf("%v", res.Failures)
	}
	if res = CheckWith(reg, rows, map[int]bool{7: true}, row); len(res.Failures) != 0 {
		t.Errorf("a known row gap failed: %v", res.Failures)
	}
	ttl := schema.Field{Name: "ttl", Type: schema.Int(1, 255), Default: 64, Impact: schema.Live, Help: "h"}
	if res = CheckWith(regOf(t, thing(mtu(), ttl)), rows, map[int]bool{7: true}, row); !contains(res, `"/a/b ttl" excuses no MVP row`) {
		t.Errorf("a built row's gap entry stayed: %v", res.Failures)
	}
}

// A-170: a row marked MVP (Mn) waits while milestone n isn't done, and fails like any MVP row once
// it is. A row of a shared table does the same, for the objects of its file.
func TestRowsWaitForTheirMilestone(t *testing.T) {
	cat := "## /a/b\n\n" + header + "| mtu | int, 1280-9000 | 1500 | mtu | x | MVP | yes | |\n" +
		"| ttl | int, 1-255 | 64 | ttl | x | MVP (M7) | yes | |\n\n" +
		"## Shared\n\n" + header + "| hops | int, 1-2 | 1 | x | x | MVP (M9) | yes | |\n"
	rows := write(t, cat)
	res := CheckDone(regOf(t, thing(mtu())), rows, map[int]bool{5: true, 6: true})
	if len(res.Failures) != 0 {
		t.Fatalf("a row waiting for M7 and M9, with only M5 and M6 done, failed: %v", res.Failures)
	}
	if len(res.Waiting) != 2 || res.Waiting[0].Name != "ttl" || res.Waiting[1].Name != "hops" {
		t.Errorf("waiting: %+v", res.Waiting)
	}
	res = CheckDone(regOf(t, thing(mtu())), rows, map[int]bool{7: true})
	if f := strings.Join(res.Failures, "\n"); len(res.Failures) != 1 || !strings.Contains(f, "ttl is MVP for M7, which Progress says is done") {
		t.Errorf("with M7 done, ttl should fail and hops wait: %v", res.Failures)
	}
	res = CheckDone(regOf(t, thing(mtu())), rows, map[int]bool{7: true, 9: true})
	if f := strings.Join(res.Failures, "\n"); len(res.Failures) != 2 || !strings.Contains(f, "shared setting hops is MVP for M9") {
		t.Errorf("with M9 done, the shared row should fail too: %v", res.Failures)
	}
	// Built, it passes whatever is done.
	hops := schema.Field{Name: "hops", Type: schema.Int(1, 2), Default: 1, Impact: schema.Live, Help: "h"}
	ttl := schema.Field{Name: "ttl", Type: schema.Int(1, 255), Default: 64, Impact: schema.Live, Help: "h"}
	res = CheckDone(regOf(t, thing(mtu(), ttl, hops)), rows, map[int]bool{7: true, 9: true})
	if len(res.Failures) != 0 || len(res.Waiting) != 0 {
		t.Errorf("built: %v %+v", res.Failures, res.Waiting)
	}
	// A tier the README doesn't define is refused, rather than read as nothing.
	res = Check(regOf(t, thing(mtu())), write(t, strings.Replace(cat, "MVP (M7)", "MVP, M7", 1)))
	if f := strings.Join(res.Failures, "\n"); !strings.Contains(f, `tier "MVP, M7"`) {
		t.Errorf("an unknown tier passed: %v", res.Failures)
	}
}

func TestParseTier(t *testing.T) {
	for in, want := range map[string]Tier{"MVP": {Name: "MVP"}, "Later": {Name: "Later"}, "Omit": {Name: "Omit"}, "Omitted": {Name: "Omit"},
		"MVP (M7)": {Name: "MVP", Milestone: 7}, "MVP (M12)": {Name: "MVP", Milestone: 12}} {
		if got, ok := ParseTier(in); !ok || got != want {
			t.Errorf("%q: %+v %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "M7", "MVP (7)", "Later (M7)", "MVP(M7)", "MVP (M7) yes"} {
		if got, ok := ParseTier(in); ok {
			t.Errorf("%q read as %+v", in, got)
		}
	}
}

// The real roadmap: M5 is done, M10 to M13 are "Built, merged", and M7 is only mostly built (R13-B3).
func TestDoneMilestonesReadsProgress(t *testing.T) {
	done, err := DoneMilestones(roadmap)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13} {
		if !done[n] {
			t.Errorf("M%d is done in Progress, and wasn't read as done: %v", n, done)
		}
	}
	if done[0] || done[7] || done[15] {
		t.Errorf("%v", done)
	}
}

// R13-B3: Progress is prose, so the words that mean done are fixed: a status that begins Done or Built.
func TestDoneMilestonesVocabulary(t *testing.T) {
	f := filepath.Join(t.TempDir(), "r.md")
	body := "| M1 | Done: x |\n| M2 | Built, merged on a date |\n| M3 | Built and merged |\n| M4 | Mostly built |\n| M5 | In progress |\n| M6 | Image pulls are limited. Built and merged |\n| M7 | Not built |\n"
	if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	done, err := DoneMilestones(f)
	if err != nil {
		t.Fatal(err)
	}
	for n, want := range map[int]bool{1: true, 2: true, 3: true, 4: false, 5: false, 6: false, 7: false} {
		if done[n] != want {
			t.Errorf("M%d: done is %v, want %v", n, done[n], want)
		}
	}
}

func TestUniformFieldsNeedNoRow(t *testing.T) {
	// Every collection row has comment and disabled, whether or not its table lists them.
	o := &schema.Object{Path: "/a/b", Title: "T", Help: "H", Fields: []schema.Field{mtu()}}
	res := Check(regOf(t, o), write(t, "## /a/b\n\n"+header+"| mtu | int, 1280-9000 | 1500 | mtu | x | MVP | yes | |\n"))
	if len(res.Failures) != 0 {
		t.Fatalf("%v", res.Failures)
	}
}

// The fake objects aren't in the catalogue, so they must fail: a guard against them ever
// being registered in the product, and proof the check works against real files.
func TestFakeObjectsFailAgainstTheRealCatalogue(t *testing.T) {
	rows, err := Parse(specDir)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := schema.NewRegistry(fake.Objects())
	if err != nil {
		t.Fatal(err)
	}
	if res := Check(reg, rows); len(res.Failures) == 0 {
		t.Fatal("objects that aren't in the catalogue passed")
	}
}

func TestProductRegistryHasNoTestObjects(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range reg.Paths() {
		if strings.HasPrefix(p, "/test/") {
			t.Errorf("%s is in the product registry", p)
		}
	}
	if reg.Object("/system/identity") == nil {
		t.Error("/system/identity should be in the product registry")
	}
}

func TestSplitRow(t *testing.T) {
	got := splitRow(`| a | b \| c | d |`)
	if len(got) != 3 || got[1] != "b | c" {
		t.Fatalf("%q", got)
	}
}

func TestSplitNames(t *testing.T) {
	for in, want := range map[string][]string{
		"mtu":             {"mtu"},
		"above, below":    {"above", "below"},
		"`old-value`":     {"old-value"},
		"None":            nil,
		"some prose here": nil,
		"":                nil,
	} {
		if got := splitNames(in); !slices.Equal(got, want) {
			t.Errorf("%q: %v, want %v", in, got, want)
		}
	}
}
