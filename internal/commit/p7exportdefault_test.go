package commit_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

var keylessSwitch = schema.Object{
	Path: "/test/switchable", Title: "Switchable rules", Help: "An ordered path with no key and a field with a default.",
	Kind: schema.Ordered,
	Fields: []schema.Field{
		{Name: "src", Type: schema.Prefix, Impact: schema.Live, Group: "General", Help: "Source prefix."},
		{Name: "disabled", Type: schema.Bool, Default: false, Impact: schema.Live, Group: "General", Help: "Turned off."},
	},
}

// The box's own export imports as no change after a field was set back to its default by hand.
// A keyed row, a row with no key, both families. The control is a real change of one field, which is
// one update, and the export before the hand-setting, which was no change already.
func TestExportOfAFieldSetBackToItsDefaultImportsAsNoChange(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&keylessSwitch}})
	root := b.Session("root")
	b.Base(root)
	c := b.Candidate(root)
	b.Set(root, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.Add(root, c, keylessSwitch.Path, F{"src": "192.0.2.0/24"})
	b.Add(root, c, keylessSwitch.Path, F{"src": "2001:db8::/32"})
	b.MustApply(root, c)
	same := func(what string) {
		t.Helper()
		text, err := b.Engine.ExportText(root)
		if err != nil {
			t.Fatal(err)
		}
		_, d := importText(t, b, root, text, false)
		if len(d.Rows) != 0 {
			t.Fatalf("%s: the export imported again is %+v\n%s", what, d.Rows, text)
		}
	}
	same("before any hand-setting")

	// Turn each keyless row off and on again, and put the keyed row's mtu back to the default.
	_, cfg := b.Engine.Running()
	c = b.Candidate(root)
	for _, r := range cfg.Rows(keylessSwitch.Path) {
		b.Set(root, c, keylessSwitch.Path, r.ID, F{"disabled": true})
	}
	b.MustApply(root, c)
	_, cfg = b.Engine.Running()
	c = b.Candidate(root)
	for _, r := range cfg.Rows(keylessSwitch.Path) {
		b.Set(root, c, keylessSwitch.Path, r.ID, F{"disabled": false})
	}
	b.Set(root, c, fake.Link.Path, "wan0", F{"mtu": num(1500)})
	b.MustApply(root, c)
	_, cfg = b.Engine.Running()
	stored := false
	for _, r := range cfg.Rows(keylessSwitch.Path) {
		stored = stored || r.Get("disabled").String() == "false"
	}
	if !stored {
		t.Fatal("the hand-set default is not stored: this test does not reach the finding")
	}
	ids := map[string]bool{}
	for _, r := range cfg.Rows(keylessSwitch.Path) {
		ids[r.ID] = true
	}
	same("after the hand-setting")
	_, now := b.Engine.Running()
	for _, r := range now.Rows(keylessSwitch.Path) {
		if !ids[r.ID] {
			t.Errorf("row %s is new", r.ID)
		}
	}

	// Control: a real change is one update.
	text, _ := b.Engine.ExportText(root)
	changed := strings.Replace(text, "mtu=1500", "mtu=1450", 1)
	if changed == text {
		t.Fatalf("no mtu in the export:\n%s", text)
	}
	_, d := importText(t, b, root, changed, false)
	if len(d.Rows) != 1 || d.Rows[0].Op != "update" {
		t.Errorf("a changed mtu: %+v", d.Rows)
	}
	_ = commit.TextImportOptions{}
}
