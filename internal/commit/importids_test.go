package commit_test

import (
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/testbox"
)

// T-MCP-13, A-5748 (MCP-25, option B): a JSON import keeps the box's own ids. The box's tunnel, its two routes and its
// link are removed and made again (same names and keys, new ids), as a box whose rows were deleted and added
// does, and the export from before is imported. The policy: every row the file names by a key the box has
// keeps the box's id, references in the file (a route's tunnel, the tunnel's link) are rewritten to the
// box's ids, and the only change staged is the one field the file holds differently. A re-import of the
// box's own export stages nothing, both families' routes included. Controls: before the import the box's ids
// differ from the file's, and a row of a name the box does not have is added under the file's id.
func TestJSONImportKeepsTheBoxsIDs(t *testing.T) {
	b, root, ids := p5Box(t)
	doc := exportJSON(t, b, root)

	// Re-import of the box's own export: nothing staged.
	c := b.Candidate(root)
	if _, err := b.Engine.Import(root, c, doc, commit.ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	if n := pending(t, b, root, c); n != 0 {
		t.Errorf("a re-import of the box's own export staged %d changes", n)
	}
	b.Engine.Discard(root, c)

	// The rows made again: new ids, the same keys, the tunnel's endpoint changed.
	c = b.Candidate(root)
	for _, p := range []struct{ path, sel string }{{fake.Route.Path, ids["route"]}, {fake.Route.Path, ids["route4"]}, {fake.Tunnel.Path, ids["tun0"]}, {fake.Link.Path, ids["wan0"]}} {
		if _, err := b.Engine.Remove(root, c, p.path, p.sel); err != nil {
			t.Fatal(err)
		}
	}
	b.MustApply(root, c)
	c = b.Candidate(root)
	now := map[string]string{}
	now["wan0"] = b.Add(root, c, fake.Link.Path, testbox.F{"name": "wan0"})
	now["tun0"] = b.Add(root, c, fake.Tunnel.Path, testbox.F{"name": "tun0", "parent": "wan0", "peer-endpoint": "[2001:db8::9]:51820"})
	now["route"] = b.Add(root, c, fake.Route.Path, testbox.F{"dst": "2001:db8:1::/48", "via": "tun0"})
	now["route4"] = b.Add(root, c, fake.Route.Path, testbox.F{"dst": "198.51.100.0/24", "via": "tun0"})
	b.MustApply(root, c)
	for k := range now {
		if now[k] == ids[k] {
			t.Fatalf("control: %s has the file's id after it was made again", k)
		}
	}

	// The old export, with a link of a new name added to it.
	extra := "01J00000000000000000000X01"
	doc = docEdit(t, doc, func(objs map[string]any) {
		objs[fake.Link.Path] = append(objs[fake.Link.Path].([]any), map[string]any{"id": extra, "fields": map[string]any{"name": "wan9"}})
	})
	c = b.Candidate(root)
	if _, err := b.Engine.Import(root, c, doc, commit.ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	view, err := b.Engine.View(root, c)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct{ name, path string }{{"wan0", fake.Link.Path}, {"tun0", fake.Tunnel.Path}, {"route", fake.Route.Path}, {"route4", fake.Route.Path}} {
		if _, ok := view.Row(x.path, now[x.name]); !ok {
			t.Errorf("%s does not keep the box's id after the import", x.name)
		}
		if _, ok := view.Row(x.path, ids[x.name]); ok {
			t.Errorf("%s is staged under the file's id", x.name)
		}
	}
	tun, _ := view.Row(fake.Tunnel.Path, now["tun0"])
	if tun.Get("parent").Str() != now["wan0"] || tun.Get("peer-endpoint").Str() != "[2001:db8::2]:51820" {
		t.Errorf("the tunnel: parent %s (want the box's link %s), endpoint %s (want the file's)", tun.Get("parent").Str(), now["wan0"], tun.Get("peer-endpoint").Str())
	}
	for _, r := range []string{"route", "route4"} {
		if row, _ := view.Row(fake.Route.Path, now[r]); row.Get("via").Str() != now["tun0"] {
			t.Errorf("%s's tunnel is %s, want the box's %s", r, row.Get("via").Str(), now["tun0"])
		}
	}
	if _, ok := view.Row(fake.Link.Path, extra); !ok {
		t.Error("control: a link of a name the box does not have is not added under the file's id")
	}
	// Two changes: the tunnel's endpoint and the new link. Removing and adding the rows would be eight.
	if n := pending(t, b, root, c); n != 2 {
		t.Errorf("the import staged %d changes, want 2 (the tunnel's endpoint and the new link)", n)
	}
	b.MustApply(root, c)
}
