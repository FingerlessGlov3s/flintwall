package commit_test

import (
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema/system"
)

// An import that names a path its actor can neither read nor write is refused whether or not
// the line matches what is running, so it can't be used to test a guess. The control is a path the
// actor may write, and the actor's own export going back in.
func TestImportNamingAnUnreadablePathIsRefusedWhateverItSays(t *testing.T) {
	b, root, _ := p5Box(t)
	olga := p5Group(t, b, root, "linkers", "olga", []string{"/test/link:read,write"}, []string{"commit"})
	for _, merge := range []bool{true, false} {
		name := "replace"
		if merge {
			name = "merge"
		}
		for _, line := range []string{
			"/system/identity set name=box-p5",       // the running value: used to be accepted
			"/system/identity set name=other",        // another one: always refused
			"/system/user add name=olga",             // her own name
			"/system/user add name=nobody",           // a name nobody has
			"/test/daemon set log-level=debug",       // the running value
			"/test/daemon set log-level=info",        // not the running one
			"/test/tunnel add name=tun0 parent=wan0", // a path she can't read, the row exists
		} {
			c := b.Candidate(olga)
			text := line + "\n"
			if !merge {
				text = "# Flintwall config\n" + text
			}
			_, err := b.Engine.ImportText(olga, c, text, commit.TextImportOptions{Merge: merge})
			if problemCode(err) != "E-PERM" {
				t.Errorf("%s: %q: %v, want E-PERM", name, line, err)
			}
			if n := pending(t, b, olga, c); n != 0 {
				t.Errorf("%s: %q staged %d changes", name, line, n)
			}
			b.Engine.Discard(olga, c)
		}
	}

	// The JSON import: the daemon singleton with its own value, and with another.
	doc := exportJSON(t, b, root)
	for _, v := range []string{"debug", "info"} {
		c := b.Candidate(olga)
		d := docEdit(t, doc, func(objs map[string]any) { docSet(t, objs, fake.Daemon.Path, "", "log-level", v) })
		_, err := b.Engine.Import(olga, c, d, commit.ImportOptions{})
		if problemCode(err) != "E-PERM" {
			t.Errorf("json log-level=%s: %v, want E-PERM", v, err)
		}
		b.Engine.Discard(olga, c)
	}

	// Controls: a path she may write is taken, in both routes, and her own export goes back in.
	c := b.Candidate(olga)
	if _, err := b.Engine.ImportText(olga, c, "/test/link add name=newlink mtu=1400\n", commit.TextImportOptions{Merge: true}); err != nil {
		t.Errorf("control: a link she may write: %v", err)
	}
	if pending(t, b, olga, c) == 0 {
		t.Error("control: nothing staged for the link")
	}
	b.Engine.Discard(olga, c)
	c = b.Candidate(olga)
	own, err := b.Engine.Export(olga, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(own), system.UserPath) {
		t.Fatal("control: her export holds a path she can't read")
	}
	if _, err := b.Engine.Import(olga, c, own, commit.ImportOptions{}); err != nil {
		t.Errorf("control: her own export: %v", err)
	}
}

// A merge import that names a field with its default value puts it back to that value when
// the row holds another, as the direct set does. The control is the direct set staging one change, and
// a row that already holds the default staging nothing.
func TestMergeImportCanPutAFieldBackToItsDefault(t *testing.T) {
	b, root, _ := p5Box(t) // the daemon's log-level is debug, its default is info
	c := b.Candidate(root)
	if _, _, err := b.Engine.Set(root, c, fake.Daemon.Path, "", F{"log-level": "info"}, false); err != nil || pending(t, b, root, c) != 1 {
		t.Fatalf("control: the direct set: %v, %d pending", err, pending(t, b, root, c))
	}
	b.Engine.Discard(root, c)

	c = b.Candidate(root)
	if _, err := b.Engine.ImportText(root, c, "/test/daemon set log-level=info\n", commit.TextImportOptions{Merge: true}); err != nil {
		t.Fatal(err)
	}
	if n := pending(t, b, root, c); n != 1 {
		t.Errorf("the merge import of the default staged %d changes, want 1", n)
	}
	b.Engine.Discard(root, c)

	// Control: where the row already holds the default there is nothing to change.
	c = b.Candidate(root)
	b.Set(root, c, fake.Daemon.Path, "", F{"log-level": "info"})
	b.MustApply(root, c)
	c = b.Candidate(root)
	if _, err := b.Engine.ImportText(root, c, "/test/daemon set log-level=info\n", commit.TextImportOptions{Merge: true}); err != nil {
		t.Fatal(err)
	}
	if n := pending(t, b, root, c); n != 0 {
		t.Errorf("control: the import of the value already held staged %d changes", n)
	}
}

// A-2934: a text import places the rows it adds or re-keys ahead of every published row of
// an ordered path, as an add does, whichever mode it runs in. Expected order: the file's rows, then
// the published rows by publication. Six rows, so an order left to random key tails would match by
// chance about once in 700.
func TestTextImportKeepsPublishedRowsLast(t *testing.T) {
	b, a, _ := grantBox(t, F{"publish-policies": true})
	names := func() []string {
		_, cfg := b.Engine.Running()
		var out []string
		for _, r := range b.Engine.EffectiveView(cfg).Rows(fake.Policy.Path) {
			out = append(out, r.Get("name").Str())
		}
		return out
	}
	c := b.Candidate(a)
	b.Add(a, c, fake.Policy.Path, F{"name": "first", "action": "lookup"})
	b.Add(a, c, fake.Policy.Path, F{"name": "second", "action": "drop"})
	b.MustApply(a, c)
	for _, n := range []string{"pub1", "pub2", "pub3"} {
		if _, err := b.Engine.ManagedPublish(bg, owner("vpn"), fake.Policy.Path, F{"name": n, "action": "lookup"}); err != nil {
			t.Fatal(err)
		}
	}
	line := func(n, act string) string { return "/test/policy add name=" + n + " action=" + act + "\n" }

	// Merge: six new rows after what is there.
	var snippet string
	for i := 1; i <= 6; i++ {
		snippet += line("late"+string(rune('0'+i)), "drop")
	}
	c = b.Candidate(a)
	if _, err := b.Engine.ImportText(a, c, snippet, commit.TextImportOptions{Merge: true}); err != nil {
		t.Fatal(err)
	}
	b.MustApply(a, c)
	want := []string{"first", "second", "late1", "late2", "late3", "late4", "late5", "late6", "pub1", "pub2", "pub3"}
	if got := names(); !slices.Equal(got, want) {
		t.Errorf("after the merge import:\n got %v\nwant %v", got, want)
	}

	// Replace: the file puts a row at the top, so every row of the path is placed again.
	out, err := b.Engine.ExportText(a)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(out, "/test/policy add", line("zero", "drop")+"/test/policy add", 1)
	c = b.Candidate(a)
	if _, err := b.Engine.ImportText(a, c, text, commit.TextImportOptions{}); err != nil {
		t.Fatal(err)
	}
	b.MustApply(a, c)
	want = []string{"zero", "first", "second", "late1", "late2", "late3", "late4", "late5", "late6", "pub1", "pub2", "pub3"}
	if got := names(); !slices.Equal(got, want) {
		t.Errorf("after the replace import:\n got %v\nwant %v", got, want)
	}
}
