package commit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox"
)

// A-2890 to A-2896: every route a change takes into a candidate is held to
// what a direct edit asks of the same row, the path rule is asked again at commit, and what a report
// or a diff shows is held to the read rules. Each refusal has a control on the same box that is taken.

// p5Group adds a group with these path rules and permissions, and a user in it allowed from both
// families, and returns the user's actor as the core makes it for a web login.
func p5Group(t *testing.T, b *testbox.Box, root commit.Actor, group, user string, rules, perms []string) commit.Actor {
	t.Helper()
	c := b.Candidate(root)
	b.Add(root, c, system.GroupPath, F{"name": group, "path-rules": strs(rules...), "permissions": strs(perms...)})
	b.MustApply(root, c)
	addUser(t, b, root, user, group, newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	return b.Engine.ActorForSession(user)
}

// p5Box is the base config with a named box, a daemon set away from its default, an IPv4 route beside
// the base's IPv6 one, and a tunnel key, so every kind of path has something in it.
func p5Box(t *testing.T) (*testbox.Box, commit.Actor, map[string]string) {
	t.Helper()
	b := testbox.New(t)
	root := b.Session("root")
	ids := b.Base(root)
	c := b.Candidate(root)
	b.Set(root, c, system.Identity.Path, "", F{"name": "box-p5"})
	b.Set(root, c, fake.Daemon.Path, "", F{"log-level": "debug"})
	b.Set(root, c, fake.Tunnel.Path, "tun0", F{"peer-key": "winter2026-tunnel-key"})
	ids["route4"] = b.Add(root, c, fake.Route.Path, F{"dst": "198.51.100.0/24", "via": "tun0"})
	b.MustApply(root, c)
	return b, root, ids
}

// docEdit changes a JSON export: f gets its objects, path to rows, each row {id, pos, fields}.
func docEdit(t *testing.T, doc []byte, f func(objs map[string]any)) []byte {
	t.Helper()
	var top map[string]any
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	if err := dec.Decode(&top); err != nil {
		t.Fatal(err)
	}
	f(top["objects"].(map[string]any))
	out, err := json.Marshal(top)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// docSet sets one field of a row of a JSON export, a singleton's when id is "".
func docSet(t *testing.T, objs map[string]any, path, id, field string, v any) {
	t.Helper()
	rows, _ := objs[path].([]any)
	for _, r := range rows {
		row := r.(map[string]any)
		if id == "" || row["id"] == id {
			row["fields"].(map[string]any)[field] = v
			return
		}
	}
	if id == "" {
		objs[path] = append(rows, map[string]any{"id": schema.SingletonID, "fields": map[string]any{field: v}})
		return
	}
	t.Fatalf("no row %s %s in the document", path, id)
}

func exportJSON(t *testing.T, b *testbox.Box, a commit.Actor) []byte {
	t.Helper()
	doc, err := b.Engine.Export(a, "")
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func problemPaths(err error) []string {
	var ce *commit.Error
	if !errors.As(err, &ce) {
		return nil
	}
	var out []string
	for _, p := range ce.Problems {
		out = append(out, p.Code+" "+p.Path)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func pending(t *testing.T, b *testbox.Box, a commit.Actor, c string) int {
	t.Helper()
	info, err := b.Engine.CandidateInfoOf(a, c)
	if err != nil {
		t.Fatal(err)
	}
	return info.Pending
}

// A JSON import and a text import in replace mode are held to the group's write rule for
// every row they change, removals included. Rows of both families are among those refused.
func TestImportHeldToWriteRules(t *testing.T) {
	b, root, ids := p5Box(t)
	olga := p5Group(t, b, root, "linkers", "olga", []string{"/:read", "/test/link:read,write"}, []string{"commit"})

	// Controls: olga may write a link and nothing else, by the direct route.
	c := b.Candidate(olga)
	if _, _, err := b.Engine.Set(olga, c, fake.Daemon.Path, "", F{"log-level": "info"}, false); problemCode(err) != "E-PERM" {
		t.Fatalf("control: a direct write to the daemon: %v", err)
	}
	if _, _, err := b.Engine.Set(olga, c, fake.Link.Path, "wan0", F{"mtu": num(1400)}, false); err != nil {
		t.Fatalf("control: a direct write to a link: %v", err)
	}
	if err := b.Engine.Discard(olga, c); err != nil {
		t.Fatal(err)
	}

	doc := exportJSON(t, b, root)
	cases := map[string]struct {
		edit func(objs map[string]any)
		want string
	}{
		"singletons": {func(o map[string]any) {
			docSet(t, o, fake.Daemon.Path, "", "log-level", "info")
			docSet(t, o, system.Identity.Path, "", "name", "box-taken")
		}, "E-PERM " + fake.Daemon.Path},
		"an IPv6 route's tunnel": {func(o map[string]any) { docSet(t, o, fake.Route.Path, ids["route"], "distance", 200) }, "E-PERM " + fake.Route.Path},
		"an IPv4 route's tunnel": {func(o map[string]any) { docSet(t, o, fake.Route.Path, ids["route4"], "distance", 200) }, "E-PERM " + fake.Route.Path},
		"a group": {func(o map[string]any) {
			rows := o[system.GroupPath].([]any)
			for _, r := range rows {
				row := r.(map[string]any)
				if row["fields"].(map[string]any)["name"] == "linkers" {
					row["fields"].(map[string]any)["path-rules"] = []any{"/:read,write"}
				}
			}
		}, "E-PERM " + system.GroupPath},
		"a removal": {func(o map[string]any) { delete(o, fake.Route.Path) }, "E-PERM " + fake.Route.Path},
	}
	for name, tc := range cases {
		c := b.Candidate(olga)
		_, err := b.Engine.Import(olga, c, docEdit(t, doc, tc.edit), commit.ImportOptions{})
		if got := problemPaths(err); !slices.Contains(got, tc.want) {
			t.Errorf("%s: the import was not refused on its path: %v (%v)", name, got, err)
		}
		if n := pending(t, b, olga, c); n != 0 {
			t.Errorf("%s: a refused import left %d changes staged", name, n)
		}
	}

	// The control: the same export with only a link changed is taken and commits.
	c = b.Candidate(olga)
	if _, err := b.Engine.Import(olga, c, docEdit(t, doc, func(o map[string]any) { docSet(t, o, fake.Link.Path, ids["wan0"], "mtu", 1380) }),
		commit.ImportOptions{}); err != nil {
		t.Fatalf("control: a link changed by import: %v", err)
	}
	if n := pending(t, b, olga, c); n != 1 {
		t.Errorf("control: %d changes staged, want 1", n)
	}
	b.MustApply(olga, c)
	_, run := b.Engine.Running()
	if r, _ := run.Row(fake.Link.Path, ids["wan0"]); r.Get("mtu").Int() != 1380 {
		t.Errorf("control: mtu is %v", r.Get("mtu"))
	}

	// The text import in replace mode: a file with only the links removes every other row olga can
	// read, and none of them is hers to write.
	full := exportText(t, b, olga, commit.TextExportOptions{})
	var links []string
	for _, l := range strings.Split(full, "\n") {
		if strings.HasPrefix(l, "# Flintwall config") || strings.HasPrefix(l, fake.Link.Path+" ") {
			links = append(links, l)
		}
	}
	c = b.Candidate(olga)
	_, err := b.Engine.ImportText(olga, c, strings.Join(links, "\n")+"\n", commit.TextImportOptions{})
	if got := problemPaths(err); !slices.Contains(got, "E-PERM "+fake.Route.Path) || !slices.Contains(got, "E-PERM "+fake.Tunnel.Path) {
		t.Errorf("a text file of links only removed what olga can't write: %v", got)
	}
	if n := pending(t, b, olga, c); n != 0 {
		t.Errorf("a refused text import left %d changes staged", n)
	}
	// The control: her whole export with one link changed is one change.
	c = b.Candidate(olga)
	if _, err := b.Engine.ImportText(olga, c, strings.Replace(full, "mtu=1380", "mtu=1370", 1), commit.TextImportOptions{}); err != nil {
		t.Fatalf("control: the whole text export with a link changed: %v", err)
	}
	if n := pending(t, b, olga, c); n != 1 {
		t.Errorf("control: %d changes staged by the text import, want 1", n)
	}
}

// An import takes a stored secret's reference for a field only where a direct write would
// (A-1488): another field's secret is refused in the JSON import and in a text import in merge mode.
func TestImportHeldToSecretBinding(t *testing.T) {
	b, root, ids := p5Box(t)
	uid := addUser(t, b, root, "alice", "full", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	pwRef := rowSecretRef(t, b, system.UserPath, uid, "password")
	keyRef := rowSecretRef(t, b, fake.Tunnel.Path, ids["tun0"], "peer-key")
	tom := p5Group(t, b, root, "tunnelers", "tom", []string{"/:read", "/test/tunnel:read,write"}, []string{"commit"})

	// Control: the direct write of the password's reference is E-SECRET-1.
	c := b.Candidate(tom)
	if _, _, err := b.Engine.Set(tom, c, fake.Tunnel.Path, "tun0", F{"peer-key": F{"secret-ref": pwRef}}, false); problemCode(err) != "E-SECRET-1" {
		t.Fatalf("control: the direct write: %v", err)
	}
	doc := exportJSON(t, b, tom)
	c = b.Candidate(tom)
	_, err := b.Engine.Import(tom, c, docEdit(t, doc, func(o map[string]any) { docSet(t, o, fake.Tunnel.Path, ids["tun0"], "peer-key", pwRef) }),
		commit.ImportOptions{})
	if got := problemPaths(err); !slices.Contains(got, "E-SECRET-1 "+fake.Tunnel.Path) {
		t.Errorf("the JSON import took a password's reference for a tunnel key: %v", got)
	}
	if err != nil && strings.Contains(err.Error(), pwRef) {
		t.Errorf("the refusal quotes the reference: %v", err)
	}
	c = b.Candidate(tom)
	_, err = b.Engine.ImportText(tom, c, "/test/tunnel add name=tun0 parent=wan0 peer-endpoint=[2001:db8::2]:51820 peer-key="+pwRef+"\n",
		commit.TextImportOptions{Merge: true})
	if got := problemPaths(err); !slices.Contains(got, "E-SECRET-1 "+fake.Tunnel.Path) {
		t.Errorf("the text import in merge mode took a password's reference: %v", got)
	}
	// Controls: the tunnel key's own reference on a new tunnel, as a row copy, is taken by both, and
	// the export re-imported unchanged is no change.
	c = b.Candidate(tom)
	if _, err := b.Engine.ImportText(tom, c, "/test/tunnel add name=tun1 parent=wan0 peer-endpoint=198.51.100.2:51820 peer-key="+keyRef+"\n",
		commit.TextImportOptions{Merge: true}); err != nil {
		t.Errorf("control: the key's own reference on a copy: %v", err)
	}
	c = b.Candidate(tom)
	if _, err := b.Engine.Import(tom, c, doc, commit.ImportOptions{}); err != nil || pending(t, b, tom, c) != 0 {
		t.Errorf("control: tom's own export re-imported: %v, %d changes", err, pending(t, b, tom, c))
	}
}

// sealed makes a secrets block for a JSON export: refs to values, under a passphrase.
func sealed(t *testing.T, pass string, values map[string]string) map[string]any {
	t.Helper()
	key, err := store.NewPassKey(pass)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	for ref, v := range values {
		s, err := key.Seal(ref, []byte(v))
		if err != nil {
			t.Fatal(err)
		}
		out[ref] = s
	}
	return map[string]any{"salt": key.Salt, "values": out}
}

func withSecrets(t *testing.T, doc []byte, block map[string]any) []byte {
	t.Helper()
	var top map[string]any
	if err := json.Unmarshal(doc, &top); err != nil {
		t.Fatal(err)
	}
	top["secrets"] = block
	out, err := json.Marshal(top)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func secretStored(b *testbox.Box, ref string) bool {
	_, err := os.Stat(filepath.Join(b.Dir, "secrets", strings.TrimPrefix(ref, schema.SecretRefPrefix)+".json"))
	return err == nil
}

// The JSON import's secrets block needs backup-secrets, and answers the same for an existing
// reference whatever its value, unless the actor may read everything (and so could export it).
func TestImportSecretsBlock(t *testing.T) {
	b, root, ids := p5Box(t)
	keyRef := rowSecretRef(t, b, fake.Tunnel.Path, ids["tun0"], "peer-key")
	const pass = "olga's own export passphrase"
	newRef := schema.SecretRefPrefix + schema.NewID()

	olga := p5Group(t, b, root, "linkers", "olga", []string{"/:read", "/test/link:read,write"}, []string{"commit"})
	doc := exportJSON(t, b, olga)
	for _, guess := range []string{"summer2026-tunnel-key", "winter2026-tunnel-key"} {
		c := b.Candidate(olga)
		_, err := b.Engine.Import(olga, c, withSecrets(t, doc, sealed(t, pass, map[string]string{keyRef: guess})), commit.ImportOptions{Passphrase: pass})
		if problemCode(err) != "E-PERM" || !strings.Contains(err.Error(), "backup-secrets") {
			t.Errorf("a secrets block with no backup-secrets (%s): %v", guess, err)
		}
	}
	c := b.Candidate(olga)
	if _, err := b.Engine.Import(olga, c, withSecrets(t, doc, sealed(t, pass, map[string]string{newRef: "any value at all"})), commit.ImportOptions{Passphrase: pass}); err == nil {
		t.Error("a new value went into the store with no backup-secrets")
	}
	if secretStored(b, newRef) {
		t.Error("a refused import stored a value")
	}
	// Control: the same document with no secrets block is taken.
	if _, err := b.Engine.Import(olga, b.Candidate(olga), doc, commit.ImportOptions{}); err != nil {
		t.Errorf("control: no secrets block: %v", err)
	}

	// With backup-secrets but not every path readable: the wrong and the right value give one answer,
	// nothing is compared or replaced, and a new reference is stored.
	pia := p5Group(t, b, root, "keepers", "pia", []string{"/test:read", "/system/identity:read", "/test/link:read,write"}, []string{"commit", "backup-secrets"})
	pdoc := exportJSON(t, b, pia)
	var answers []string
	for _, guess := range []string{"summer2026-tunnel-key", "winter2026-tunnel-key"} {
		c := b.Candidate(pia)
		res, err := b.Engine.Import(pia, c, withSecrets(t, pdoc, sealed(t, pass, map[string]string{keyRef: guess})), commit.ImportOptions{Passphrase: pass})
		var probs []schema.Problem
		if res != nil {
			probs = res.Problems
		}
		a, _ := json.Marshal(probs)
		answers = append(answers, string(a)+" "+problemCode(err)+" "+errString(err))
	}
	if answers[0] != answers[1] || strings.Contains(answers[0], "different") {
		t.Errorf("a wrong and a right guess answer differently:\n%s\n%s", answers[0], answers[1])
	}
	if text := exportText(t, b, root, commit.TextExportOptions{ShowSecrets: true}); !strings.Contains(text, "winter2026-tunnel-key") {
		t.Error("the stored value changed")
	}
	c = b.Candidate(pia)
	if _, err := b.Engine.Import(pia, c, withSecrets(t, pdoc, sealed(t, pass, map[string]string{newRef: "a value of pia's own"})), commit.ImportOptions{Passphrase: pass}); err != nil {
		t.Errorf("a new reference with backup-secrets: %v", err)
	}
	if !secretStored(b, newRef) {
		t.Error("the new reference was not stored")
	}

	// Root reads everything: a different value is refused and the right one taken, as before, and a
	// document that fails on one entry stores none of the others.
	other := schema.SecretRefPrefix + schema.NewID()
	rdoc := exportJSON(t, b, root)
	c = b.Candidate(root)
	if _, err := b.Engine.Import(root, c, withSecrets(t, rdoc, sealed(t, pass, map[string]string{keyRef: "summer2026-tunnel-key", other: "fresh"})),
		commit.ImportOptions{Passphrase: pass}); err == nil {
		t.Error("root: a different value under an existing reference was taken")
	}
	if secretStored(b, other) {
		t.Error("root: a failed import stored the entry before the bad one")
	}
	if _, err := b.Engine.Import(root, c, withSecrets(t, rdoc, sealed(t, pass, map[string]string{keyRef: "winter2026-tunnel-key"})),
		commit.ImportOptions{Passphrase: pass}); err != nil {
		t.Errorf("root: the right value: %v", err)
	}
}

// A commit's, a dry run's and a rollback's report holds only what the actor may read. The
// values looked for are an IPv6 and an IPv4 prefix and the box's name, none of which olga can read.
func TestReportsHeldToReadRules(t *testing.T) {
	b, root, ids := p5Box(t)
	before, _ := b.Engine.Running()
	c := b.Candidate(root)
	b.Set(root, c, system.Identity.Path, "", F{"name": "box-hidden"})
	b.Add(root, c, fake.Route.Path, F{"dst": "2001:db8:77::/48", "via": "tun0"})
	b.Add(root, c, fake.Route.Path, F{"dst": "203.0.113.0/24", "via": "tun0"})
	b.Set(root, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(root, c)
	olga := p5Group(t, b, root, "linkers", "olga", []string{"/test/link:read,write"}, []string{"commit", "rollback"})
	for _, p := range []string{system.Identity.Path, fake.Route.Path, system.UserPath} {
		if olga.CanRead(p) {
			t.Fatalf("control: olga reads %s", p)
		}
	}
	secrets := []string{"box-hidden", "2001:db8:77::", "203.0.113.0", "secret:"}

	// Control: root's dry run of the rollback shows those rows.
	rep, err := b.Engine.Rollback(context.Background(), root, before, "", []string{"W-USER-2"}, true)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	for _, s := range secrets[:3] {
		if !strings.Contains(string(raw), s) {
			t.Fatalf("control: root's report has no %q:\n%s", s, raw)
		}
	}
	rep, err = b.Engine.Rollback(context.Background(), olga, before, "", []string{"W-USER-2"}, true)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(rep)
	for _, s := range secrets {
		if strings.Contains(string(raw), s) {
			t.Errorf("olga's rollback report holds %q:\n%s", s, raw)
		}
	}
	if rep.Withheld == 0 || rep.Status != commit.StatusOK || len(rep.Plan) == 0 {
		t.Errorf("olga's report: status %s, withheld %d, plan %d steps: %s", rep.Status, rep.Withheld, len(rep.Plan), raw)
	}
	for _, op := range rep.Plan {
		if op.Object != "" || op.Detail != "" {
			t.Errorf("a plan step with its object: %+v", op)
		}
	}
	for _, r := range rep.Rows {
		if !olga.CanRead(r.Path) {
			t.Errorf("a row of %s in olga's report", r.Path)
		}
	}
	// Her own readable row is still there: the link's mtu goes back.
	if !slices.ContainsFunc(rep.Rows, func(r schema.RowDiff) bool { return r.Path == fake.Link.Path && r.ID == ids["wan0"] }) {
		t.Errorf("olga's report lost her own readable row: %s", raw)
	}

	// Her own commit: the link change is shown, with nothing withheld.
	c = b.Candidate(olga)
	b.Set(olga, c, fake.Link.Path, "wan0", F{"mtu": num(1300)})
	rep = b.Commit(olga, c, func(r *commit.Request) { r.DryRun = true })
	if len(rep.Rows) != 1 || rep.Withheld != 0 || len(rep.Plan) == 0 {
		t.Errorf("olga's own dry run: rows %v, withheld %d, plan %v", rep.Rows, rep.Withheld, rep.Plan)
	}
}

// A reader of part of the config who imports their own export stages nothing, and a
// candidate's diff shows a staged row they can't read as withheld rather than leaving it out.
func TestImportOfOwnExportAndWithheldDiff(t *testing.T) {
	b, root, _ := p5Box(t)
	olga := p5Group(t, b, root, "linkers", "olga", []string{"/test/link:read,write"}, []string{"commit"})
	doc := exportJSON(t, b, olga)
	if strings.Contains(string(doc), fake.Route.Path) {
		t.Fatalf("control: olga's export holds a path she can't read")
	}
	c := b.Candidate(olga)
	if _, err := b.Engine.Import(olga, c, doc, commit.ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	if n := pending(t, b, olga, c); n != 0 {
		t.Errorf("olga's own export re-imported stages %d changes", n)
	}
	text := exportText(t, b, olga, commit.TextExportOptions{})
	c = b.Candidate(olga)
	if _, err := b.Engine.ImportText(olga, c, text, commit.TextImportOptions{}); err != nil {
		t.Fatal(err)
	}
	if n := pending(t, b, olga, c); n != 0 {
		t.Errorf("olga's own text export re-imported stages %d changes", n)
	}
	// Control: a link left out of her file is a removal she sees.
	c = b.Candidate(olga)
	if _, err := b.Engine.Import(olga, c, docEdit(t, doc, func(o map[string]any) { delete(o, fake.Link.Path) }), commit.ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	if d, _ := b.Engine.Diff(olga, c); d == nil || d.Pending == 0 {
		t.Error("control: a link left out of her file is no change")
	}

	// Rights narrowed after staging: the staged row is still in her diff, withheld.
	wide := p5Group(t, b, root, "wide", "wes", []string{"/:read,write"}, []string{"commit"})
	c = b.Candidate(wide)
	b.Set(wide, c, system.Identity.Path, "", F{"name": "box-wes"})
	rc := b.Candidate(root)
	b.Set(root, rc, system.UserPath, "wes", F{"group": "linkers"})
	b.MustApply(root, rc)
	narrow := b.Engine.ActorForSession("wes")
	d, err := b.Engine.Diff(narrow, c)
	if err != nil {
		t.Fatal(err)
	}
	if d.Pending != 1 || len(d.Rows) != 1 || !d.Rows[0].Withheld || d.Rows[0].Path != system.Identity.Path || len(d.Rows[0].Fields) != 0 {
		t.Errorf("the narrowed diff: %+v", d)
	}
	if raw, _ := json.Marshal(d); strings.Contains(string(raw), "box-wes") {
		t.Errorf("the withheld row shows its value: %s", raw)
	}
}

// The path rule is asked again at commit, with the rights the committer has then, and a
// removed user's candidates are not a new user's of the same name.
func TestCommitAsksThePathRuleAgain(t *testing.T) {
	b, root, _ := p5Box(t)
	p5Group(t, b, root, "linkers", "lin", []string{"/:read", "/test/link:read,write"}, []string{"commit"})
	bob := p5Group(t, b, root, "wide", "bob", []string{"/:read,write"}, []string{"commit"})
	c := b.Candidate(bob)
	b.Set(bob, c, system.Identity.Path, "", F{"name": "box-bob"})
	link := b.Candidate(bob)
	b.Set(bob, link, fake.Link.Path, "wan0", F{"mtu": num(1280)})
	rc := b.Candidate(root)
	b.Set(root, rc, system.UserPath, "bob", F{"group": "linkers"})
	b.MustApply(root, rc)
	bob = b.Engine.ActorForSession("bob")
	// Control: the direct write is refused now.
	if _, _, err := b.Engine.Set(bob, b.Candidate(bob), system.Identity.Path, "", F{"name": "box-x"}, false); problemCode(err) != "E-PERM" {
		t.Fatalf("control: bob's direct write: %v", err)
	}
	rep := b.Commit(bob, c)
	if rep.Status == commit.StatusApplied || !slices.ContainsFunc(rep.Problems, func(p schema.Problem) bool { return p.Code == "E-PERM" }) {
		t.Errorf("a candidate staged with wider rights committed: %s %v", rep.Status, rep.Problems)
	}
	if _, run := b.Engine.Running(); run.Snapshot().Objects[system.Identity.Path][0].Fields["name"].Str() == "box-bob" {
		t.Error("the name changed")
	}
	// Control: his link change, inside his rights now, commits.
	b.MustApply(bob, link)

	// A removed user's candidates go with the row, and a new user of the name has none.
	wide := p5Group(t, b, root, "wide2", "dan", []string{"/:read,write"}, []string{"commit"})
	dc := b.Candidate(wide)
	b.Set(wide, dc, fake.Daemon.Path, "", F{"log-level": "info"})
	rc = b.Candidate(root)
	if _, err := b.Engine.Remove(root, rc, system.UserPath, "dan"); err != nil {
		t.Fatal(err)
	}
	b.MustApply(root, rc)
	if !slices.ContainsFunc(b.Audit(), func(e store.AuditEntry) bool { return e.Event == "candidate.discard" && strings.Contains(e.Detail, dc) }) {
		t.Error("no audit entry for the removed user's candidate")
	}
	addUser(t, b, root, "dan", "linkers", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	dan := b.Engine.ActorForSession("dan")
	if list := b.Engine.Candidates(dan); len(list) != 0 {
		t.Errorf("the new dan has the old dan's candidates: %v", list)
	}
	if rep := b.Commit(dan, dc); rep.Status == commit.StatusApplied {
		t.Error("the new dan committed the old dan's candidate")
	}
	// Control: a user who keeps their row keeps their candidates through a commit by someone else.
	keep := b.Candidate(bob)
	b.Set(bob, keep, fake.Link.Path, "wan0", F{"mtu": num(1290)})
	rc = b.Candidate(root)
	b.Set(root, rc, system.Identity.Path, "", F{"name": "box-other"})
	b.MustApply(root, rc)
	if !slices.ContainsFunc(b.Engine.Candidates(bob), func(i commit.CandidateInfo) bool { return i.ID == keep }) {
		t.Error("control: bob lost a candidate to someone else's commit")
	}
}

// An immutable field is held by the import and by the commit, not only by Set.
func TestImmutableHeldByImportAndCommit(t *testing.T) {
	b, root, _ := p5Box(t)
	addUser(t, b, root, "tess", "full", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	c := b.Candidate(root)
	tok, _, err := b.Engine.Add(root, c, system.TokenPath, F{"name": "t1", "user": "tess", "scope": strs("/test:read"), "allowed-from": strs("192.0.2.0/24", "2001:db8::/32")}, commit.Placement{})
	if err != nil {
		t.Fatal(err)
	}
	b.MustApply(root, c)
	// Control: Set refuses it, as the box's own (the computed flag speaks before the immutable one).
	if _, _, err := b.Engine.Set(root, b.Candidate(root), system.TokenPath, "t1", F{"token-id": "AAAAAAAAAAAAAAAA"}, false); problemCode(err) != "E-COMPUTED" {
		t.Fatalf("control: Set of token-id: %v", err)
	}
	doc := exportJSON(t, b, root)
	for field, v := range map[string]any{"token-id": "AAAAAAAAAAAAAAAA", "created": "1999-01-01T00:00:00Z"} {
		c := b.Candidate(root)
		_, err := b.Engine.Import(root, c, docEdit(t, doc, func(o map[string]any) { docSet(t, o, system.TokenPath, tok, field, v) }), commit.ImportOptions{})
		if got := problemPaths(err); !slices.Contains(got, "E-IMMUTABLE "+system.TokenPath) {
			t.Errorf("an import changed %s: %v", field, got)
		}
	}
	// Control: a mutable field of the same row by import is taken.
	c = b.Candidate(root)
	if _, err := b.Engine.Import(root, c, docEdit(t, doc, func(o map[string]any) { docSet(t, o, system.TokenPath, tok, "comment", "a note") }), commit.ImportOptions{}); err != nil {
		t.Errorf("control: comment by import: %v", err)
	}

	// At commit: a change that reached a candidate by a route that asked nothing is refused there.
	c = b.Candidate(root)
	v, _ := schema.Matching(16, `^[A-Z2-7]{16}$`, "").Normalize("BBBBBBBBBBBBBBBB")
	if err := commit.StageRawForTest(b.Engine, root, c, system.TokenPath, tok, map[string]schema.Value{"token-id": v}); err != nil {
		t.Fatal(err)
	}
	if rep := b.Commit(root, c); rep.Status == commit.StatusApplied || !slices.ContainsFunc(rep.Problems, func(p schema.Problem) bool { return p.Code == "E-IMMUTABLE" }) {
		t.Errorf("a commit changed token-id: %s %v", rep.Status, rep.Problems)
	}
	// Control: the same route with a mutable field commits.
	c = b.Candidate(root)
	note, _ := schema.String(256).Normalize("staged raw")
	if err := commit.StageRawForTest(b.Engine, root, c, system.TokenPath, tok, map[string]schema.Value{"comment": note}); err != nil {
		t.Fatal(err)
	}
	b.MustApply(root, c)
}

// The import asks a token row what Add asks (SECUSER-3): a user's own token needs no user-admin, and
// another user's does. A personal object is refused whoever imports it.
func TestImportTokenAndPersonalRows(t *testing.T) {
	b, root, _ := p5Box(t)
	addUser(t, b, root, "alice", "full", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	olga := p5Group(t, b, root, "tokeners", "olga", []string{"/:read", "/system/user/api-token:read,write"}, []string{"commit"})
	_, run := b.Engine.Running()
	userID := func(name string) string {
		for _, r := range run.Rows(system.UserPath) {
			if r.Get("name").Str() == name {
				return r.ID
			}
		}
		t.Fatalf("no user %s", name)
		return ""
	}
	token := func(user string) func(o map[string]any) {
		return func(o map[string]any) {
			rows, _ := o[system.TokenPath].([]any)
			o[system.TokenPath] = append(rows, map[string]any{"id": schema.NewID(), "fields": map[string]any{"name": "t-" + user, "user": userID(user),
				"scope": []any{"/test:read"}, "allowed-from": []any{"192.0.2.0/24", "2001:db8::/32"}, "expires": "2027-01-01T00:00:00Z"}})
		}
	}
	doc := exportJSON(t, b, olga)
	// Control: the direct route refuses alice's token and takes olga's own.
	c := b.Candidate(olga)
	if _, _, err := b.Engine.Add(olga, c, system.TokenPath, F{"name": "x", "user": "alice", "scope": strs("/test:read"), "allowed-from": strs("192.0.2.0/24")}, commit.Placement{}); problemCode(err) != "E-PERM" {
		t.Fatalf("control: a direct add of alice's token: %v", err)
	}
	c = b.Candidate(olga)
	_, err := b.Engine.Import(olga, c, docEdit(t, doc, token("alice")), commit.ImportOptions{})
	if got := problemPaths(err); !slices.Contains(got, "E-PERM "+system.TokenPath) {
		t.Errorf("an import added another user's token: %v", got)
	}
	c = b.Candidate(olga)
	if _, err := b.Engine.Import(olga, c, docEdit(t, doc, token("olga")), commit.ImportOptions{}); err != nil {
		t.Errorf("an import of olga's own token: %v", err)
	}
	// A personal object's row, by root too.
	rdoc := exportJSON(t, b, root)
	c = b.Candidate(root)
	_, err = b.Engine.Import(root, c, docEdit(t, rdoc, func(o map[string]any) { docSet(t, o, system.PreferencesPath, "", "density", "comfortable") }), commit.ImportOptions{})
	if got := problemPaths(err); !slices.Contains(got, "E-PERSONAL "+system.PreferencesPath) {
		t.Errorf("an import staged a personal row: %v (%v)", got, err)
	}
}
