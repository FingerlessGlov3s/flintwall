package commit_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

func exportText(t *testing.T, b *testbox.Box, a commit.Actor, o commit.TextExportOptions) string {
	t.Helper()
	text, err := b.Engine.ExportTextWith(a, o)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func importText(t *testing.T, b *testbox.Box, a commit.Actor, text string, merge bool) (string, *commit.CandidateDiff) {
	t.Helper()
	c := b.Candidate(a)
	if _, err := b.Engine.ImportText(a, c, text, commit.TextImportOptions{Merge: merge}); err != nil {
		t.Fatalf("import: %v\n%s", err, text)
	}
	d, err := b.Engine.Diff(a, c)
	if err != nil {
		t.Fatal(err)
	}
	return c, d
}

func richConfig(t *testing.T, b *testbox.Box, a commit.Actor) {
	t.Helper()
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400), "alias": `an "uplink", with a comma`})
	b.Add(a, c, fake.Policy.Path, F{"name": "p1", "action": "drop", "source-range": "2001:db8::1-2001:db8::9"})
	b.Add(a, c, fake.Policy.Path, F{"name": "p2", "action": "drop"})
	b.Add(a, c, fake.Route.Path, F{"dst": "192.0.2.0/24", "via": "tun0"})
	b.Set(a, c, "/test/daemon", "", F{"log-level": "debug"})
	b.Set(a, c, system.Identity.Path, "", F{"name": "box-a"})
	b.Add(a, c, system.UserPath, F{"name": "alice", "group": "full", "allowed-address": []any{"192.0.2.0/24", "2001:db8::/32"}, "password": "Pw-" + strings.Repeat("x7", 8)})
	b.MustApply(a, c)
}

// T-CLI-7: an export re-imported on the same box is an empty diff, against one changed by hand,
// which gives exactly that change.
func TestTextExportRoundTrip(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("root")
	richConfig(t, b, a)
	text := exportText(t, b, a, commit.TextExportOptions{})
	if !strings.HasPrefix(text, "# Flintwall config, schema version") || !strings.Contains(text, "box box-a") {
		t.Errorf("header: %s", text)
	}
	if strings.Contains(text, "Pw-") || !strings.Contains(text, "password=secret:") {
		t.Errorf("a secret's value, or no reference:\n%s", text)
	}
	if !strings.Contains(text, "# node-specific: name\n/system/identity set name=box-a") {
		t.Errorf("node-specific mark:\n%s", text)
	}
	_, d := importText(t, b, a, text, false)
	if len(d.Rows) != 0 {
		t.Fatalf("re-importing the export: %+v\n%s", d.Rows, text)
	}

	// The control: one field changed by hand is exactly one change, and other spellings of
	// the same address are none.
	changed := strings.Replace(text, "mtu=1400", "mtu=1380", 1)
	changed = strings.Replace(changed, "dst=2001:db8:1::/48", "dst=2001:DB8:0001:0::/48", 1)
	if changed == text {
		t.Fatal("the edit didn't apply")
	}
	_, d = importText(t, b, a, changed, false)
	if len(d.Rows) != 1 || d.Rows[0].Path != fake.Link.Path || len(d.Rows[0].Fields) != 1 || d.Rows[0].Fields[0].Name != "mtu" {
		t.Fatalf("one field changed: %+v", d.Rows)
	}

	// A line removed is a row removed: the file decides what exists.
	without := strings.Replace(text, "/test/policy add name=p2 action=drop\n", "", 1)
	_, d = importText(t, b, a, without, false)
	if len(d.Rows) != 1 || d.Rows[0].Op != "remove" {
		t.Fatalf("a row left out: %+v", d.Rows)
	}

	// Reordered rules are a move, and in order.
	swapped := strings.Replace(without, "/test/policy add name=p1", "/test/policy add name=p2 action=drop\n/test/policy add name=p1", 1)
	c, d := importText(t, b, a, swapped, false)
	if len(d.Rows) == 0 {
		t.Fatal("a reorder made no diff")
	}
	view, _ := b.Engine.View(a, c)
	rows := view.Rows(fake.Policy.Path)
	if len(rows) != 2 || rows[0].Get("name").Str() != "p2" {
		t.Errorf("order after import: %v", rows)
	}
}

// A subtree's export replaces only the subtree, and merge removes nothing.
func TestTextImportSubtreeAndMerge(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("root")
	richConfig(t, b, a)
	sub := exportText(t, b, a, commit.TextExportOptions{Path: "/test/policy"})
	if strings.Contains(sub, "/test/link") || !strings.Contains(sub, "# subtree /test/policy") {
		t.Fatalf("subtree export:\n%s", sub)
	}
	_, d := importText(t, b, a, sub, false)
	if len(d.Rows) != 0 {
		t.Fatalf("a subtree re-imported: %+v", d.Rows)
	}
	// With one rule gone from the file, only that rule goes, and nothing outside the subtree.
	cut := strings.Replace(sub, "/test/policy add name=p2 action=drop\n", "", 1)
	_, d = importText(t, b, a, cut, false)
	if len(d.Rows) != 1 || d.Rows[0].Op != "remove" || d.Rows[0].Path != fake.Policy.Path {
		t.Fatalf("subtree import: %+v", d.Rows)
	}
	// A line outside the subtree its header names is refused.
	c := b.Candidate(a)
	if _, err := b.Engine.ImportText(a, c, sub+"/test/link add name=lan9\n", commit.TextImportOptions{}); err == nil {
		t.Error("a line outside the subtree was taken")
	}
	// merge: a snippet adds and sets, and removes nothing.
	_, d = importText(t, b, a, "/test/link add name=lan1 mtu=1500\n/test/link add name=wan0 mtu=1300\n", true)
	ops := map[string]string{}
	for _, r := range d.Rows {
		ops[r.Op+" "+r.Path] = r.Path
	}
	if len(d.Rows) != 2 || ops["add "+fake.Link.Path] == "" || ops["update "+fake.Link.Path] == "" {
		t.Fatalf("merge: %+v", d.Rows)
	}
	// The same snippet without merge would remove the rest, as the control.
	_, d = importText(t, b, a, "# Flintwall config, by hand\n/test/link add name=lan1 mtu=1500\n", false)
	removes := 0
	for _, r := range d.Rows {
		if r.Op == "remove" {
			removes++
		}
	}
	if removes == 0 {
		t.Error("a whole-config import of a snippet removed nothing")
	}
}

func TestTextImportRefusals(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("root")
	b.Base(a)
	c := b.Candidate(a)
	for name, text := range map[string]string{
		"unknown object":  "/test/nothing add name=x\n",
		"unknown field":   "/test/link add name=x colour=red\n",
		"bad value":       "/test/link add name=x mtu=lots\n",
		"bad reference":   "/test/tunnel add name=t parent=nowhere\n",
		"not an export":   "/test/link set wan0 mtu=1400\n",
		"unclosed quote":  "/test/link add name=\"x\n",
		"a view":          "/system/user/session add id=x\n",
		"a secret's text": "/system/user add name=bob group=read allowed-address=192.0.2.0/24 password=hunter2-is-bad\n",
	} {
		if _, err := b.Engine.ImportText(a, c, text, commit.TextImportOptions{}); err == nil {
			t.Errorf("%s: accepted", name)
		} else if name == "a secret's text" && strings.Contains(err.Error(), "hunter2") {
			t.Errorf("the refusal quotes a secret: %v", err)
		}
	}
	// A whole-config import of something that isn't an export would remove everything.
	if _, err := b.Engine.ImportText(a, c, "/test/link add name=x\n", commit.TextImportOptions{}); err == nil {
		t.Error("a file with no export header replaced the config")
	}
	// The control: the same lines done right are taken.
	if _, err := b.Engine.ImportText(a, c, "/test/link add name=x mtu=1400\n", commit.TextImportOptions{Merge: true}); err != nil {
		t.Errorf("a good line: %v", err)
	}
}

// A-141: show-secrets writes the value in the clear for backup-secrets, the plain export never
// does, and importing the clear export on a box with no such secret stores the value again.
func TestExportShowSecretsRoundTrip(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("root")
	b.Base(a)
	c := b.Candidate(a)
	const plain = "correct horse battery 2001:db8::1"
	b.Set(a, c, fake.Tunnel.Path, "tun0", F{"peer-key": plain})
	b.MustApply(a, c)

	quoted := schema.QuoteWord(plain, false)
	if text := exportText(t, b, a, commit.TextExportOptions{}); strings.Contains(text, plain) || strings.Contains(text, commit.ClearSecretsBanner) {
		t.Errorf("a plain export holds the value or the banner:\n%s", text)
	}
	clear := exportText(t, b, a, commit.TextExportOptions{ShowSecrets: true})
	if !strings.HasPrefix(clear, commit.ClearSecretsBanner+"\n") || !strings.Contains(clear, "peer-key="+quoted) {
		t.Fatalf("show-secrets export:\n%s", clear)
	}

	// The audit entry says who and how many, never the value.
	aud, err := b.Engine.AuditEntries(a, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range aud {
		if e.Event == "config.export" && strings.Contains(e.Detail, "show-secrets, 1 secrets") {
			found = true
		}
		if strings.Contains(e.Detail+e.New+e.Old, "horse") {
			t.Errorf("audit entry holds the value: %+v", e)
		}
	}
	if !found {
		t.Error("no audit entry for the show-secrets export")
	}

	// Without backup-secrets: refused, nothing written, a denied entry; a plain export is the control.
	lowly := commit.Actor{User: "bob", Via: "ssh", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true}}
	if out, err := b.Engine.ExportTextWith(lowly, commit.TextExportOptions{ShowSecrets: true}); err == nil || out != "" {
		t.Errorf("show-secrets without backup-secrets: %q, %v", out, err)
	}
	if _, err := b.Engine.ExportTextWith(lowly, commit.TextExportOptions{}); err != nil {
		t.Errorf("control: plain export for the same user: %v", err)
	}
	// Importing it needs the permission too.
	if _, err := b.Engine.ImportText(lowly, b.Candidate(a), clear, commit.TextImportOptions{}); err == nil {
		t.Error("a clear import without backup-secrets went through")
	}

	// Another box: the import stores the value, and exporting it in the clear gives it back.
	b2 := testbox.New(t)
	a2 := b2.Session("root")
	b2.Base(a2)
	c2 := b2.Candidate(a2)
	if _, err := b2.Engine.ImportText(a2, c2, clear, commit.TextImportOptions{}); err != nil {
		t.Fatalf("import: %v", err)
	}
	b2.MustApply(a2, c2)
	back := exportText(t, b2, a2, commit.TextExportOptions{ShowSecrets: true})
	if !strings.Contains(back, "peer-key="+quoted) {
		t.Errorf("the value didn't arrive:\n%s", back)
	}
	if plainBack := exportText(t, b2, a2, commit.TextExportOptions{}); strings.Contains(plainBack, "horse") || !strings.Contains(plainBack, "peer-key=secret:") {
		t.Errorf("after the import it should be a reference again:\n%s", plainBack)
	}
}
