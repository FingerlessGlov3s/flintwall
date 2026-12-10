package commit_test

import (
	"bytes"
	"encoding/json"
	"flintwall.org/flintwall/internal/backup"
	"fmt"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/testbox"
)

// A config exported at schema version 2, in JSON and in text, comes in on this build with the change a
// version 3 export of the same config makes, and no other: the renamed fields set in the old words are
// the same settings in the new ones (A-3466). Every renamed field of the objects this box has is set,
// the switches both ways. The control is the version 3 export, which changes what the old one does.
func TestV2ExportsImportAsV3(t *testing.T) {
	// The real objects the box does not already have, so a reference from one to another resolves.
	have, err := testbox.Registry()
	if err != nil {
		t.Fatal(err)
	}
	var more []*schema.Object
	for _, o := range all.Objects() {
		if have.Object(o.Path) == nil {
			more = append(more, o)
		}
	}
	// A staged import is compared with the one written in the new words, in both forms.
	type pair struct{ name, v2, v3 string }
	v2json := `{"format":"flintwall-config","schema-version":2,"objects":{
	 "/system/service/ssh":[{"id":"singleton","fields":{"enabled":false}}],
	 "/system/console":[{"id":"singleton","fields":{"idle-timeout":"none","sysrq":"off"}}],
	 "/system/shell":[{"id":"singleton","fields":{"idle-timeout":"none"}}],
	 "/system/settings":[{"id":"singleton","fields":{"smt":"off","module-lock":"no"}}],
	 "/system/update":[{"id":"singleton","fields":{"channel":"off","download-rate":"none"}}]}}`
	v3json := `{"format":"flintwall-config","schema-version":3,"objects":{
	 "/system/service/ssh":[{"id":"singleton","fields":{"disabled":true}}],
	 "/system/console":[{"id":"singleton","fields":{"idle-timeout":"unlimited","sysrq":"no"}}],
	 "/system/shell":[{"id":"singleton","fields":{"idle-timeout":"unlimited"}}],
	 "/system/settings":[{"id":"singleton","fields":{"smt":false,"module-lock":false}}],
	 "/system/update":[{"id":"singleton","fields":{"channel":"none","download-rate":"unlimited"}}]}}`
	v2text := `# Flintwall config, schema version 2, box flintwall, revision 1 (running), 2026-11-16T09:30:00Z
/system/service/ssh set enabled=no
/system/console set idle-timeout=none sysrq=off
/system/shell set idle-timeout=none
/system/settings set smt=off module-lock=no
/system/update set channel=off download-rate=none
`
	v3text := `# Flintwall config, schema version 3, box flintwall, revision 1 (running), 2026-11-16T09:30:00Z
/system/service/ssh set disabled=yes
/system/console set idle-timeout=unlimited sysrq=no
/system/shell set idle-timeout=unlimited
/system/settings set smt=no module-lock=no
/system/update set channel=none download-rate=unlimited
`
	// The old settings, as a v2 box read them, in the new words: ssh off.
	diffOf := func(name string, run func(b *testbox.Box, a commit.Actor, c string) error) string {
		t.Helper()
		b := testbox.NewWith(t, testbox.With{Objects: more})
		a := b.Session("root")
		c := b.Candidate(a)
		if err := run(b, a, c); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		d, err := b.Engine.Diff(a, c)
		if err != nil {
			t.Fatal(err)
		}
		rows := d.Rows
		out, _ := json.Marshal(rows)
		if len(rows) == 0 {
			t.Fatalf("%s staged nothing", name)
		}
		return string(out)
	}
	imp := func(data string) func(b *testbox.Box, a commit.Actor, c string) error {
		return func(b *testbox.Box, a commit.Actor, c string) error {
			_, err := b.Engine.Import(a, c, []byte(data), commit.ImportOptions{})
			return err
		}
	}
	txt := func(data string) func(b *testbox.Box, a commit.Actor, c string) error {
		return func(b *testbox.Box, a commit.Actor, c string) error {
			_, err := b.Engine.ImportText(a, c, data, commit.TextImportOptions{Merge: true})
			return err
		}
	}
	want := diffOf("v3 json", imp(v3json))
	for _, c := range []pair{{"v2 json", v2json, ""}} {
		if got := diffOf(c.name, imp(c.v2)); got != want {
			t.Errorf("%s stages\n%s\nand the v3 export stages\n%s", c.name, got, want)
		}
	}
	if got := diffOf("v3 text", txt(v3text)); got != want {
		t.Errorf("v3 text stages\n%s\nand v3 json stages\n%s", got, want)
	}
	if got := diffOf("v2 text", txt(v2text)); got != want {
		t.Errorf("v2 text stages\n%s\nand v3 json stages\n%s", got, want)
	}
	// What the staged config says, read, both forms: the switches turned the right way round.
	for _, run := range []func(*testbox.Box, commit.Actor, string) error{imp(v2json), txt(v2text)} {
		b := testbox.NewWith(t, testbox.With{Objects: more})
		a := b.Session("root")
		c := b.Candidate(a)
		if err := run(b, a, c); err != nil {
			t.Fatal(err)
		}
		view, err := b.Engine.View(a, c)
		if err != nil {
			t.Fatal(err)
		}
		get := func(path, field string) string {
			r, _ := view.Row(path, schema.SingletonID)
			return r.Get(field).String()
		}
		for _, k := range []struct{ path, field, want string }{
			{"/system/service/ssh", "disabled", "true"}, {"/system/console", "sysrq", `"no"`},
			{"/system/settings", "smt", "false"}, {"/system/update", "channel", `"none"`},
		} {
			if got := get(k.path, k.field); got != k.want {
				t.Errorf("%s %s: %s, want %s", k.path, k.field, got, k.want)
			}
		}
	}
	// The control: a word this build does not know is refused rather than guessed, in both forms.
	b := testbox.NewWith(t, testbox.With{Objects: more})
	a := b.Session("root")
	bad := strings.Replace(v2text, "sysrq=off", "sysrq=sometimes", 1)
	if _, err := b.Engine.ImportText(a, b.Candidate(a), bad, commit.TextImportOptions{Merge: true}); err == nil {
		t.Error("an unknown sysrq word was accepted")
	}
	badJSON := strings.Replace(v2json, `"sysrq":"off"`, `"sysrq":"sometimes"`, 1)
	if _, err := b.Engine.Import(a, b.Candidate(a), []byte(badJSON), commit.ImportOptions{}); err == nil {
		t.Error("an unknown sysrq word was accepted in JSON")
	}
	_ = fmt.Sprint
}

// A backup file a box wrote at schema version 2 is restored by this build, and what restore-preview
// stages is the version 3 form of it: the inverted switches and the new words, read from the staged
// candidate. The control is the same file at version 3, which stages the same.
func TestV2BackupRestoresAsV3(t *testing.T) {
	cfg := func(ver int, ssh, console string) []byte {
		return []byte(fmt.Sprintf(`{"format":"flintwall-config","schema-version":%d,"objects":{
		 "/system/service/ssh":[{"id":"singleton","fields":{%s}}],
		 "/system/console":[{"id":"singleton","fields":{%s}}]}}`, ver, ssh, console))
	}
	staged := func(ver int, doc []byte) (ssh, sysrq, idle string) {
		t.Helper()
		b := testbox.New(t)
		a := b.Session("root")
		h := backup.Header{Box: "old", SchemaVersion: ver, Revision: 3, Time: b.Clock.Now()}
		data, err := backup.Seal(h, backup.Payload{Config: doc, Personal: &backup.Personal{}}, "a long enough passphrase")
		if err != nil {
			t.Fatal(err)
		}
		c := b.Candidate(a)
		res, err := b.Engine.RestoreBackup(a, c, bytes.NewReader(data), "a long enough passphrase", false)
		if err != nil {
			t.Fatalf("version %d: %v", ver, err)
		}
		if _, ok := res["candidate"]; !ok {
			t.Fatalf("no candidate: %v", res)
		}
		view, err := b.Engine.View(a, c)
		if err != nil {
			t.Fatal(err)
		}
		r, _ := view.Row("/system/service/ssh", schema.SingletonID)
		k, _ := view.Row("/system/console", schema.SingletonID)
		return r.Get("disabled").String(), k.Get("sysrq").String(), k.Get("idle-timeout").String()
	}
	ssh2, sysrq2, idle2 := staged(2, cfg(2, `"enabled":false`, `"sysrq":"off","idle-timeout":"none"`))
	ssh3, sysrq3, idle3 := staged(3, cfg(3, `"disabled":true`, `"sysrq":"no","idle-timeout":"unlimited"`))
	if ssh2 != "true" || sysrq2 != `"no"` || idle2 != `"unlimited"` {
		t.Errorf("the version 2 backup stages disabled=%s sysrq=%s idle-timeout=%s", ssh2, sysrq2, idle2)
	}
	if ssh2 != ssh3 || sysrq2 != sysrq3 || idle2 != idle3 {
		t.Errorf("version 2 stages (%s %s %s) and version 3 stages (%s %s %s)", ssh2, sysrq2, idle2, ssh3, sysrq3, idle3)
	}
	// enabled=true, the other value: ssh stays running, so disabled is no.
	if got, _, _ := staged(2, cfg(2, `"enabled":true`, `"sysrq":"safe"`)); got != "false" {
		t.Errorf("enabled=true staged disabled=%s", got)
	}
}
