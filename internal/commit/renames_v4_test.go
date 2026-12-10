package commit_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/testbox"
)

// A config exported at schema version 3, in JSON and in text, comes in on this build as the version 4
// export of the same config does (A-3602, A-3603): the three switches under their new names, and none in
// place of never. The control is the version 4 export, which stages what the old ones must.
func TestV3ExportsImportAsV4(t *testing.T) {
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
	v3json := `{"format":"flintwall-config","schema-version":3,"objects":{
	 "/system/console":[{"id":"singleton","fields":{"serial-enabled":false,"display-enabled":false,"serial-port":"ttyS1"}}],
	 "/system/backup":[{"id":"singleton","fields":{"schedule-enabled":true,"schedule-interval":"12h"}}],
	 "/system/disk":[{"id":"singleton","fields":{"scrub-schedule":"never"}}],
	 "/system/disk/health":[{"id":"singleton","fields":{"smart-short-test":"never","smart-long-test":"daily 05:00"}}]}}`
	v4json := `{"format":"flintwall-config","schema-version":4,"objects":{
	 "/system/console":[{"id":"singleton","fields":{"serial":false,"display":false,"serial-port":"ttyS1"}}],
	 "/system/backup":[{"id":"singleton","fields":{"schedule":true,"schedule-interval":"12h"}}],
	 "/system/disk":[{"id":"singleton","fields":{"scrub-schedule":"none"}}],
	 "/system/disk/health":[{"id":"singleton","fields":{"smart-short-test":"none","smart-long-test":"daily 05:00"}}]}}`
	v3text := `# Flintwall config, schema version 3, box flintwall, revision 1 (running), 2026-11-16T09:30:00Z
/system/console set serial-enabled=no display-enabled=no serial-port=ttyS1
/system/backup set schedule-enabled=yes schedule-interval=12h
/system/disk set scrub-schedule=never
/system/disk/health set smart-short-test=never smart-long-test="daily 05:00"
`
	v4text := `# Flintwall config, schema version 4, box flintwall, revision 1 (running), 2026-11-16T09:30:00Z
/system/console set serial=no display=no serial-port=ttyS1
/system/backup set schedule=yes schedule-interval=12h
/system/disk set scrub-schedule=none
/system/disk/health set smart-short-test=none smart-long-test="daily 05:00"
`
	run := func(name string, f func(b *testbox.Box, a commit.Actor, c string) error) (string, *testbox.Box, commit.Actor, string) {
		t.Helper()
		b := testbox.NewWith(t, testbox.With{Objects: more})
		a := b.Session("root")
		c := b.Candidate(a)
		if err := f(b, a, c); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		d, err := b.Engine.Diff(a, c)
		if err != nil {
			t.Fatal(err)
		}
		if len(d.Rows) == 0 {
			t.Fatalf("%s staged nothing", name)
		}
		out, _ := json.Marshal(d.Rows)
		return string(out), b, a, c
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
	want, _, _, _ := run("v4 json", imp(v4json))
	for name, f := range map[string]func(*testbox.Box, commit.Actor, string) error{
		"v3 json": imp(v3json), "v4 text": txt(v4text), "v3 text": txt(v3text),
	} {
		if got, _, _, _ := run(name, f); got != want {
			t.Errorf("%s stages\n%s\nand the v4 json stages\n%s", name, got, want)
		}
	}
	// What the staged config says, read: the switches keep their values under the new names.
	for _, f := range []func(*testbox.Box, commit.Actor, string) error{imp(v3json), txt(v3text)} {
		_, b, a, c := run("read", f)
		view, err := b.Engine.View(a, c)
		if err != nil {
			t.Fatal(err)
		}
		get := func(path, field string) string {
			r, _ := view.Row(path, schema.SingletonID)
			return r.Get(field).String()
		}
		for _, k := range []struct{ path, field, want string }{
			{"/system/console", "serial", "false"}, {"/system/console", "display", "false"},
			{"/system/backup", "schedule", "true"}, {"/system/disk", "scrub-schedule", `"none"`},
			{"/system/disk/health", "smart-short-test", `"none"`}, {"/system/disk/health", "smart-long-test", `"daily 05:00"`},
		} {
			if got := get(k.path, k.field); got != k.want {
				t.Errorf("%s %s: %s, want %s", k.path, k.field, got, k.want)
			}
		}
	}
	// The controls. The old word under a version 4 header is refused, as is the old name; and the same
	// words under the version 3 header are not.
	b := testbox.NewWith(t, testbox.With{Objects: more})
	a := b.Session("root")
	for _, bad := range []string{
		strings.Replace(v4text, "scrub-schedule=none", "scrub-schedule=never", 1),
		strings.Replace(v4text, "serial=no", "serial-enabled=no", 1),
	} {
		if _, err := b.Engine.ImportText(a, b.Candidate(a), bad, commit.TextImportOptions{Merge: true}); err == nil {
			t.Errorf("a version 4 text with an old word was accepted:\n%s", bad)
		}
	}
	if _, err := b.Engine.Import(a, b.Candidate(a), []byte(strings.Replace(v4json, `"scrub-schedule":"none"`, `"scrub-schedule":"never"`, 1)), commit.ImportOptions{}); err == nil {
		t.Error("a version 4 JSON with an old word was accepted")
	}
}

// A backup a box wrote at schema version 3 is restored by this build, and what the restore stages is the
// version 4 form: the renamed switch and the new word. The control is the same file at version 4.
func TestV3BackupRestoresAsV4(t *testing.T) {
	cfg := func(ver int, console, disk string) []byte {
		return []byte(`{"format":"flintwall-config","schema-version":` + string(rune('0'+ver)) + `,"objects":{
		 "/system/console":[{"id":"singleton","fields":{` + console + `}}],
		 "/system/disk":[{"id":"singleton","fields":{` + disk + `}}]}}`)
	}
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
	staged := func(ver int, doc []byte) (serial, scrub string) {
		t.Helper()
		b := testbox.NewWith(t, testbox.With{Objects: more})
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
		k, _ := view.Row("/system/console", schema.SingletonID)
		d, _ := view.Row("/system/disk", schema.SingletonID)
		return k.Get("serial").String(), d.Get("scrub-schedule").String()
	}
	s3, c3 := staged(3, cfg(3, `"serial-enabled":false`, `"scrub-schedule":"never"`))
	s4, c4 := staged(4, cfg(4, `"serial":false`, `"scrub-schedule":"none"`))
	if s3 != "false" || c3 != `"none"` {
		t.Errorf("the version 3 backup stages serial=%s scrub-schedule=%s", s3, c3)
	}
	if s3 != s4 || c3 != c4 {
		t.Errorf("version 3 stages (%s %s) and version 4 stages (%s %s)", s3, c3, s4, c4)
	}
	// The other value of the switch, so a rename that dropped the value is seen.
	if s, _ := staged(3, cfg(3, `"serial-enabled":true`, `"scrub-schedule":"sat 03:00"`)); s != "true" {
		t.Errorf("serial-enabled=true staged serial=%s", s)
	}
}
