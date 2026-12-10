package commit_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

const carryManifest = `{"name":"probe","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"Test",
"processes":[{"name":"main","binary":"bin/x86_64/probe"}],
"objects":[{"path":"","kind":"singleton","title":"Probe","help":"The probe.","fields":[{"name":"note","type":"string","help":"A note."}]}]}`

// The rows of an addon the core could not load are carried. The core starts on a config that
// holds them, a commit of something else keeps them in the new revision, and a restart reads them again.
// Controls: the same config without the carry does not open (so the carry is what lets it), and the
// carried row is the very value that was committed while the addon was known.
func TestRowsOfAnAddonThatCouldNotLoadAreCarried(t *testing.T) {
	m, err := manifest.Parse([]byte(carryManifest))
	if err != nil {
		t.Fatal(err)
	}
	objs, err := m.SchemaObjects()
	if err != nil {
		t.Fatal(err)
	}
	b := testbox.NewWith(t, testbox.With{Objects: objs})
	root := b.Session("root")
	b.Base(root)
	c := b.Candidate(root)
	b.Set(root, c, "/addon/probe", "", F{"note": "kept"})
	b.MustApply(root, c)

	// The addon no longer loads: no objects, and the carry.
	plain, err := testbox.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b.Engine.Close()
	b.Registry = plain
	if _, err := b.TryStart(); err == nil {
		t.Fatal("control: the core opened a config with an unknown addon's rows and no carry")
	}
	carry, _ := testbox.Registry()
	carry.Carry("/addon/probe")
	b.Registry = carry
	b.Start()
	_, cfg := b.Engine.Running()
	row, ok := cfg.Row("/addon/probe", schema.SingletonID)
	if !ok || row.Get("note").Str() != "kept" {
		t.Fatalf("the carried row after the start: %v %v", ok, row)
	}

	// Something else is committed: the carried row is in the next revision, and in the one after a restart.
	c = b.Candidate(root)
	b.Set(root, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(root, c)
	b.Restart()
	_, cfg = b.Engine.Running()
	if row, ok := cfg.Row("/addon/probe", schema.SingletonID); !ok || row.Get("note").Str() != "kept" {
		t.Errorf("the carried row after a commit and a restart: %v %v", ok, row)
	}
	// What reads the whole config does not fall over on the carried rows: the text export, a revision's
	// diff, and a backup.
	if _, err := b.Engine.ExportText(root); err != nil {
		t.Errorf("the text export: %v", err)
	}
	// The JSON export, which a backup is made of, holds the carried row: it is not lost by being backed up.
	if doc, err := b.Engine.Export(root, ""); err != nil || !strings.Contains(string(doc), "/addon/probe") || !strings.Contains(string(doc), "kept") {
		t.Errorf("the JSON export: %v %s", err, doc)
	}
	rev, _ := b.Engine.Running()
	if _, err := b.Engine.HistoryAt(rev); err != nil {
		t.Errorf("a revision's diff: %v", err)
	}
	if _, _, err := b.Engine.MakeBackup(root, bakPass, true); err != nil {
		t.Errorf("a backup: %v", err)
	}
}

const carrySecretManifest = `{"name":"probe","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"Test",
"processes":[{"name":"main","binary":"bin/x86_64/probe"}],
"objects":[{"path":"","kind":"singleton","title":"Probe","help":"The probe.","fields":[{"name":"password","type":"secret","help":"A password."}]}]}`

// A-4070: the secrets a carried row names are kept. A carried row has no object, so no field of it
// is known to be a secret, and housekeeping used to collect the stored value an hour after it was written.
// Controls: with the addon loaded the secret is kept; a stored value no row names is collected by the same
// pass (so the pass does collect); and the carried row's reference is in the JSON export's secrets block.
func TestCarriedRowKeepsItsSecrets(t *testing.T) {
	m, err := manifest.Parse([]byte(carrySecretManifest))
	if err != nil {
		t.Fatal(err)
	}
	objs, err := m.SchemaObjects()
	if err != nil {
		t.Fatal(err)
	}
	b := testbox.NewWith(t, testbox.With{Objects: objs})
	root := b.Session("root")
	b.Base(root)
	c := b.Candidate(root)
	b.Set(root, c, "/addon/probe", "", F{"password": "hunter2-not-real"})
	b.MustApply(root, c)
	_, cfg := b.Engine.Running()
	row, _ := cfg.Row("/addon/probe", schema.SingletonID)
	ref := row.Get("password").Str()
	if !schema.ValidSecretRef(ref) {
		t.Fatalf("setup: the stored password is %q, not a reference", ref)
	}
	orphan, err := b.Engine.Secrets().Put([]byte("nobody-names-this"))
	if err != nil {
		t.Fatal(err)
	}
	bg := context.Background()
	b.Clock.Advance(3 * time.Hour)
	if err := b.Engine.Housekeep(bg, time.Hour); err != nil {
		t.Fatal(err)
	}
	if !b.Engine.Secrets().Has(ref) {
		t.Fatal("control: the secret went with the addon loaded")
	}
	if b.Engine.Secrets().Has(orphan) {
		t.Fatal("control: a stored value no row names was not collected, so the pass proves nothing")
	}

	b.Engine.Close()
	carry, _ := testbox.Registry()
	carry.Carry("/addon/probe")
	b.Registry = carry
	b.Start()
	_, cfg = b.Engine.Running()
	if row, ok := cfg.Row("/addon/probe", schema.SingletonID); !ok || row.Get("password").Str() != ref {
		t.Fatalf("the carried row: %v %v", ok, row)
	}
	b.Clock.Advance(3 * time.Hour)
	if err := b.Engine.Housekeep(bg, time.Hour); err != nil {
		t.Fatal(err)
	}
	if !b.Engine.Secrets().Has(ref) {
		t.Error("the secret of a carried row was collected")
	}
	if doc, err := b.Engine.Export(root, bakPass); err != nil || !strings.Contains(string(doc), ref) {
		t.Errorf("the export holds the reference of the carried row: %v", err)
	}
}
