package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/store"
)

func commitSnapshot(t *testing.T, root, snapshot string) {
	t.Helper()
	dir := filepath.Join(root, "config", "commits")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := store.OpenLog(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec := &store.Record{Time: time.Now(), Author: "admin", Source: "test", Diff: []byte("{}"), Snapshot: []byte(snapshot)}
	if err := l.Append(rec); err != nil {
		t.Fatal(err)
	}
	if err := l.SetOutcome(store.Outcome{Rev: rec.Rev, Status: store.Applied, Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
}

// What fw-update runs in the new version's chroot: the running revision read as that version
// would, refused with the path when it can't be.
func TestMigrate(t *testing.T) {
	var out bytes.Buffer
	if code := migrateMain([]string{"--root", t.TempDir()}, &out); code != 0 || !strings.Contains(out.String(), "no commits yet") {
		t.Errorf("a fresh box: %d %s", code, out.String())
	}
	root := t.TempDir()
	commitSnapshot(t, root, `{"schema-version":1,"objects":{"/system/identity":[{"id":"singleton","fields":{"name":"fw1"}}]}}`)
	out.Reset()
	if code := migrateMain([]string{"--root", root}, &out); code != 0 || !strings.Contains(out.String(), "revision 1 read at schema") {
		t.Fatalf("control: %d %s", code, out.String())
	}
	if strings.Contains(out.String(), "warning") {
		t.Errorf("control: a warning with no managed store: %s", out.String())
	}
	// A managed record this version can't read is named, and doesn't stop the update, as the first
	// boot sets it aside with an alarm (A-2936). An unknown object's record (an addon's) isn't named.
	if err := os.MkdirAll(filepath.Join(root, "managed"), 0o700); err != nil {
		t.Fatal(err)
	}
	managed := `{"format":1,"records":[` +
		`{"path":"/system/identity","id":"singleton","owner":"addon:x","fields":{"no-such-field":"x"},"on-release":"clear"},` +
		`{"path":"/addon/x/thing","id":"r1","owner":"addon:x","fields":{"a":"b"},"on-release":"clear"}]}`
	if err := os.WriteFile(filepath.Join(root, "managed", "state.json"), []byte(managed), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := migrateMain([]string{"--root", root}, &out); code != 0 || !strings.Contains(out.String(), "warning") ||
		!strings.Contains(out.String(), "/system/identity row singleton") || strings.Contains(out.String(), "/addon/x/thing") {
		t.Errorf("an unreadable managed record: %d %s", code, out.String())
	}
	// A store of a newer format than this version reads stops the update.
	if err := os.WriteFile(filepath.Join(root, "managed", "state.json"), []byte(`{"format":99,"records":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := migrateMain([]string{"--root", root}, &out); code != 1 || !strings.Contains(out.String(), "managed store") {
		t.Errorf("a newer managed store: %d %s", code, out.String())
	}
	os.Remove(filepath.Join(root, "managed", "state.json"))
	// A revision this version can't read: an object it doesn't know.
	commitSnapshot(t, root, `{"schema-version":1,"objects":{"/system/identity":[{"id":"singleton","fields":{"name":"fw1"}}],"/no/such/thing":[{"id":"r2"}]}}`)
	out.Reset()
	if code := migrateMain([]string{"--root", root}, &out); code != 1 || !strings.Contains(out.String(), "/no/such/thing") {
		t.Errorf("an unknown object: %d %s", code, out.String())
	}
	// A newer schema than this build reads is refused, as Migrate refuses it.
	commitSnapshot(t, root, `{"schema-version":99,"objects":{}}`)
	out.Reset()
	if code := migrateMain([]string{"--root", root}, &out); code != 1 || !strings.Contains(out.String(), "99") {
		t.Errorf("a newer schema: %d %s", code, out.String())
	}
}

// A stored row that the new version's checks refuse (one that was valid before) is said at
// the update, with its path and the check's code, as a warning that does not stop the update: every
// commit would be refused until the row is changed, which nothing else told the owner. The control is
// a config the checks accept, which has no such line.
func TestMigrateWarnsOfRowsTheChecksRefuse(t *testing.T) {
	root := t.TempDir()
	commitSnapshot(t, root, `{"schema-version":2,"objects":{"/system/identity":[{"id":"singleton","fields":{"name":"fw1"}}]}}`)
	var out bytes.Buffer
	if code := migrateMain([]string{"--root", root}, &out); code != 0 || strings.Contains(out.String(), "warning") {
		t.Fatalf("control: %d %s", code, out.String())
	}
	root = t.TempDir()
	commitSnapshot(t, root, `{"schema-version":2,"objects":{"/ip/settings/interface":[`+
		`{"id":"01J00000000000000000000001","fields":{"interface":"ether1","ipv6-mtu":1400,"accept-ra-mtu":true}}]}}`)
	out.Reset()
	if code := migrateMain([]string{"--root", root}, &out); code != 0 ||
		!strings.Contains(out.String(), "migrate: warning:") || !strings.Contains(out.String(), "E-SET-RAMTU") {
		t.Errorf("a row the checks refuse: %d %s", code, out.String())
	}
}
