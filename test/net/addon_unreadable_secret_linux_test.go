//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestAddonUnreadableRecordKeepsItsSecrets: the secrets an addon's carried rows name are not
// collected. The addon has a password (a stored secret) and a row for each address family; its record is
// damaged, the core starts again, and the first housekeeping pass runs with every secret older than the hour
// it is held back for. The pass is shown to have run by a stored value no row names, which it removes (the
// control); the addon's password stays; with the record put back the addon runs again and the row still
// names it.
func TestAddonUnreadableRecordKeepsItsSecrets(t *testing.T) {
	l := newADLab(t)
	k := newADKey(t)
	l.trust("lab:" + k.Public().String())
	code, out := l.install(l.packAddon("ddns.fwa", "ddns", "lab", "0.1.0", k), nil)
	if code != 200 || out["installed"] != true {
		t.Fatalf("install: %d %v\n%s", code, out, l.b.Log())
	}
	l.restart()
	x := l.b.Begin()
	x.Add("/system/addon", obj{"name": "ddns", "disabled": false})
	x.Commit()
	secrets := filepath.Join(l.b.dir, "root", "secrets")
	before := addonSecretFiles(t, secrets)
	x = l.b.Begin()
	x.Add("/addon/ddns/record", obj{"name": "kept-row", "hostname": "kept.example.net", "protocol": "dyndns2", "url": "http://192.0.2.1/nic/update",
		"allow-plain-http": true, "username": "u", "password": "tok-kept-5Hj2", "ipv4-from": []string{"192.0.2.55"},
		"ipv6-from": []string{"2001:db8::55"}, "disabled": true})
	x.Commit()
	eventually(t, 60*time.Second, "the addon runs", func() bool { return fmt.Sprint(l.b.Status("/system/addon", "ddns")["state"]) == "running" })
	mine := slices.DeleteFunc(addonSecretFiles(t, secrets), func(f string) bool { return slices.Contains(before, f) })
	if len(mine) == 0 {
		t.Fatal("the password was not stored as a secret")
	}

	// The record is damaged, and the core starts again with every stored value older than the hour.
	rec := filepath.Join(l.b.dir, "root", "addon", "ddns.json")
	good, err := os.ReadFile(rec)
	if err != nil {
		t.Fatal(err)
	}
	l.b.Stop()
	if err := os.WriteFile(rec, good[:len(good)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	orphan := "01M8GVEMHA42ZCR2ZPED2MDQMK.json"
	data, err := os.ReadFile(filepath.Join(secrets, mine[0]))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secrets, orphan), data, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range addonSecretFiles(t, secrets) {
		backdate(t, filepath.Join(secrets, f))
	}
	l.b.Start()
	eventually(t, 60*time.Second, "the alarm names the addon", func() bool { return slices.Contains(l.b.alarms(), "addon-unreadable:ddns") })
	// The first housekeeping pass is a couple of minutes after the start. It has run when the orphan is gone.
	eventually(t, 6*time.Minute, "the housekeeping pass removes a value no row names", func() bool {
		_, err := os.Stat(filepath.Join(secrets, orphan))
		return err != nil
	})
	for _, f := range mine {
		if _, err := os.Stat(filepath.Join(secrets, f)); err != nil {
			t.Errorf("the secret of the carried row was removed: %v", err)
		}
	}

	// The record put back: the row is read again and its password is still there.
	l.b.Stop()
	if err := os.WriteFile(rec, good, 0o600); err != nil {
		t.Fatal(err)
	}
	l.b.Start()
	eventually(t, 60*time.Second, "the alarm clears", func() bool { return !slices.Contains(l.b.alarms(), "addon-unreadable:ddns") })
	eventually(t, 60*time.Second, "the addon runs again", func() bool { return fmt.Sprint(l.b.Status("/system/addon", "ddns")["state"]) == "running" })
	rows := l.b.Rows("/rest/addon/ddns/record")
	if len(rows) != 1 {
		t.Errorf("the row after the repair: %v", rows)
	}
	for _, f := range mine {
		if _, err := os.Stat(filepath.Join(secrets, f)); err != nil {
			t.Errorf("the secret is gone after the repair: %v", err)
		}
	}
}

// addonSecretFiles lists the stored secrets' files.
func addonSecretFiles(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".json") {
			out = append(out, e.Name())
		}
	}
	slices.Sort(out)
	return out
}

// backdate makes a stored secret three hours old, as the file says it.
func backdate(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m["created"] = time.Now().Add(-3 * time.Hour).UTC().Format(time.RFC3339Nano)
	if b, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}
