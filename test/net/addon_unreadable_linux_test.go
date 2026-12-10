//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestAddonUnreadableRecordIsSetAside: an installed addon whose record is damaged does not stop the
// core. It starts, says so with the alarm named for the addon, does not run the addon, and keeps the
// addon's config rows in the config (JSON export) through a commit of something else and a restart;
// with the record put back the rows are read again and the addon runs. The control is the same core
// with the good record, where the row is read as a typed row and the addon runs.
func TestAddonUnreadableRecordIsSetAside(t *testing.T) {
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
	x = l.b.Begin()
	x.Add("/addon/ddns/record", obj{"name": "kept-row", "hostname": "kept.example.net", "protocol": "dyndns2", "url": "http://192.0.2.1/nic/update",
		"allow-plain-http": true, "username": "u", "password": "tok-kept-5Hj2", "ipv4-from": []string{"192.0.2.55"}, "disabled": true})
	x.Commit()
	eventually(t, 60*time.Second, "the addon runs", func() bool { return fmt.Sprint(l.b.Status("/system/addon", "ddns")["state"]) == "running" })
	exported := func() string {
		code, data := l.b.do("GET", "/rest/export?format=json", "", nil)
		if code != 200 {
			t.Fatalf("export: %d %s", code, data)
		}
		return string(data)
	}
	if !strings.Contains(exported(), "kept.example.net") {
		t.Fatal("control: the row is not in the export")
	}
	if slices.ContainsFunc(l.b.alarms(), func(k string) bool { return strings.HasPrefix(k, "addon-unreadable:") }) {
		t.Fatal("control: an alarm for a good record")
	}

	// Damage the record, and start the core again.
	rec := filepath.Join(l.b.dir, "root", "addon", "ddns.json")
	good, err := os.ReadFile(rec)
	if err != nil {
		t.Fatal(err)
	}
	l.b.Stop()
	if err := os.WriteFile(rec, good[:len(good)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	l.b.Start()
	eventually(t, 60*time.Second, "the alarm names the addon", func() bool { return slices.Contains(l.b.alarms(), "addon-unreadable:ddns") })
	if !strings.Contains(exported(), "kept.example.net") {
		t.Error("the addon's row is not kept while the record is set aside")
	}
	x = l.b.Begin()
	x.Set("/system/identity", "", obj{"name": "fw-unread"})
	x.Commit()
	l.b.Stop()
	l.b.Start()
	if !strings.Contains(exported(), "kept.example.net") {
		t.Error("the addon's row was lost by a commit of something else and a restart")
	}
	if st := fmt.Sprint(l.b.Status("/system/addon", "ddns")["state"]); st == "running" {
		t.Errorf("the addon runs while its record is set aside: %s", st)
	}

	// The record put back: the row is read again, the alarm goes, the addon runs.
	l.b.Stop()
	if err := os.WriteFile(rec, good, 0o600); err != nil {
		t.Fatal(err)
	}
	l.b.Start()
	eventually(t, 60*time.Second, "the alarm clears", func() bool { return !slices.Contains(l.b.alarms(), "addon-unreadable:ddns") })
	eventually(t, 60*time.Second, "the addon runs again", func() bool { return fmt.Sprint(l.b.Status("/system/addon", "ddns")["state"]) == "running" })
	if rows := l.b.Rows("/rest/addon/ddns/record"); len(rows) != 1 {
		t.Errorf("the row is not read again: %v", rows)
	}
}
