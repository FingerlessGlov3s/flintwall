//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The master key on a box with no TPM (a key file), at first boot and when the file goes missing.
// Neither depends on an address family: the key, the secrets and the alarm are on the box.

// T-SECRET-5, a fresh first boot: no master key, no secret anywhere, so the box makes its key and
// raises no `secrets` alarm, now and after a restart. The alarm is not simply never raised: the next
// test is its positive control, on the same build and the same way of reading it.
func TestFirstBootRaisesNoSecretsAlarm(t *testing.T) {
	b := newBox(t, "fb")
	b.Args = append(b.Args, "--tpm", "none")
	keyFile := filepath.Join(b.dir, "keys", "master.key")
	if _, err := os.Stat(keyFile); err == nil {
		t.Fatal("the key file exists before the first start")
	}
	b.Start()
	st := b.masterKey()
	if st["state"] != "unlocked" || st["mode"] != "file" {
		t.Fatalf("a fresh box's master key: %v", st)
	}
	if fi, err := os.Stat(keyFile); err != nil || fi.Size() != 32 {
		t.Fatalf("the first boot made no 32-byte key file: %v %v", fi, err)
	}
	b.Action("/rest/system/drift/action/repair", obj{}) // alarms come with a pass
	if b.hasAlarm("secrets") || b.hasAlarm("master-key-locked") {
		t.Errorf("a fresh first boot raised %v", b.alarms())
	}
	if strings.Contains(b.Log(), "no master key") {
		t.Errorf("a fresh first boot said there was no master key:\n%s", b.Log())
	}
	b.Stop()
	b.Start()
	b.Action("/rest/system/drift/action/repair", obj{})
	if b.hasAlarm("secrets") || b.masterKey()["state"] != "unlocked" {
		t.Errorf("the second start: %v %v", b.alarms(), b.masterKey())
	}
	// A key lost on a box whose secret stores are empty is made again, with no alarm: there is nothing
	// to lose, which is what tells this from the next test. A fresh box already holds a secret, the
	// HA key, so the stores are emptied by hand to make the disk what a new one is.
	first, _ := os.ReadFile(keyFile)
	b.Stop()
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"secrets", filepath.Join("certs", "keys"), filepath.Join("ha", "keys")} {
		files, _ := filepath.Glob(filepath.Join(b.dir, "root", d, "*.json"))
		for _, f := range files {
			if err := os.Remove(f); err != nil {
				t.Fatal(err)
			}
		}
	}
	if secretsOnDisk(t, filepath.Join(b.dir, "root")) {
		t.Fatal("the secret stores are not empty")
	}
	b.Start()
	again, err := os.ReadFile(keyFile)
	if err != nil || len(again) != 32 || string(again) == string(first) {
		t.Errorf("the key after losing the file with the stores empty: %d bytes, err %v, same=%v", len(again), err, string(again) == string(first))
	}
	b.Action("/rest/system/drift/action/repair", obj{})
	if b.hasAlarm("secrets") || b.masterKey()["state"] != "unlocked" {
		t.Errorf("a lost key with nothing to lose: %v %v", b.alarms(), b.masterKey())
	}
}

// T-SECRET-6, the master key missing while a secret is present: the box opens locked, says why, and
// makes no new key, which would have given the secret up without telling anyone. A restart is not the
// way out. `flintwalld --init-master-key` is, and gives the old secrets up. The control is the box
// with its key, before it goes (the secret reads, an export with secrets works).
func TestMasterKeyMissingWithASecret(t *testing.T) {
	b := newBox(t, "mm")
	b.Args = append(b.Args, "--tpm", "none")
	keyFile := filepath.Join(b.dir, "keys", "master.key")
	b.Start()
	const planted = "Planted-pw-9021"
	x := b.Begin()
	x.Add("/system/user", obj{"name": "keeper", "group": "full", "allowed-address": []string{"192.0.2.0/24", "2001:db8::/32"}, "password": planted})
	x.Commit()
	exportOK := func() bool {
		code, _ := b.do("POST", "/rest/export", "", obj{"format": "json", "passphrase": "a long passphrase for the test"})
		return code == 200
	}
	if !exportOK() || b.masterKey()["state"] != "unlocked" {
		t.Fatalf("control: with its key the box exports secrets and is unlocked: %v", b.masterKey())
	}
	old, err := os.ReadFile(keyFile)
	if err != nil || len(old) != 32 {
		t.Fatalf("the key file: %d bytes, %v", len(old), err)
	}
	if !secretsOnDisk(t, filepath.Join(b.dir, "root")) {
		t.Fatal("no secret file is in a store, so this would prove nothing")
	}
	b.Stop()
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}

	// Twice: a restart is not the way out.
	for i, what := range []string{"first start", "second start"} {
		b.Start()
		st := b.masterKey()
		if st["state"] != "locked" || st["mode"] != "file" {
			t.Fatalf("%s with no key and a secret: %v", what, st)
		}
		if _, err := os.Stat(keyFile); err == nil {
			t.Fatalf("%s made a new key file, giving the secret up without a word", what)
		}
		if reason := fmt.Sprint(st["locked-reason"]); !strings.Contains(reason, "no master key") || !strings.Contains(reason, "--init-master-key") {
			t.Errorf("%s: the reason doesn't say what is missing and the way out: %q", what, reason)
		}
		b.Action("/rest/system/drift/action/repair", obj{})
		if !b.hasAlarm("secrets") || !b.hasAlarm("master-key-locked") {
			t.Errorf("%s: alarms %v", what, b.alarms())
		}
		if exportOK() {
			t.Errorf("%s: an export with secrets worked with the key missing", what)
		}
		if i == 0 {
			// A new password can't be stored while the box is locked: refused at the add, naming the store.
			y := b.Begin()
			code, data := b.do("POST", "/rest/system/user", y.id, obj{"name": "second", "group": "full", "allowed-address": []string{"192.0.2.0/24"}, "password": "Another-pw-5532"})
			if code == 201 || !strings.Contains(string(data), "secret store can't be written") {
				t.Errorf("a secret was stored, or refused for another reason, while the box was locked: %d %s", code, data)
			}
		}
		b.Stop()
	}

	// The way out: --init-master-key makes a new key and the old secret is given up.
	cmd := exec.Command(filepath.Join(b.bin, "flintwalld"), "--init-master-key", "--tpm", "none", "--key-file", keyFile)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("flintwalld --init-master-key: %v\n%s", err, out)
	}
	fresh, err := os.ReadFile(keyFile)
	if err != nil || len(fresh) != 32 || string(fresh) == string(old) {
		t.Fatalf("the key after --init-master-key: %d bytes, err %v, same as the old=%v", len(fresh), err, string(fresh) == string(old))
	}
	b.Start()
	st := b.masterKey()
	if st["state"] != "unlocked" {
		t.Fatalf("after --init-master-key the box is %v", st)
	}
	b.Action("/rest/system/drift/action/repair", obj{})
	_, raw := b.do("GET", "/rest/alarm", "", nil)
	t.Logf("after --init-master-key: alarms %v, key %v; the alarms: %s", b.alarms(), st, raw)
	// The old secret was given up: the new key cannot open it, and the box says so rather than
	// reading it wrong. The secrets alarm for that stays until the old secret is replaced.
	if !b.hasAlarm("secrets") {
		t.Errorf("after --init-master-key the old secret is on disk under a key that is gone, and no alarm says so: %v", b.alarms())
	}
	if strings.Contains(string(raw), planted) {
		t.Error("the alarm shows the old password")
	}
	if b.hasAlarm("master-key-locked") {
		t.Errorf("still locked-alarmed after --init-master-key: %v", b.alarms())
	}
}

// secretsOnDisk says whether any secret store under root holds a file.
func secretsOnDisk(t *testing.T, root string) bool {
	t.Helper()
	found := false
	for _, d := range []string{"secrets", filepath.Join("certs", "keys"), filepath.Join("ha", "keys")} {
		entries, _ := os.ReadDir(filepath.Join(root, d))
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
				found = true
			}
		}
	}
	return found
}
