package commit_test

import (
	"bytes"
	"encoding/json"
	"sync"
	"testing"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// reseal opens a backup, lets edit change its personal block, and seals it again, so a test can
// build the file a hostile or damaged export would be.
func reseal(t *testing.T, data []byte, edit func(p *backup.Personal)) []byte {
	t.Helper()
	h, p, err := backup.Open(data, bakPass)
	if err != nil {
		t.Fatal(err)
	}
	edit(p.Personal)
	out, err := backup.Seal(h, p, bakPass)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func prefJSON(t *testing.T, user string, fields map[string]any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(map[string]any{system.PreferencesPath: map[string]any{user: fields}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func theme(t *testing.T, e *commit.Engine, user string) string {
	t.Helper()
	row, err := e.Personal(testbox.Admin(user), system.PreferencesPath)
	if err != nil {
		t.Fatal(err)
	}
	return row.Get("theme").Str()
}

// A null TOTP record in a backup is refused, not a nil dereference.
func TestRestorePersonalRefusesANullTOTPRecord(t *testing.T) {
	a := newTOTPBox(t)
	a.enrol()
	root := testbox.Admin("root")
	data, _, err := a.Engine.MakeBackup(root, bakPass, true)
	if err != nil {
		t.Fatal(err)
	}
	bad := reseal(t, data, func(p *backup.Personal) { p.TOTP = json.RawMessage(`{"records":{"alice":null}}`) })
	if _, err := a.Engine.RestorePersonal(root, bytes.NewReader(bad), bakPass); err == nil {
		t.Fatal("a null record was accepted")
	}
	// The control: the untouched file restores.
	if _, err := a.Engine.RestorePersonal(root, bytes.NewReader(data), bakPass); err != nil {
		t.Fatal(err)
	}
}

// A preference value the field's type refuses is refused, and nothing is replaced.
func TestRestorePersonalValidatesPreferences(t *testing.T) {
	a := newTOTPBox(t)
	root := testbox.Admin("root")
	if _, err := a.Engine.SetPersonal(testbox.Admin("alice"), system.PreferencesPath, map[string]any{"theme": "dark"}); err != nil {
		t.Fatal(err)
	}
	data, _, err := a.Engine.MakeBackup(root, bakPass, false)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]json.RawMessage{
		"bad value":      prefJSON(t, "alice", map[string]any{"theme": "purple"}),
		"unknown field":  prefJSON(t, "alice", map[string]any{"no-such": "x"}),
		"unknown object": json.RawMessage(`{"/no/such":{"alice":{"theme":"light"}}}`),
	} {
		bad := reseal(t, data, func(p *backup.Personal) { p.Preferences = raw })
		if _, err := a.Engine.RestorePersonal(root, bytes.NewReader(bad), bakPass); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if got := theme(t, a.Engine, "alice"); got != "dark" {
			t.Errorf("%s: preferences changed to %q by a refused restore", name, got)
		}
	}
	// The control: a valid value is restored.
	ok := reseal(t, data, func(p *backup.Personal) { p.Preferences = prefJSON(t, "alice", map[string]any{"theme": "light"}) })
	if _, err := a.Engine.RestorePersonal(root, bytes.NewReader(ok), bakPass); err != nil {
		t.Fatal(err)
	}
	if got := theme(t, a.Engine, "alice"); got != "light" {
		t.Errorf("theme %q after a valid restore", got)
	}
}

// A TOTP half that fails leaves the preferences as they were.
func TestRestorePersonalWritesNothingWhenTOTPFails(t *testing.T) {
	a := newTOTPBox(t)
	a.enrol()
	root := testbox.Admin("root")
	if _, err := a.Engine.SetPersonal(testbox.Admin("alice"), system.PreferencesPath, map[string]any{"theme": "dark"}); err != nil {
		t.Fatal(err)
	}
	data, _, err := a.Engine.MakeBackup(root, bakPass, true)
	if err != nil {
		t.Fatal(err)
	}
	bad := reseal(t, data, func(p *backup.Personal) {
		p.Preferences = prefJSON(t, "alice", map[string]any{"theme": "light"})
		var tb map[string]json.RawMessage
		if err := json.Unmarshal(p.TOTP, &tb); err != nil {
			t.Fatal(err)
		}
		delete(tb, "secrets")
		p.TOTP, _ = json.Marshal(tb)
	})
	if _, err := a.Engine.RestorePersonal(root, bytes.NewReader(bad), bakPass); err == nil {
		t.Fatal("a TOTP record with no secret was accepted")
	}
	if got := theme(t, a.Engine, "alice"); got != "dark" {
		t.Errorf("preferences were replaced (%q) although the restore failed", got)
	}
}

// A backup that holds only preferences needs no backup-secrets permission; one with TOTP does.
func TestRestorePersonalNeedsSecretsOnlyForTOTP(t *testing.T) {
	a := newTOTPBox(t)
	a.enrol()
	root := testbox.Admin("root")
	plain, _, err := a.Engine.MakeBackup(root, bakPass, false)
	if err != nil {
		t.Fatal(err)
	}
	withSecrets, _, err := a.Engine.MakeBackup(root, bakPass, true)
	if err != nil {
		t.Fatal(err)
	}
	w := commit.Actor{User: "w", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true}}
	if _, err := a.Engine.RestorePersonal(w, bytes.NewReader(plain), bakPass); err != nil {
		t.Errorf("preferences only, without backup-secrets: %v", err)
	}
	if _, err := a.Engine.RestorePersonal(w, bytes.NewReader(withSecrets), bakPass); err == nil {
		t.Error("a backup with TOTP restored without backup-secrets")
	}
}

// A restore takes the preferences lock, so it doesn't lose a write made while it runs.
func TestRestorePersonalDoesNotLoseAConcurrentPreferenceWrite(t *testing.T) {
	a := newTOTPBox(t)
	root := testbox.Admin("root")
	if _, err := a.Engine.SetPersonal(testbox.Admin("alice"), system.PreferencesPath, map[string]any{"theme": "dark"}); err != nil {
		t.Fatal(err)
	}
	data, _, err := a.Engine.MakeBackup(root, bakPass, false)
	if err != nil {
		t.Fatal(err)
	}
	// bob is not in the backup, so his writes are not the restore's to touch. He writes a rising
	// number as fast as he can while restores run, and the last value he was told was saved must
	// be what is on disk at the end.
	stop := make(chan struct{})
	done := make(chan int)
	go func() {
		last := 0
		for n := 1; ; n++ {
			select {
			case <-stop:
				done <- last
				return
			default:
			}
			if _, err := a.Engine.SetPersonal(testbox.Admin("bob"), system.PreferencesPath, map[string]any{"history-size": testbox.Num(n)}); err != nil {
				t.Error(err)
				done <- last
				return
			}
			last = n
			// Bob's write is checked as soon as it is made: a restore that finished after it
			// with an older copy has put him back.
			row, err := a.Engine.Personal(testbox.Admin("bob"), system.PreferencesPath)
			if err != nil {
				t.Error(err)
			} else if got := row.Get("history-size").Int(); got < int64(n) {
				t.Errorf("bob wrote %d and reads %d: a concurrent restore overwrote it", n, got)
				done <- last
				return
			}
		}
	}()
	var wg sync.WaitGroup
	for k := 0; k < 4; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				if _, err := a.Engine.RestorePersonal(root, bytes.NewReader(data), bakPass); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	<-done
}
