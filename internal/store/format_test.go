package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rewrite changes a stored JSON file's text, so a test makes the file a newer Flintwall would write.
func rewrite(t *testing.T, path string, f func(string) string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := f(string(b))
	if out == string(b) {
		t.Fatalf("%s was not changed by the test's rewrite: %s", path, b)
	}
	if err := os.WriteFile(path, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
}

// edit changes a stored JSON file's keys; a nil value removes one.
func edit(t *testing.T, path string, set map[string]any) {
	t.Helper()
	rewrite(t, path, func(s string) string {
		var m map[string]any
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatal(err)
		}
		for k, v := range set {
			if v == nil {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
		b, _ := json.Marshal(m)
		return string(b)
	})
}

func newer(err error) bool { return errors.Is(err, ErrNewerFormat) }

// A secret of a newer format is refused with that said, whether the newer file only has a higher number
// or also has keys this build does not know. The control is the same file at format 1 and with no number
// (written before the numbers), which are read.
func TestSecretOfANewerFormatIsRefused(t *testing.T) {
	d := t.TempDir()
	s := secretsIn(t, d)
	ref, err := s.Put([]byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "secrets", strings.TrimPrefix(ref, "secret:")+".json")
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), `"format": 1`) {
		t.Fatalf("a new secret does not carry its format: %s", b)
	}
	if got, err := s.Get(ref); err != nil || string(got) != "hunter2" {
		t.Fatalf("control, format 1: %q %v", got, err)
	}
	edit(t, p, map[string]any{"format": nil})
	if got, err := s.Get(ref); err != nil || string(got) != "hunter2" {
		t.Fatalf("control, no number: %q %v", got, err)
	}
	edit(t, p, map[string]any{"format": 2})
	if _, err := s.Get(ref); !newer(err) {
		t.Fatalf("format 2: %v", err)
	}
	edit(t, p, map[string]any{"wrapped-with": "x"})
	if _, err := s.Get(ref); !newer(err) {
		t.Fatalf("format 2 with a key this build lacks: %v", err)
	}
}

// The same file damaged without a number is not called newer: an unknown key alone is damage.
func TestUnknownKeyWithoutANumberIsNotCalledNewer(t *testing.T) {
	d := t.TempDir()
	s := secretsIn(t, d)
	ref, _ := s.Put([]byte("x"))
	p := filepath.Join(d, "secrets", strings.TrimPrefix(ref, "secret:")+".json")
	edit(t, p, map[string]any{"junk": 1})
	_, err := s.Get(ref)
	if err == nil || newer(err) {
		t.Fatalf("%v", err)
	}
}

func TestCommitLogAnchorOfANewerFormatIsRefused(t *testing.T) {
	l, p := logWith(t, 6)
	if err := l.Prune(4); err != nil {
		t.Fatal(err)
	}
	ap := filepath.Join(p, anchorFile)
	if b, _ := os.ReadFile(ap); !strings.Contains(string(b), `"format": 1`) {
		t.Fatalf("the anchor does not carry its format: %s", b)
	}
	if _, err := OpenLog(p); err != nil {
		t.Fatalf("control, format 1: %v", err)
	}
	rewrite(t, ap, func(s string) string { return strings.Replace(s, `"format": 1`, `"format":2`, 1) })
	if _, err := OpenLog(p); !newer(err) {
		t.Fatalf("OpenLog: %v", err)
	}
	// The hash the log chains from is read from the anchor too.
	l.mu.Lock()
	_, err := l.anchorHash()
	l.mu.Unlock()
	if !newer(err) {
		t.Fatalf("anchorHash: %v", err)
	}
}

// An audit log with an entry of a newer format stops the open when it is the last entry, and stops Read
// and Verify when it is any entry. Entries of format 1 carry no number, so the hashes of an old log are
// the same bytes as before.
func TestAuditEntryOfANewerFormatIsRefused(t *testing.T) {
	a, d := openAudit(t)
	for _, e := range []string{"one", "two", "three"} {
		if err := a.Append(AuditEntry{Event: e}); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.Join(d, "audit.log")
	if b, _ := os.ReadFile(p); strings.Contains(string(b), `"format"`) {
		t.Fatalf("an entry of format 1 carries a number, which changes the hash chain of old logs: %s", b)
	}
	if brk, err := a.Verify(); err != nil || brk != nil {
		t.Fatalf("control: %+v %v", brk, err)
	}
	a.Close()
	// Entry 2 is of format 2 (its hash is then wrong too, which must not hide the refusal).
	rewrite(t, p, func(s string) string { return strings.Replace(s, `{"seq":2,`, `{"format":2,"seq":2,`, 1) })
	a2, err := OpenAudit(d, fixedNow)
	if err != nil {
		t.Fatalf("the last entry is of format 1, so the log opens: %v", err)
	}
	defer a2.Close()
	if _, err := a2.Read(0, 0); !newer(err) {
		t.Fatalf("Read: %v", err)
	}
	if _, err := a2.Verify(); !newer(err) {
		t.Fatalf("Verify: %v", err)
	}
	a2.Close()
	rewrite(t, p, func(s string) string { return strings.Replace(s, `{"seq":3,`, `{"format":2,"seq":3,`, 1) })
	if _, err := OpenAudit(d, fixedNow); !newer(err) {
		t.Fatalf("open with a last entry of format 2: %v", err)
	}
}
