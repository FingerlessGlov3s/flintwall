package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

func fixedNow() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }

func TestWriteAtomicLeavesNoTempFiles(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "f")
	for _, content := range []string{"one", "two"} {
		if err := WriteAtomic(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(p)
		if err != nil || string(got) != content {
			t.Fatalf("%v %q", err, got)
		}
	}
	entries, _ := os.ReadDir(d)
	if len(entries) != 1 {
		t.Fatalf("leftovers: %v", entries)
	}
}

// WriteNew never replaces: the second write to a name fails, matching fs.ErrExist, and the first
// file is whole. The first write to the name, and to another, is the control.
func TestWriteNewNeverReplaces(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "f")
	if err := WriteNew(p, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := WriteNew(p, []byte("second"), 0o600)
	if !errors.Is(err, fs.ErrExist) {
		t.Errorf("a second write to the name: %v", err)
	}
	if got, _ := os.ReadFile(p); string(got) != "first" {
		t.Errorf("the file holds %q", got)
	}
	if err := WriteNew(filepath.Join(d, "g"), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(d)
	if len(entries) != 2 {
		t.Fatalf("leftovers: %v", entries)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", fi.Mode())
		}
	}
}

func TestOpenDirClearsTempFilesFromACrash(t *testing.T) {
	d := t.TempDir()
	crash := filepath.Join(d, tempPrefix+"123")
	if err := os.WriteFile(crash, []byte("half a file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "real.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir, err := OpenDir(d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(crash); !os.IsNotExist(err) {
		t.Error("the crash's temp file should be gone")
	}
	if names, _ := dir.List(); len(names) != 1 || names[0] != "real.json" {
		t.Errorf("%v", names)
	}
}

func TestDirLoadRefusesUnknownKeys(t *testing.T) {
	d, err := OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.Path(), "x.json"), []byte(`{"rev":1,"status":"applied","mystery":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var o Outcome
	if _, err := d.Load("x.json", &o); err == nil || !strings.Contains(err.Error(), "mystery") {
		t.Fatalf("an unknown key in a state file must be an error: %v", err)
	}
}

func newRecord(msg string) *Record {
	return &Record{Time: fixedNow(), Author: "alice", Source: SourceAPI, Message: msg,
		Diff: json.RawMessage(`[]`), Snapshot: json.RawMessage(`{"schema-version":1,"objects":{}}`)}
}

func logWith(t *testing.T, n int) (*Log, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "commits")
	l, err := OpenLog(p)
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		r := newRecord("m")
		r.Parent = i
		if err := l.Append(r); err != nil {
			t.Fatal(err)
		}
		if err := l.SetOutcome(Outcome{Rev: r.Rev, Status: Applied, Time: fixedNow()}); err != nil {
			t.Fatal(err)
		}
	}
	return l, p
}

func TestLogNumbersAndChains(t *testing.T) {
	l, p := logWith(t, 3)
	if b := l.Verify(); b != nil {
		t.Fatalf("a fresh chain should hold: %+v", b)
	}
	r1, _ := l.Record(1)
	r2, _ := l.Record(2)
	if r1.Rev != 1 || r2.Rev != 2 || r1.PrevHash != "" || r2.PrevHash == "" {
		t.Errorf("%+v %+v", r1, r2)
	}
	if l.Running() != 3 || l.Head() != 3 {
		t.Errorf("running %d head %d", l.Running(), l.Head())
	}
	// Reopening gives the same index.
	l2, err := OpenLog(p)
	if err != nil {
		t.Fatal(err)
	}
	if l2.Running() != 3 || l2.Head() != 3 || l2.Verify() != nil {
		t.Errorf("reopened: %d %d", l2.Running(), l2.Head())
	}
	// It's plain JSON a person can read.
	data, err := os.ReadFile(filepath.Join(p, recordName(1)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`"author": "alice"`)) {
		t.Errorf("not readable: %s", data)
	}
}

func TestLogTamperingIsDetected(t *testing.T) {
	flip := func(name string) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			p := filepath.Join(dir, name)
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(data, []byte("alice")) && !bytes.Contains(data, []byte("applied")) {
				t.Fatal("nothing to change")
			}
			data = bytes.ReplaceAll(data, []byte("alice"), []byte("mallo"))
			data = bytes.ReplaceAll(data, []byte("applied"), []byte("reverted"))
			if err := os.WriteFile(p, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	cases := []struct {
		name string
		rev  int
		do   func(*testing.T, string)
	}{
		{"a commit changed", 2, flip(recordName(1))},
		{"an outcome changed", 3, flip(outcomeName(2))},
		{"a middle commit deleted", 2, func(t *testing.T, d string) {
			if err := os.Remove(filepath.Join(d, recordName(2))); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l, p := logWith(t, 3)
			if b := l.Verify(); b != nil {
				t.Fatalf("control: %+v", b)
			}
			c.do(t, p)
			l2, err := OpenLog(p)
			if err != nil {
				t.Fatal(err)
			}
			b := l2.Verify()
			if b == nil {
				t.Fatal("tampering wasn't detected")
			}
			if b.Rev != c.rev {
				t.Errorf("break at %d, want %d: %s", b.Rev, c.rev, b.Reason)
			}
		})
	}
}

func TestLogOneInFlight(t *testing.T) {
	l, _ := logWith(t, 1)
	r := newRecord("in flight")
	if err := l.Append(r); err != nil {
		t.Fatal(err)
	}
	if rev, ok := l.InFlight(); !ok || rev != 2 {
		t.Fatalf("%d %v", rev, ok)
	}
	if l.Running() != 1 {
		t.Errorf("an in-flight commit isn't running: %d", l.Running())
	}
	if err := l.Append(newRecord("second")); err == nil {
		t.Fatal("a second commit while one is in flight")
	}
	if err := l.SetOutcome(Outcome{Rev: 2, Status: Reverted}); err != nil {
		t.Fatal(err)
	}
	if err := l.SetOutcome(Outcome{Rev: 2, Status: Applied}); err == nil {
		t.Error("an outcome was changed")
	}
	if l.Running() != 1 {
		t.Errorf("a reverted commit isn't running: %d", l.Running())
	}
	if _, ok := l.InFlight(); ok {
		t.Error("should be settled")
	}
	// Next commit's parent is what's really running, and the failed one stays listed.
	r3 := newRecord("next")
	r3.Parent = l.Running()
	if err := l.Append(r3); err != nil || r3.Rev != 3 || r3.Parent != 1 {
		t.Fatalf("%v %+v", err, r3)
	}
}

func TestLogPruneKeepsTheChainCheckable(t *testing.T) {
	l, p := logWith(t, 6)
	if err := l.Prune(4); err != nil {
		t.Fatal(err)
	}
	if l.First() != 4 {
		t.Errorf("first: %d", l.First())
	}
	if _, err := l.Record(3); err == nil {
		t.Error("revision 3 should be gone")
	}
	if b := l.Verify(); b != nil {
		t.Fatalf("after pruning: %+v", b)
	}
	// Reopening, then appending, keeps working, and tampering is still caught.
	l2, err := OpenLog(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := l2.Append(newRecord("after")); err != nil {
		t.Fatal(err)
	}
	if err := l2.SetOutcome(Outcome{Rev: 7, Status: Applied}); err != nil {
		t.Fatal(err)
	}
	if b := l2.Verify(); b != nil {
		t.Fatalf("%+v", b)
	}
	data, _ := os.ReadFile(filepath.Join(p, recordName(4)))
	os.WriteFile(filepath.Join(p, recordName(4)), bytes.ReplaceAll(data, []byte("alice"), []byte("mallo")), 0o600)
	if b := l2.Verify(); b == nil {
		t.Fatal("tampering after a prune wasn't detected")
	}
}

func openAudit(t *testing.T) (*Audit, string) {
	t.Helper()
	d := t.TempDir()
	a, err := OpenAudit(d, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	return a, d
}

func TestAuditChainAndRead(t *testing.T) {
	a, _ := openAudit(t)
	for _, ev := range []string{"one", "two", "three"} {
		if err := a.Append(AuditEntry{Event: ev, User: "alice"}); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := a.Verify(); err != nil || b != nil {
		t.Fatalf("%v %+v", err, b)
	}
	got, err := a.Read(1, 1)
	if err != nil || len(got) != 1 || got[0].Event != "two" || got[0].PrevHash == "" {
		t.Fatalf("%v %+v", err, got)
	}
}

func TestAuditTamperingIsDetected(t *testing.T) {
	edit := func(f func([][]byte) [][]byte) func(*testing.T, string) {
		return func(t *testing.T, p string) {
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n"))
			lines = f(lines)
			if err := os.WriteFile(p, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	cases := []struct {
		name string
		line int
		do   func(*testing.T, string)
	}{
		{"a field changed", 2, edit(func(l [][]byte) [][]byte {
			l[1] = bytes.ReplaceAll(l[1], []byte("alice"), []byte("mallo"))
			return l
		})},
		{"a line removed", 2, edit(func(l [][]byte) [][]byte { return append(l[:1], l[2:]...) })},
		{"two lines swapped", 2, edit(func(l [][]byte) [][]byte { l[1], l[2] = l[2], l[1]; return l })},
		{"a line rewritten as junk", 2, edit(func(l [][]byte) [][]byte { l[1] = []byte("{not json"); return l })},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, d := openAudit(t)
			for _, ev := range []string{"one", "two", "three", "four"} {
				if err := a.Append(AuditEntry{Event: ev, User: "alice"}); err != nil {
					t.Fatal(err)
				}
			}
			if b, err := a.Verify(); err != nil || b != nil {
				t.Fatalf("control: %v %+v", err, b)
			}
			c.do(t, filepath.Join(d, "audit.log"))
			b, err := a.Verify()
			if err != nil {
				t.Fatal(err)
			}
			if b == nil {
				t.Fatal("tampering wasn't detected")
			}
			if b.Line != c.line {
				t.Errorf("first break at line %d, want %d: %s", b.Line, c.line, b.Reason)
			}
		})
	}
}

// Someone who rewrites a line and recomputes its own hash has made it self-consistent.
// Only the next line's link to it gives that away, which is what a chain is for.
func TestAuditRewrittenLineWithAValidHashIsDetected(t *testing.T) {
	a, d := openAudit(t)
	for _, ev := range []string{"one", "two", "three"} {
		if err := a.Append(AuditEntry{Event: ev, User: "alice"}); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.Join(d, "audit.log")
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n"))
	var e AuditEntry
	if err := json.Unmarshal(lines[1], &e); err != nil {
		t.Fatal(err)
	}
	e.User = "mallory"
	if e.Hash, err = entryHash(e); err != nil {
		t.Fatal(err)
	}
	if lines[1], err = json.Marshal(e); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := a.Verify()
	if err != nil {
		t.Fatal(err)
	}
	if b == nil || b.Line != 3 {
		t.Fatalf("the next line's link should give it away: %+v", b)
	}
}

func TestAuditTornTailIsRepairedAndRecorded(t *testing.T) {
	a, d := openAudit(t)
	for _, ev := range []string{"one", "two"} {
		if err := a.Append(AuditEntry{Event: ev}); err != nil {
			t.Fatal(err)
		}
	}
	a.Close()
	p := filepath.Join(d, "audit.log")
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"seq":3,"event":"half a li`)
	f.Close()

	a2, err := OpenAudit(d, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	defer a2.Close()
	if b, err := a2.Verify(); err != nil || b != nil {
		t.Fatalf("the repaired log should verify: %v %+v", err, b)
	}
	es, err := a2.Read(0, 0)
	if err != nil || len(es) != 3 || es[2].Event != "audit.torn-tail" || !strings.Contains(es[2].Detail, "sha256") {
		t.Fatalf("a truncation must be on record: %v %+v", err, es)
	}
	if err := a2.Append(AuditEntry{Event: "after"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := a2.Verify(); b != nil {
		t.Fatalf("%+v", b)
	}
}

func TestAuditSurvivesReopen(t *testing.T) {
	a, d := openAudit(t)
	a.Append(AuditEntry{Event: "one"})
	a.Close()
	a2, err := OpenAudit(d, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	defer a2.Close()
	a2.Append(AuditEntry{Event: "two"})
	es, _ := a2.Read(0, 0)
	if len(es) != 2 || es[1].Seq != 2 || es[1].PrevHash != es[0].Hash {
		t.Fatalf("%+v", es)
	}
	if b, _ := a2.Verify(); b != nil {
		t.Fatalf("%+v", b)
	}
}

func secretsIn(t *testing.T, dir string) *Secrets {
	t.Helper()
	s, err := OpenSecrets(filepath.Join(dir, "secrets"), KeyFile{Path: filepath.Join(dir, "keys", "master.key")}, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSecretRoundTripAndEncryption(t *testing.T) {
	d := t.TempDir()
	s := secretsIn(t, d)
	plain := []byte("correct horse battery staple")
	ref, err := s.Put(plain)
	if err != nil {
		t.Fatal(err)
	}
	if !schema.ValidSecretRef(ref) {
		t.Fatalf("bad ref %s", ref)
	}
	got, err := s.Get(ref)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("%v %q", err, got)
	}
	// On disk, it's not readable, and it's one file per secret.
	files, _ := filepath.Glob(filepath.Join(d, "secrets", "*"))
	if len(files) != 1 {
		t.Fatalf("%v", files)
	}
	data, _ := os.ReadFile(files[0])
	if bytes.Contains(data, plain) {
		t.Fatal("the secret is in plain text on disk")
	}
	// A new box reads the same store with the same key.
	s2 := secretsIn(t, d)
	if got, err := s2.Get(ref); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("after reopening: %v", err)
	}
	// Same value, new secret: a commit in history keeps the value it was made with.
	ref2, _ := s.Put(plain)
	if ref2 == ref {
		t.Error("references must not be reused")
	}
	if !s.Matches(ref, plain) || s.Matches(ref, []byte("other")) {
		t.Error("Matches is wrong")
	}
}

func TestSecretWithTheWrongKeyFails(t *testing.T) {
	d := t.TempDir()
	s := secretsIn(t, d)
	ref, _ := s.Put([]byte("value"))
	if err := os.WriteFile(filepath.Join(d, "keys", "master.key"), bytes.Repeat([]byte{7}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	s2 := secretsIn(t, d)
	if _, err := s2.Get(ref); err == nil {
		t.Fatal("decrypted with the wrong key")
	}
}

func TestSecretFilesCantBeSwapped(t *testing.T) {
	// The id is bound in as associated data, so swapping two files on disk can't
	// silently swap two secrets.
	d := t.TempDir()
	s := secretsIn(t, d)
	a, _ := s.Put([]byte("first"))
	b, _ := s.Put([]byte("second"))
	pa := filepath.Join(d, "secrets", strings.TrimPrefix(a, schema.SecretRefPrefix)+".json")
	pb := filepath.Join(d, "secrets", strings.TrimPrefix(b, schema.SecretRefPrefix)+".json")
	da, _ := os.ReadFile(pa)
	db, _ := os.ReadFile(pb)
	// Keep each file's own id field, and swap only the crypto, as an attacker would.
	var fa, fb secretFile
	json.Unmarshal(da, &fa)
	json.Unmarshal(db, &fb)
	fa.Nonce, fb.Nonce = fb.Nonce, fa.Nonce
	fa.Ciphertext, fb.Ciphertext = fb.Ciphertext, fa.Ciphertext
	na, _ := json.Marshal(fa)
	nb, _ := json.Marshal(fb)
	os.WriteFile(pa, na, 0o600)
	os.WriteFile(pb, nb, 0o600)
	if _, err := s.Get(a); err == nil {
		t.Fatal("a swapped ciphertext decrypted")
	}
}

func TestSecretPutAtRefusesADifferentValue(t *testing.T) {
	s := secretsIn(t, t.TempDir())
	ref := schema.SecretRefPrefix + schema.NewID()
	if err := s.PutAt(ref, []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if err := s.PutAt(ref, []byte("v1")); err != nil {
		t.Errorf("the same value again is fine: %v", err)
	}
	if err := s.PutAt(ref, []byte("v2")); err == nil {
		t.Error("a reference's value was overwritten")
	}
}

func TestSecretGarbageCollection(t *testing.T) {
	now := fixedNow()
	clock := func() time.Time { return now }
	d := t.TempDir()
	s, err := OpenSecrets(filepath.Join(d, "secrets"), KeyFile{Path: filepath.Join(d, "k")}, clock)
	if err != nil {
		t.Fatal(err)
	}
	kept, _ := s.Put([]byte("kept"))
	dropped, _ := s.Put([]byte("dropped"))
	if removed, err := s.CollectGarbage(map[string]bool{kept: true}, time.Hour); err != nil || len(removed) != 0 {
		t.Fatalf("too young to remove: %v %v", err, removed)
	}
	now = now.Add(2 * time.Hour)
	removed, err := s.CollectGarbage(map[string]bool{kept: true}, time.Hour)
	if err != nil || len(removed) != 1 || removed[0] != dropped {
		t.Fatalf("%v %v", err, removed)
	}
	if s.Has(dropped) || !s.Has(kept) {
		t.Error("wrong one removed")
	}
	if _, err := s.Get(kept); err != nil {
		t.Error(err)
	}
}

func TestPassKeyRoundTrip(t *testing.T) {
	k, err := NewPassKey("a long passphrase")
	if err != nil {
		t.Fatal(err)
	}
	ref := schema.SecretRefPrefix + schema.NewID()
	sealed, err := k.Seal(ref, []byte("value"))
	if err != nil {
		t.Fatal(err)
	}
	k2, err := OpenPassKey("a long passphrase", k.Salt)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := k2.Open(ref, sealed); err != nil || string(got) != "value" {
		t.Fatalf("%v %q", err, got)
	}
	wrong, _ := OpenPassKey("a different passphrase", k.Salt)
	if _, err := wrong.Open(ref, sealed); err == nil {
		t.Error("the wrong passphrase worked")
	}
	if _, err := k2.Open(schema.SecretRefPrefix+schema.NewID(), sealed); err == nil {
		t.Error("a sealed value opened under another reference")
	}
}

// R-12: numbers are assigned once and never move.
func TestAllocatorNumbersNeverMove(t *testing.T) {
	d, err := OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, _ := OpenAllocator(d)
	resolve := func(owners ...string) map[string]uint32 {
		t.Helper()
		al, err := a.Resolve(map[schema.PoolName][]string{schema.PoolTable: owners})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Commit(al); err != nil {
			t.Fatal(err)
		}
		return al.IDs[schema.PoolTable]
	}
	first := resolve("a", "b", "c")
	if first["a"] != 1000 || first["b"] != 1001 || first["c"] != 1002 {
		t.Fatalf("tables start at 1000: %v", first)
	}
	// Removing b moves nobody. A new owner gets a new number, not b's.
	second := resolve("a", "c", "d")
	if second["a"] != 1000 || second["c"] != 1002 || second["d"] != 1003 {
		t.Fatalf("%v", second)
	}
	// b comes back, by rollback say, and gets its own number back.
	third := resolve("a", "b", "c", "d")
	if third["b"] != 1001 {
		t.Fatalf("a returning owner should get its number back: %v", third)
	}
	// Reopening keeps it all.
	a2, err := OpenAllocator(d)
	if err != nil {
		t.Fatal(err)
	}
	al, err := a2.Resolve(map[schema.PoolName][]string{schema.PoolTable: {"a", "b", "c", "d", "e"}})
	if err != nil {
		t.Fatal(err)
	}
	if al.IDs[schema.PoolTable]["b"] != 1001 || al.IDs[schema.PoolTable]["e"] != 1004 {
		t.Fatalf("%v", al.IDs)
	}
}

func TestAllocatorResolveChangesNothingUntilCommit(t *testing.T) {
	d, _ := OpenDir(t.TempDir())
	a, _ := OpenAllocator(d)
	al1, err := a.Resolve(map[schema.PoolName][]string{schema.PoolTable: {"a"}})
	if err != nil {
		t.Fatal(err)
	}
	// A dry run for a different owner sees the same next number: nothing was taken.
	al2, err := a.Resolve(map[schema.PoolName][]string{schema.PoolTable: {"b"}})
	if err != nil {
		t.Fatal(err)
	}
	if al1.IDs[schema.PoolTable]["a"] != al2.IDs[schema.PoolTable]["b"] {
		t.Fatal("Resolve took a number")
	}
	if names, _ := d.List(); len(names) != 0 {
		t.Fatalf("Resolve wrote a file: %v", names)
	}
}

func TestAllocatorOrderIndependent(t *testing.T) {
	d, _ := OpenDir(t.TempDir())
	a, _ := OpenAllocator(d)
	x, _ := a.Resolve(map[schema.PoolName][]string{schema.PoolTable: {"b", "a"}})
	y, _ := a.Resolve(map[schema.PoolName][]string{schema.PoolTable: {"a", "b"}})
	if x.IDs[schema.PoolTable]["a"] != y.IDs[schema.PoolTable]["a"] {
		t.Fatal("a dry run and a commit could disagree about numbers")
	}
}

func TestAllocatorExhaustionAndPurge(t *testing.T) {
	d, _ := OpenDir(t.TempDir())
	a, _ := OpenAllocator(d)
	max := int(schema.Pools[schema.PoolTinMark].Max)
	owners := make([]string, max)
	for i := range owners {
		owners[i] = "o" + string(rune('a'+i))
	}
	al, err := a.Resolve(map[schema.PoolName][]string{schema.PoolTinMark: owners})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Commit(al); err != nil {
		t.Fatal(err)
	}
	// Overflowing a bit field would corrupt its neighbour, so it stops, naming the pool.
	_, err = a.Resolve(map[schema.PoolName][]string{schema.PoolTinMark: append(owners, "one-too-many")})
	if err == nil || !strings.Contains(err.Error(), string(schema.PoolTinMark)) {
		t.Fatalf("want an exhaustion error naming the pool: %v", err)
	}
	if err := a.Purge(schema.PoolTinMark, owners[0]); err == nil {
		t.Fatal("purged a number still in use")
	}
	// Retired isn't free: the number stays out of use until it's explicitly purged.
	al, err = a.Resolve(map[schema.PoolName][]string{schema.PoolTinMark: owners[1:]})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Commit(al); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Resolve(map[schema.PoolName][]string{schema.PoolTinMark: append(append([]string{}, owners[1:]...), "new")}); err == nil {
		t.Fatal("a retired number was reused without a purge")
	}
	if err := a.Purge(schema.PoolTinMark, owners[0]); err != nil {
		t.Fatal(err)
	}
	al, err = a.Resolve(map[schema.PoolName][]string{schema.PoolTinMark: append(append([]string{}, owners[1:]...), "new")})
	if err != nil {
		t.Fatal(err)
	}
	if al.IDs[schema.PoolTinMark]["new"] != 1 {
		t.Fatalf("the purged number should come back: %v", al.IDs)
	}
}

func TestPoolLayoutMatchesTheBitFields(t *testing.T) {
	// From the mark table in settings/firewall.md, by hand.
	cases := []struct {
		pool     schema.PoolName
		lo, hi   uint
		wantMask uint32
	}{
		{schema.PoolPacketMark, 0, 11, 0x00000fff},
		{schema.PoolRoutingMark, 12, 19, 0x000ff000},
		{schema.PoolTinMark, 20, 23, 0x00f00000},
		{schema.PoolConnMark, 0, 11, 0x00000fff},
	}
	for _, c := range cases {
		p := schema.Pools[c.pool]
		if got := p.Encode(p.Max); got != c.wantMask {
			t.Errorf("%s: largest value encodes as %#x, want %#x", c.pool, got, c.wantMask)
		}
		if got := p.Encode(p.Min); got != 1<<c.lo {
			t.Errorf("%s: smallest value encodes as %#x", c.pool, got)
		}
	}
	if schema.Pools[schema.PoolZone].Max != 62 {
		t.Error("from-zone and to-zone have 6 bits each, and the last number is self's (A-55)")
	}
	if p := schema.Pools[schema.PoolTable]; p.Min != 1000 || p.Max != 4294967294 {
		t.Errorf("table ids: %+v", p)
	}
}

// One failed write must not leave a permanent break: the entry didn't happen, so it's
// not in the file, and the next one takes its number.
func TestAuditFailedWriteLeavesNoTrace(t *testing.T) {
	a, d := openAudit(t)
	if err := a.Append(AuditEntry{Event: "one"}); err != nil {
		t.Fatal(err)
	}
	fail := true
	a.sync = func(f *os.File) error {
		if fail {
			return os.ErrInvalid
		}
		return f.Sync()
	}
	if err := a.Append(AuditEntry{Event: "failed"}); err == nil {
		t.Fatal("the failure should reach the caller, who fails closed")
	}
	fail = false
	if err := a.Append(AuditEntry{Event: "two"}); err != nil {
		t.Fatal(err)
	}
	if b, err := a.Verify(); err != nil || b != nil {
		t.Fatalf("one disk error broke the chain: %v %+v", err, b)
	}
	es, err := a.Read(0, 0)
	if err != nil || len(es) != 2 || es[1].Event != "two" || es[1].Seq != 2 {
		t.Fatalf("%v %+v", err, es)
	}
	data, _ := os.ReadFile(filepath.Join(d, "audit.log"))
	if bytes.Contains(data, []byte("failed")) {
		t.Errorf("a write reported as failed is still in the file: %s", data)
	}
}

// A kill in the middle of a prune, at each place one can land. The next open finishes it.
func TestLogInterruptedPruneIsFinishedOnOpen(t *testing.T) {
	cases := []struct {
		name   string
		remove []string
	}{
		{"anchor written, nothing removed yet", nil},
		{"an outcome left with no record", []string{recordName(1)}},
		{"one revision gone, the next not", []string{recordName(1), outcomeName(1)}},
		{"a record left with no outcome", []string{outcomeName(2)}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l, p := logWith(t, 5)
			want, err := l.chainHash(3)
			if err != nil {
				t.Fatal(err)
			}
			if err := l.dir.Save(anchorFile, anchor{First: 4, PrevHash: want}); err != nil {
				t.Fatal(err)
			}
			for _, n := range c.remove {
				if err := os.Remove(filepath.Join(p, n)); err != nil {
					t.Fatal(err)
				}
			}
			l2, err := OpenLog(p)
			if err != nil {
				t.Fatal(err)
			}
			if b := l2.Verify(); b != nil {
				t.Fatalf("an interrupted prune looks like tampering: %+v", b)
			}
			if revs := l2.Revisions(); len(revs) != 2 || revs[0] != 5 || revs[1] != 4 {
				t.Fatalf("revisions: %v", revs)
			}
			if l2.First() != 4 || l2.Head() != 5 || l2.Running() != 5 {
				t.Errorf("first %d head %d running %d", l2.First(), l2.Head(), l2.Running())
			}
			names, _ := l2.dir.List()
			for _, n := range names {
				if strings.HasPrefix(n, "0000000") && n < recordName(4) {
					t.Errorf("%s should be gone", n)
				}
			}
		})
	}
}

// An HA secondary adopts the primary's numbers: an owner gets the primary's number, a live owner
// here holding it moves to a fresh one, a retired one holding it goes, and the next commit's
// Resolve keeps what was adopted. The secondary's own zones came first, as on the lab's pair, so
// without adopting, the primary's zones got other numbers here than there.
func TestAllocatorAdopt(t *testing.T) {
	d, _ := OpenDir(t.TempDir())
	a, _ := OpenAllocator(d)
	commit := func(owners ...string) map[string]uint32 {
		t.Helper()
		al, err := a.Resolve(map[schema.PoolName][]string{schema.PoolZone: owners})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Commit(al); err != nil {
			t.Fatal(err)
		}
		return al.IDs[schema.PoolZone]
	}
	own := commit("b-lan", "b-wan", "b-old") // in name order: 1, 3, 2
	commit("b-lan", "b-wan")                 // b-old retired, still holding 2
	if own["b-lan"] != 1 || own["b-old"] != 2 {
		t.Fatalf("%v", own)
	}
	// The primary's zones are 1, held here by a live owner, and 2, by a retired one.
	if err := a.Adopt(map[schema.PoolName]map[string]uint32{schema.PoolZone: {"a-wan": 1, "a-lan": 2}}); err != nil {
		t.Fatal(err)
	}
	got := a.Owned()[schema.PoolZone]
	if got["a-wan"] != 1 || got["a-lan"] != 2 {
		t.Errorf("adopted %v", got)
	}
	if n := got["b-lan"]; n == 1 || n == 2 || n == 3 || n == 0 {
		t.Errorf("the live owner holding an adopted number has %d", n)
	}
	if _, ok := got["b-old"]; ok {
		t.Error("a retired owner kept an adopted number")
	}
	// The next commit, the primary's tree with this box's own rows gone, keeps the adopted numbers,
	// and a new owner never gets one of them.
	after := commit("a-wan", "a-lan", "a-dmz")
	if after["a-wan"] != 1 || after["a-lan"] != 2 || after["a-dmz"] == 1 || after["a-dmz"] == 2 {
		t.Errorf("after the commit %v", after)
	}
	// Reopened, it's all still there.
	a2, _ := OpenAllocator(d)
	if n := a2.Owned()[schema.PoolZone]["a-lan"]; n != 2 {
		t.Errorf("reopened: a-lan %d", n)
	}
	if err := a.Adopt(map[schema.PoolName]map[string]uint32{schema.PoolZone: {"x": 9999}}); err == nil {
		t.Error("a number outside the pool was adopted")
	}
}

// An adoption that lands between a commit's Resolve and its Commit isn't overwritten by the
// state that Resolve cloned. The stale proposal is refused, the adopted numbers stay, and a fresh
// Resolve sees them. The positive control: with nothing in between, the same Commit goes through.
func TestAllocatorCommitRefusesAStaleProposal(t *testing.T) {
	d, _ := OpenDir(t.TempDir())
	a, _ := OpenAllocator(d)
	need := map[schema.PoolName][]string{schema.PoolZone: {"b-lan", "b-wan"}}
	al, err := a.Resolve(need)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Commit(al); err != nil {
		t.Fatalf("control: a proposal with nothing in between was refused: %v", err)
	}
	// A commit resolves, then the primary's numbers arrive, then the commit saves.
	stale, err := a.Resolve(map[schema.PoolName][]string{schema.PoolZone: {"b-lan", "b-wan", "b-dmz"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Adopt(map[schema.PoolName]map[string]uint32{schema.PoolZone: {"a-wan": 1}}); err != nil {
		t.Fatal(err)
	}
	err = a.Commit(stale)
	if !errors.Is(err, ErrAllocationStale) {
		t.Errorf("a proposal resolved before an adoption was saved over it: %v", err)
	}
	if n := a.Owned()[schema.PoolZone]["a-wan"]; n != 1 {
		t.Errorf("the adopted number is gone from memory: a-wan %d", n)
	}
	a2, _ := OpenAllocator(d)
	if n := a2.Owned()[schema.PoolZone]["a-wan"]; n != 1 {
		t.Errorf("the adopted number is gone from disk: a-wan %d", n)
	}
	// Resolving again sees the adoption, and that proposal goes through.
	fresh, err := a.Resolve(map[schema.PoolName][]string{schema.PoolZone: {"a-wan", "b-lan", "b-wan", "b-dmz"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Commit(fresh); err != nil {
		t.Fatal(err)
	}
	if got := fresh.IDs[schema.PoolZone]; got["a-wan"] != 1 || got["b-lan"] == 1 || got["b-dmz"] == 1 {
		t.Errorf("after a fresh resolve: %v", got)
	}
	// A purge is the same: a proposal resolved before it doesn't bring the purged owner back.
	before, _ := a.Resolve(map[schema.PoolName][]string{schema.PoolZone: {"a-wan", "b-lan", "b-wan"}})
	if err := a.Commit(before); err != nil {
		t.Fatal(err)
	}
	stale, _ = a.Resolve(map[schema.PoolName][]string{schema.PoolZone: {"a-wan", "b-lan", "b-wan"}})
	if err := a.Purge(schema.PoolZone, "b-dmz"); err != nil {
		t.Fatal(err)
	}
	if err := a.Commit(stale); !errors.Is(err, ErrAllocationStale) {
		t.Errorf("a proposal resolved before a purge was saved over it: %v", err)
	}
}
