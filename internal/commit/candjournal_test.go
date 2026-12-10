package commit_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// T-COMMIT-6: the candidate as a journal (A-2093 to A-2097). What a candidate holds is read back through the
// engine's own answers (the diff and the digest), and the expected states are the ones the test made
// with its own edits before the file was touched, not anything derived from the journal code.

// candState is what a client can see of a candidate: its rows as a diff, its pending count and digest.
type candState struct {
	Pending int
	Digest  string
	Rows    string
}

func stateOf(t *testing.T, e *commit.Engine, a commit.Actor, id string) candState {
	t.Helper()
	info, err := e.CandidateInfoOf(a, id)
	if err != nil {
		t.Fatalf("candidate %s: %v", id, err)
	}
	d, err := e.Diff(a, id)
	if err != nil {
		t.Fatalf("diff: %v", err)
	}
	rows, err := json.Marshal(d.Rows)
	if err != nil {
		t.Fatal(err)
	}
	return candState{Pending: info.Pending, Digest: info.Digest, Rows: string(rows)}
}

func journalOf(b *testbox.Box, id string) string {
	return filepath.Join(b.Dir, "candidates", id+".jsonl")
}

// stageBothFamilies makes edits of every kind, with IPv4 and IPv6 values, and returns the candidate.
func stageBothFamilies(t *testing.T, b *testbox.Box, a commit.Actor) string {
	t.Helper()
	c := b.Candidate(a)
	b.Add(a, c, "/test/link", F{"name": "wan0", "mtu": 1400})
	b.Add(a, c, "/test/tunnel", F{"name": "tun0", "parent": "wan0", "peer-endpoint": "[2001:db8::2]:51820", "address": "192.0.2.1/24"})
	b.Add(a, c, "/test/route", F{"dst": "198.51.100.0/24", "via": "tun0", "gateway": "192.0.2.254"})
	b.Add(a, c, "/test/route", F{"dst": "2001:db8:1::/48", "via": "tun0", "gateway": "fe80::1%wan0"})
	b.Set(a, c, "/test/tunnel", "tun0", F{"dns": []any{"192.0.2.53", "2001:db8::53"}})
	return c
}

// Every edit is in the journal: after a restart the candidate is what it was, both families' values
// included, and its file is a journal with a record for each edit, not one document rewritten.
func TestCandidateJournalKeepsEveryEdit(t *testing.T) {
	b := testbox.New(t)
	root := testbox.Admin("root")
	c := stageBothFamilies(t, b, root)
	b.Set(root, c, "/test/route", "198.51.100.0/24", F{"distance": 20})
	if _, err := b.Engine.Remove(root, c, "/test/route", "2001:db8:1::/48"); err != nil {
		t.Fatal(err)
	}
	b.Add(root, c, "/test/route", F{"dst": "2001:db8:2::/48", "via": "tun0"})
	want := stateOf(t, b.Engine, root, c)
	for _, v := range []string{"198.51.100.0/24", "2001:db8:2::/48", "2001:db8::53", "192.0.2.53"} {
		if !strings.Contains(want.Rows, v) {
			t.Fatalf("the diff should show %s: %s", v, want.Rows)
		}
	}
	data, err := os.ReadFile(journalOf(b, c))
	if err != nil {
		t.Fatalf("the candidate's journal: %v", err)
	}
	if n := bytes.Count(data, []byte("\n")); n != 9 {
		t.Errorf("the journal has %d records, want 9 (the start and one for each of eight edits)", n)
	}
	if _, err := os.Stat(filepath.Join(b.Dir, "candidates", c+".json")); !os.IsNotExist(err) {
		t.Errorf("there should be no whole-candidate file: %v", err)
	}
	b.Restart()
	if got := stateOf(t, b.Engine, root, c); got != want {
		t.Errorf("after a restart:\n got %+v\nwant %+v", got, want)
	}
	if msg := commit.CandidateConsistentForTest(b.Engine, c); msg != "" {
		t.Error(msg)
	}
	// Loading folded the edits into one start record.
	if data, _ := os.ReadFile(journalOf(b, c)); bytes.Count(data, []byte("\n")) != 1 {
		t.Errorf("after loading, the journal should be one start record:\n%s", data)
	}
	// The control: the candidate still commits, so what was read back is a real candidate.
	if rep := b.Commit(root, c); rep.Status != commit.StatusApplied {
		t.Fatalf("commit after the restart: %+v", rep)
	}
}

// A power cut can tear the record being appended. Whatever the tear leaves (a cut line, zeros after
// it, a line of junk), the candidate comes back as it was before that edit, with nothing earlier lost
// and nothing in the audit log about a damaged candidate; and the next edit after it is kept, so the
// torn bytes were cut away before anything was appended after them. The control is the untorn file,
// which gives the last edit too.
func TestCandidateTornLastRecordIsDropped(t *testing.T) {
	b := testbox.New(t)
	root := testbox.Admin("root")
	c := stageBothFamilies(t, b, root)
	// A restart folds the edits into the start record, so the file is the start and the one edit torn
	// below: a tear that is not cut away before the next append then shows as damage.
	b.Restart()
	before := stateOf(t, b.Engine, root, c)
	b.Set(root, c, "/test/route", "2001:db8:1::/48", F{"distance": 30})
	after := stateOf(t, b.Engine, root, c)
	if before == after {
		t.Fatal("the last edit should change the candidate")
	}
	path := journalOf(b, c)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	last := bytes.LastIndexByte(data[:len(data)-1], '\n') + 1
	if last <= 0 || last >= len(data) {
		t.Fatalf("no last record in:\n%s", data)
	}
	if err := b.Engine.Close(); err != nil {
		t.Fatal(err)
	}
	type variant struct {
		name string
		data []byte
	}
	cut := func(n int) []byte { return append([]byte{}, data[:n]...) }
	variants := []variant{
		{"nothing of it", cut(last)},
		{"one byte", cut(last + 1)},
		{"half", cut(last + (len(data)-last)/2)},
		{"all but the newline", cut(len(data) - 1)},
		{"half then zeros", append(cut(last+(len(data)-last)/2), make([]byte, 300)...)},
		{"a line of junk", append(cut(last), []byte("{\"check\":\"0000000000000000\",\"record\":{\"kind\":\"edit\"}}\n")...)},
		{"the record with a byte changed", func() []byte {
			d := cut(len(data))
			d[last+(len(data)-last)*3/4] ^= 0x01
			return d
		}()},
		{"a value changed, still JSON", bytes.Replace(cut(len(data)), []byte(`"distance":30`), []byte(`"distance":31`), 1)},
	}
	if bytes.Equal(variants[len(variants)-1].data, data) {
		t.Fatalf("the last record should hold the distance it set:\n%s", data[last:])
	}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			if err := os.WriteFile(path, v.data, 0o600); err != nil {
				t.Fatal(err)
			}
			b.Start()
			defer func() { b.Engine.Close() }()
			if got := stateOf(t, b.Engine, root, c); got != before {
				t.Errorf("a torn last record should leave the candidate as before it:\n got %+v\nwant %+v", got, before)
			}
			if n := countAudit(b, "candidate.unreadable", c); n != 0 {
				t.Errorf("a torn last record is not damage, but the audit log has %d entries saying so", n)
			}
			// The next edit is appended after the good records, and kept.
			b.Set(root, c, "/test/route", "198.51.100.0/24", F{"distance": 40})
			want := stateOf(t, b.Engine, root, c)
			if err := b.Engine.Close(); err != nil {
				t.Fatal(err)
			}
			b.Start()
			if got := stateOf(t, b.Engine, root, c); got != want {
				t.Errorf("the edit after a torn record was lost:\n got %+v\nwant %+v", got, want)
			}
		})
	}
	t.Run("control: untorn", func(t *testing.T) {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		b.Start()
		defer func() { b.Engine.Close() }()
		if got := stateOf(t, b.Engine, root, c); got != after {
			t.Errorf("the whole journal should give the last edit:\n got %+v\nwant %+v", got, after)
		}
	})
	t.Run("a record that does not arrive at its digest is damage", func(t *testing.T) {
		// Whole and checked, but its sum is not where its rows lead: a replay that went wrong.
		var line struct {
			Check  string         `json:"check"`
			Record map[string]any `json:"record"`
		}
		if err := json.Unmarshal(data[last:], &line); err != nil {
			t.Fatal(err)
		}
		line.Record["sum"] = strings.Repeat("0", 64)
		raw, _ := json.Marshal(line.Record)
		out, _ := json.Marshal(map[string]any{"check": checkOf(raw), "record": json.RawMessage(raw)})
		d := append(append(cut(last), out...), '\n')
		if err := os.WriteFile(path, d, 0o600); err != nil {
			t.Fatal(err)
		}
		n := 0
		b.Start()
		defer func() { b.Engine.Close() }()
		n = countAudit(b, "candidate.unreadable", c)
		if _, err := b.Engine.CandidateInfoOf(root, c); err == nil || n != 1 {
			t.Errorf("a record off its digest should drop the candidate, loudly: %v, %d audit entries", err, n)
		}
	})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Run("a bad record with a good one after it is damage", func(t *testing.T) {
		// An edit record changed, with a good one after it: the last record's bytes, damaged, put in
		// before the last record itself.
		bad := append([]byte{}, data[last:]...)
		bad[len(bad)/2] ^= 0x01
		d := append(append(cut(last), bad...), data[last:]...)
		if err := os.WriteFile(path, d, 0o600); err != nil {
			t.Fatal(err)
		}
		b.Start()
		defer func() { b.Engine.Close() }()
		if _, err := b.Engine.CandidateInfoOf(root, c); err == nil {
			t.Error("a candidate with a damaged record in the middle should not be read")
		}
		if countAudit(b, "candidate.unreadable", c) != 2 {
			t.Error("dropping a damaged candidate must be in the audit log")
		}
	})
	b.Start() // for the box's own cleanup
}

// The journal is rewritten as one record once it has grown by its own size: it stays within about
// twice the candidate, and the rewrite keeps everything. The control is the same edits with the
// rewrite held off, which leave a record for each.
func TestCandidateJournalIsCompacted(t *testing.T) {
	for _, compact := range []bool{true, false} {
		t.Run(map[bool]string{true: "compacted", false: "control"}[compact], func(t *testing.T) {
			b := testbox.New(t, func(o *commit.Options) {
				if compact {
					o.CandidateCompactBytes = 1 // the candidate's own size
				} else {
					o.CandidateCompactBytes = 1 << 40
				}
			})
			root := testbox.Admin("root")
			c := stageBothFamilies(t, b, root)
			for i := range 60 {
				b.Set(root, c, "/test/link", "wan0", F{"alias": "edit-" + strconv.Itoa(i)})
			}
			want := stateOf(t, b.Engine, root, c)
			data, err := os.ReadFile(journalOf(b, c))
			if err != nil {
				t.Fatal(err)
			}
			lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
			if compact {
				if len(data) > 2*len(lines[0])+600 {
					t.Errorf("the journal is %d bytes with a start record of %d: it should have been rewritten", len(data), len(lines[0]))
				}
			} else if len(lines) != 66 {
				t.Errorf("without the rewrite the journal should have 66 records, has %d", len(lines))
			}
			b.Restart()
			if got := stateOf(t, b.Engine, root, c); got != want {
				t.Errorf("after a restart:\n got %+v\nwant %+v", got, want)
			}
		})
	}
}

// A candidate saved whole, as before the journal (format 1, no number), is read, rewritten as a journal
// and the old file removed. The file is written here by hand as that version wrote it. Where both are
// there (a crash after the journal was written), the journal is the newer and wins.
func TestCandidateSavedWholeIsRead(t *testing.T) {
	b := testbox.New(t)
	root := testbox.Admin("root")
	const id = "01JCABCDE0000000000000000A"
	whole := `{
  "id": "` + id + `",
  "owner": "root",
  "base": 0,
  "created": "2026-01-02T03:04:05Z",
  "touched": "2026-01-02T03:04:05Z",
  "changes": [
    {"path": "/test/link", "id": "01JCABCDE0000000000000KNK1", "op": "add", "set": {"mtu": 1400, "name": "wan0"}},
    {"path": "/test/route", "id": "01JCABCDE0000000000000RT04", "op": "add", "set": {"dst": "198.51.100.0/24", "via": "01JCABCDE0000000000000TVN1"}},
    {"path": "/test/route", "id": "01JCABCDE0000000000000RT06", "op": "add", "set": {"dst": "2001:db8:1::/48", "via": "01JCABCDE0000000000000TVN1"}},
    {"path": "/test/tunnel", "id": "01JCABCDE0000000000000TVN1", "op": "add", "set": {"name": "tun0", "parent": "01JCABCDE0000000000000KNK1", "peer-endpoint": "[2001:db8::2]:51820"}}
  ]
}`
	dir := filepath.Join(b.Dir, "candidates")
	if err := b.Engine.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, id+".json"), []byte(whole), 0o600); err != nil {
		t.Fatal(err)
	}
	b.Start()
	st := stateOf(t, b.Engine, root, id)
	if st.Pending != 4 {
		t.Fatalf("the whole candidate's four rows: %+v", st)
	}
	for _, v := range []string{"198.51.100.0/24", "2001:db8:1::/48", "[2001:db8::2]:51820"} {
		if !strings.Contains(st.Rows, v) {
			t.Errorf("the diff should show %s: %s", v, st.Rows)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, id+".json")); !os.IsNotExist(err) {
		t.Errorf("the whole file should be gone once rewritten: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, id+".jsonl")); err != nil {
		t.Errorf("the journal should have been written: %v", err)
	}
	if msg := commit.CandidateConsistentForTest(b.Engine, id); msg != "" {
		t.Error(msg)
	}
	// An edit after it is a journal record, and the lot survives a restart.
	b.Set(root, id, "/test/link", "wan0", F{"alias": "after"})
	want := stateOf(t, b.Engine, root, id)
	b.Restart()
	if got := stateOf(t, b.Engine, root, id); got != want {
		t.Errorf("after a restart:\n got %+v\nwant %+v", got, want)
	}

	t.Run("both files", func(t *testing.T) {
		if err := b.Engine.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, id+".json"), []byte(whole), 0o600); err != nil {
			t.Fatal(err)
		}
		b.Start()
		if got := stateOf(t, b.Engine, root, id); got != want {
			t.Errorf("the journal should win over a whole file left beside it:\n got %+v\nwant %+v", got, want)
		}
		if _, err := os.Stat(filepath.Join(dir, id+".json")); !os.IsNotExist(err) {
			t.Errorf("the whole file should be removed: %v", err)
		}
	})
	if rep := b.Commit(root, id); rep.Status != commit.StatusApplied {
		t.Fatalf("the read candidate should commit: %+v", rep)
	}
}

// A journal of a newer format (A-1528's rule) is not read and not dropped: it is left as it is for the
// newer core, and the audit log says so. The control is the same record at this build's format, which
// is read.
func TestCandidateJournalOfANewerFormatIsKept(t *testing.T) {
	b := testbox.New(t)
	root := testbox.Admin("root")
	c := b.Candidate(root)
	b.Add(root, c, "/test/link", F{"name": "wan0"})
	b.Restart() // folds the journal into its start record
	path := journalOf(b, c)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var line struct {
		Check  string         `json:"check"`
		Record map[string]any `json:"record"`
	}
	if err := json.Unmarshal(data, &line); err != nil {
		t.Fatal(err)
	}
	if line.Record["format"] != float64(3) {
		t.Fatalf("the start record should carry format 3: %v", line.Record)
	}
	for _, tc := range []struct {
		name  string
		edit  func(map[string]any)
		newer bool
	}{
		{"format 4", func(r map[string]any) { r["format"] = 4 }, true},
		{"format 4 with a key this build lacks", func(r map[string]any) { r["format"] = 4; r["later"] = true }, true},
		{"control: format 3", func(map[string]any) {}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := map[string]any{}
			for k, v := range line.Record {
				rec[k] = v
			}
			tc.edit(rec)
			raw, _ := json.Marshal(rec)
			out, _ := json.Marshal(map[string]any{"check": checkOf(raw), "record": json.RawMessage(raw)})
			out = append(out, '\n')
			newer := countAudit(b, "candidate.unreadable", "newer")
			if err := b.Engine.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, out, 0o600); err != nil {
				t.Fatal(err)
			}
			b.Start()
			_, err := b.Engine.CandidateInfoOf(root, c)
			if tc.newer {
				if err == nil {
					t.Error("a newer journal should not be read")
				}
				if got, _ := os.ReadFile(path); !bytes.Equal(got, out) {
					t.Error("a newer journal must be left exactly as it was")
				}
				if countAudit(b, "candidate.unreadable", "newer") != newer+1 {
					t.Error("the audit log should say the candidate is a newer one's")
				}
			} else if err != nil {
				t.Errorf("this build's format should be read: %v", err)
			}
		})
	}
}

// countAudit is how many entries of an event the audit log has whose detail holds a text.
func countAudit(b *testbox.Box, event, detail string) int {
	n := 0
	for _, en := range b.Audit() {
		if en.Event == event && strings.Contains(en.Detail, detail) {
			n++
		}
	}
	return n
}

func firstPolicy(b *testbox.Box, a commit.Actor, c string) string {
	cfg, err := b.Engine.View(a, c)
	if err != nil {
		return ""
	}
	if rows := cfg.Rows("/test/policy"); len(rows) > 0 {
		return rows[0].ID
	}
	return ""
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// checkOf is the journal's check of a record, written out here from the format: the first 8 bytes of
// its SHA-256, in hex.
func checkOf(raw []byte) string {
	return sha256Hex(raw)[:16]
}

// The digest is the changes' alone (D-05): edits that end at the same changes by other routes give the
// same digest, undo gives back the earlier one, and an edit that changes nothing leaves it. Kept up to
// date edit by edit, it must equal the one worked out from all the changes, through every kind of edit,
// commits by another session, and reads that hand the view out.
func TestCandidateDigestIsTheChangesAlone(t *testing.T) {
	b := testbox.New(t)
	root := testbox.Admin("root")
	setup := b.Candidate(root)
	b.Add(root, setup, "/test/link", F{"name": "wan0"})
	b.Add(root, setup, "/test/link", F{"name": "lan0"})
	b.MustApply(root, setup)

	x, y := b.Candidate(root), b.Candidate(root)
	b.Set(root, x, "/test/link", "wan0", F{"mtu": 1400})
	empty := stateOf(t, b.Engine, root, y).Digest
	b.Set(root, y, "/test/link", "wan0", F{"alias": "a"})
	b.Set(root, y, "/test/link", "wan0", F{"mtu": 1400})
	withAlias := stateOf(t, b.Engine, root, y).Digest
	b.Set(root, y, "/test/link", "wan0", F{"alias": nil})
	if dx, dy := stateOf(t, b.Engine, root, x).Digest, stateOf(t, b.Engine, root, y).Digest; dx != dy {
		t.Errorf("the same changes by two routes: %s and %s", dx, dy)
	}
	if _, err := b.Engine.Undo(root, y, false); err != nil {
		t.Fatal(err)
	}
	if d := stateOf(t, b.Engine, root, y).Digest; d != withAlias {
		t.Errorf("undo should give back the digest before the edit: %s, want %s", d, withAlias)
	}
	if b.Set(root, y, "/test/link", "wan0", F{"alias": "a"}) {
		t.Error("setting a value already set should change nothing")
	}
	if d := stateOf(t, b.Engine, root, y).Digest; d != withAlias {
		t.Errorf("an edit that changes nothing changed the digest: %s, want %s", d, withAlias)
	}
	if withAlias == empty {
		t.Error("the control: an edit that changes something must change the digest")
	}

	// Every kind of edit, at random, checked against the digest and view worked out from scratch.
	other := b.Candidate(root)
	rng := rand.New(rand.NewPCG(1, 2))
	names := []string{}
	for step := range 400 {
		var err error
		switch k := rng.IntN(12); k {
		case 0, 1:
			n := "l" + strconv.Itoa(step)
			_, _, err = b.Engine.Add(root, x, "/test/link", F{"name": n, "mtu": 1300 + rng.IntN(200)}, commit.Placement{})
			if err == nil {
				names = append(names, n)
			}
		case 2:
			if len(names) > 0 {
				_, _, err = b.Engine.Set(root, x, "/test/link", names[rng.IntN(len(names))], F{"alias": "s" + strconv.Itoa(rng.IntN(3))}, false)
			}
		case 3:
			if len(names) > 0 {
				i := rng.IntN(len(names))
				if _, err = b.Engine.Remove(root, x, "/test/link", names[i]); err == nil {
					names = append(names[:i], names[i+1:]...)
				}
			}
		case 4:
			_, err = b.Engine.Undo(root, x, false)
		case 5:
			_, err = b.Engine.Undo(root, x, true)
		case 6:
			// An ordered row, placed first, so a later one moves the others' order.
			_, _, err = b.Engine.Add(root, x, "/test/policy", F{"name": "p" + strconv.Itoa(step), "action": "drop",
				"source-range": []string{"198.51.100.1-198.51.100.9", "2001:db8::1-2001:db8::9"}[rng.IntN(2)]}, commit.Placement{Before: firstPolicy(b, root, x)})
		case 7:
			_, _, err = b.Engine.Set(root, x, "/test/link", []string{"wan0", "lan0"}[rng.IntN(2)], F{"mtu": 1280 + rng.IntN(3)}, false)
		case 8:
			// Another session commits under it, so the running config moves.
			_, _, err = b.Engine.Set(root, other, "/test/link", []string{"wan0", "lan0"}[rng.IntN(2)], F{"mtu": 1280 + rng.IntN(3)}, false)
			if err == nil {
				b.Commit(root, other)
				other = b.Candidate(root)
			}
		case 9:
			_, err = b.Engine.View(root, x) // hands the view out
		case 10:
			_, err = b.Engine.Rebase(root, x, []string{"ours", "theirs"}[rng.IntN(2)])
		case 11:
			if rng.IntN(4) == 0 {
				_, err = b.Engine.DiscardUnder(root, x, "/test/policy", "")
			}
		}
		_ = err // refusals are part of it: an edit refused must leave everything as it was
		if msg := commit.CandidateConsistentForTest(b.Engine, x); msg != "" {
			t.Fatalf("step %d: %s", step, msg)
		}
	}
	want := stateOf(t, b.Engine, root, x)
	b.Restart()
	if got := stateOf(t, b.Engine, root, x); got.Digest != want.Digest || got.Pending != want.Pending {
		t.Errorf("after a restart the digest should be the same:\n got %+v\nwant %+v", got, want)
	}
}

// What an edit costs must not grow with the candidate's size (A-2065). Measured with the bytes
// an edit allocates, as a time on a shared box is noise: before the journal, each edit copied every
// change and wrote the whole candidate, so its allocations grew with the rows; now it is what the edit
// touched. Compaction is held off, as its cost is spread over many edits and would land in one window
// or the other. The control is the same measure at the small size, against which the large one is held.
func TestCandidateEditCostDoesNotGrowWithItsSize(t *testing.T) {
	b := testbox.New(t, func(o *commit.Options) { o.CandidateCompactBytes = 1 << 40 })
	root := b.Session("root")
	c := b.Candidate(root)
	i := 0
	add := func() {
		i++
		b.Add(root, c, "/test/link", F{"name": "n" + strconv.Itoa(i), "mtu": 1400 + i%100})
	}
	measure := func(n int) uint64 {
		runtime.GC()
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		for range n {
			add()
		}
		runtime.ReadMemStats(&m1)
		return (m1.TotalAlloc - m0.TotalAlloc) / uint64(n)
	}
	for i < 200 {
		add()
	}
	small := measure(100)
	for i < 3000 {
		add()
	}
	large := measure(100)
	t.Logf("bytes allocated an edit: %d at 200 rows, %d at 3,000", small, large)
	if small == 0 || large > small*3/2 {
		t.Errorf("an edit at 3,000 rows allocates %d bytes against %d at 200: it grows with the candidate", large, small)
	}
}

// The kept view (A-2095) is changed in place between edits only while nothing else holds it: a view
// handed out stays as it was when read. And it follows the running config: a commit by another session
// shows in the candidate's view at once. The controls are the later view, which has the edit, and the
// row the other session did not touch.
func TestAKeptViewIsNeitherSharedNorStale(t *testing.T) {
	b := testbox.New(t)
	root := testbox.Admin("root")
	setup := b.Candidate(root)
	b.Add(root, setup, "/test/link", F{"name": "wan0"})
	b.Add(root, setup, "/test/link", F{"name": "lan0"})
	b.MustApply(root, setup)
	c := b.Candidate(root)
	b.Add(root, c, "/test/link", F{"name": "dmz0"})
	b.Add(root, c, "/test/link", F{"name": "dmz1"})
	v1, err := b.Engine.View(root, c)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		b.Add(root, c, "/test/link", F{"name": "more" + strconv.Itoa(i)})
		b.Set(root, c, "/test/link", "dmz0", F{"mtu": 1300 + i})
	}
	if n := len(v1.Rows("/test/link")); n != 4 {
		t.Errorf("a view handed out changed under its holder: %d links, want 4", n)
	}
	if r, _ := v1.Row("/test/link", rowID(t, v1, "dmz0")); r.Get("mtu").String() != "" && !r.Get("mtu").IsZero() {
		t.Errorf("a view handed out has a later edit: %v", r.Get("mtu"))
	}
	v2, _ := b.Engine.View(root, c)
	if n := len(v2.Rows("/test/link")); n != 9 {
		t.Errorf("the later view should have the edits: %d links, want 9", n)
	}
	// Another session commits a change the candidate does not touch.
	o := b.Candidate(root)
	b.Set(root, o, "/test/link", "lan0", F{"mtu": 1280})
	b.MustApply(root, o)
	v3, _ := b.Engine.View(root, c)
	if r, _ := v3.Row("/test/link", rowID(t, v3, "lan0")); r.Get("mtu").String() != "1280" {
		t.Errorf("the candidate's view should show the newer commit: lan0 mtu %v", r.Get("mtu"))
	}
	if r, _ := v3.Row("/test/link", rowID(t, v3, "dmz0")); r.Get("mtu").String() != "1304" {
		t.Errorf("the control: the candidate's own edit stays: dmz0 mtu %v", r.Get("mtu"))
	}
	if msg := commit.CandidateConsistentForTest(b.Engine, c); msg != "" {
		t.Error(msg)
	}
	// A conflict, then the change behind it discarded: the conflict goes with it. The control is the
	// conflict being there first.
	b.Set(root, c, "/test/link", "wan0", F{"mtu": 1400})
	o2 := b.Candidate(root)
	b.Set(root, o2, "/test/link", "wan0", F{"mtu": 1300})
	b.MustApply(root, o2)
	if d, err := b.Engine.Diff(root, c); err != nil || len(d.Conflicts) == 0 {
		t.Fatalf("both changed wan0's mtu, so there should be a conflict: %v %v", d, err)
	}
	if _, err := b.Engine.DiscardUnder(root, c, "/test/link", "wan0"); err != nil {
		t.Fatal(err)
	}
	if d, _ := b.Engine.Diff(root, c); len(d.Conflicts) != 0 {
		t.Errorf("the change behind the conflict is gone, so the conflict should be: %v", d.Conflicts)
	}
}

func rowID(t *testing.T, cfg interface {
	Rows(string) []schema.Row
}, name string) string {
	t.Helper()
	for _, r := range cfg.Rows("/test/link") {
		if r.Get("name").Str() == name {
			return r.ID
		}
	}
	t.Fatalf("no link %s", name)
	return ""
}

// A save that fails leaves the candidate as it was, in memory and on disk: here the journal cannot be
// opened (a directory where the file was). With the file back, the next edit rewrites it whole, and a
// restart reads what the client was told, without the failed edit. The control is the edit after.
func TestAFailedSaveLeavesTheCandidateAsItWas(t *testing.T) {
	b := testbox.New(t)
	root := testbox.Admin("root")
	c := stageBothFamilies(t, b, root)
	before := stateOf(t, b.Engine, root, c)
	path := journalOf(b, c)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Engine.Set(root, c, "/test/route", "198.51.100.0/24", F{"distance": 50}, false); err == nil {
		t.Fatal("an edit that can't be saved should fail")
	}
	if got := stateOf(t, b.Engine, root, c); got != before {
		t.Errorf("a failed save changed the candidate:\n got %+v\nwant %+v", got, before)
	}
	if msg := commit.CandidateConsistentForTest(b.Engine, c); msg != "" {
		t.Error(msg)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	b.Set(root, c, "/test/route", "2001:db8:1::/48", F{"distance": 60})
	want := stateOf(t, b.Engine, root, c)
	if strings.Contains(want.Rows, "50") && !strings.Contains(before.Rows, "50") {
		t.Errorf("the failed edit's value is in the candidate: %s", want.Rows)
	}
	b.Restart()
	if got := stateOf(t, b.Engine, root, c); got != want {
		t.Errorf("after a restart:\n got %+v\nwant %+v", got, want)
	}
}

// A rewrite that fails after the rename leaves the file ahead of memory; the next save must rewrite it
// from memory, so a restart finds a journal that arrives at its digest. Control: the same
// edits with no failure also survive a restart.
func TestJournalRewriteFailingAfterRenameDoesNotLoseTheCandidate(t *testing.T) {
	b := testbox.New(t, func(o *commit.Options) { o.CandidateCompactBytes = 700 })
	root := testbox.Admin("root")
	c := b.Candidate(root)
	b.Add(root, c, "/test/link", F{"name": "wan0", "mtu": 1400})
	restore := commit.FailJournalWriteAfterRenameForTest(1)
	// A large edit is due a rewrite, and the rewrite fails after the rename.
	var dns []any
	for i := range 8 {
		dns = append(dns, fmt.Sprintf("2001:db8:%x::53", i+1))
	}
	if _, _, err := b.Engine.Add(root, c, "/test/tunnel", F{"name": "tun0", "parent": "wan0", "peer-endpoint": "[2001:db8::2]:51820", "address": "192.0.2.1/24", "dns": dns}, commit.Placement{}); err == nil || !strings.Contains(err.Error(), "directory sync") {
		t.Fatalf("the failing rewrite should refuse the edit: %v", err)
	}
	restore()
	if !commit.JournalDirtyForTest(b.Engine, c) {
		t.Error("a rewrite that failed after its rename leaves the file unknown: it is to be rewritten at the next save")
	}
	for i := range 2 {
		b.Set(root, c, "/test/link", "wan0", F{"alias": "a" + strconv.Itoa(i)})
	}
	b.Add(root, c, "/test/link", F{"name": "lan0", "mtu": 1500})
	want := stateOf(t, b.Engine, root, c)
	b.Restart()
	if got := stateOf(t, b.Engine, root, c); got != want {
		t.Errorf("after a restart:\n got %+v\nwant %+v", got, want)
	}
}
