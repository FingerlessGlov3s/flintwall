package backup

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func sample() (Header, Payload) {
	return Header{Box: "edge-1", SchemaVersion: 3, Revision: 12, Time: time.Date(2026, 11, 6, 3, 0, 0, 0, time.UTC), HasSecrets: true},
		Payload{Config: json.RawMessage(`{"format":"flintwall-config","objects":{}}`),
			Personal: &Personal{Preferences: json.RawMessage(`{"alice":{}}`)}}
}

func TestSealOpenRoundTrip(t *testing.T) {
	h, p := sample()
	data, err := Seal(h, p, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	// The header reads with no passphrase.
	got, err := ReadHeader(data)
	if err != nil || got.Box != "edge-1" || got.Revision != 12 || !got.HasSecrets || got.Format != FormatName {
		t.Fatalf("%+v %v", got, err)
	}
	h2, p2, err := Open(data, "correct horse battery")
	if err != nil || h2.Revision != 12 || !bytes.Equal(p2.Config, p.Config) || string(p2.Personal.Preferences) != `{"alice":{}}` {
		t.Fatalf("%+v %s %v", h2, p2.Config, err)
	}
	// The body is not readable without the passphrase: the config text isn't in the file.
	if bytes.Contains(data, []byte("flintwall-config")) {
		t.Error("the config is in the file in clear")
	}
}

// Each of these has to be refused, and the positive control above shows the same file opens.
func TestOpenRefuses(t *testing.T) {
	h, p := sample()
	pass := "correct horse battery"
	data, _ := Seal(h, p, pass)
	if _, _, err := Open(data, "another passphrase!"); !errors.Is(err, ErrPassphrase) {
		t.Errorf("a wrong passphrase: %v", err)
	}
	// A changed body.
	bad := slices.Clone(data)
	bad[len(bad)-3] ^= 1
	if _, _, err := Open(bad, pass); err == nil {
		t.Error("a changed body opened")
	}
	// A changed header, such as a revision made to look newer, fails the tag.
	hdr := slices.Clone(data)
	i := bytes.Index(hdr, []byte(`"revision":12`))
	hdr[i+len(`"revision":1`)] = '3'
	if _, _, err := Open(hdr, pass); !errors.Is(err, ErrPassphrase) {
		t.Errorf("a changed header: %v", err)
	}
	if _, _, err := Open([]byte("nonsense"), pass); !errors.Is(err, ErrFormat) {
		t.Errorf("not a backup: %v", err)
	}
	if _, _, err := Open(data[:20], pass); !errors.Is(err, ErrFormat) {
		t.Errorf("a cut file: %v", err)
	}
	if _, err := Seal(h, p, "short"); err == nil {
		t.Error("a short passphrase sealed a file")
	}
	// A newer version is named as such.
	newer := bytes.Replace(data, []byte(`"version":1`), []byte(`"version":9`), 1)
	if _, err := ReadHeader(newer); err == nil || !strings.Contains(err.Error(), "version 9") {
		t.Errorf("a newer version: %v", err)
	}
}

func TestNames(t *testing.T) {
	at := time.Date(2026, 11, 6, 3, 0, 5, 250_000_000, time.UTC)
	n := Name("Edge_1", 42, at)
	if !regexp.MustCompile(`^edge-1-42-20261106T030005\.250Z-[0-9a-f]{8}\.fwbak$`).MatchString(n) {
		t.Fatal(n)
	}
	p, ok := ParseName(n)
	if !ok || p.Box != "edge-1" || p.Rev != 42 || !p.Time.Equal(at) || len(p.Tag) != 8 {
		t.Fatalf("%+v", p)
	}
	for _, bad := range []string{"edge-1.fwbak", "edge-1-x-20261106T030005.000Z-0123abcd.fwbak", "edge-1-4-20261106T030005.000Z-0123abcd.fwbak.part",
		"notes.txt", "edge-1-4-20261106T030005Z.fwbak", "edge-1-4-20261106T030005.000Z.fwbak", "edge-1-4-20261106T030005.000Z-0123ABCD.fwbak"} {
		if _, ok := ParseName(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

// Two backups in the same second, or the same millisecond, by the same box at the same revision, as
// a scheduled run and one after a commit can be, get names of their own, and retention keeps both.
func TestNamesInOneSecondAreDistinct(t *testing.T) {
	at := time.Date(2026, 11, 6, 3, 0, 5, 0, time.UTC)
	seen := map[string]bool{}
	var names []string
	for i := 0; i < 1000; i++ {
		n := Name("edge", 7, at)
		if seen[n] {
			t.Fatalf("%s was made twice in 1000 tries", n)
		}
		seen[n] = true
		names = append(names, n)
		p, ok := ParseName(n)
		if !ok || p.Box != "edge" || p.Rev != 7 || !p.Time.Equal(at) {
			t.Fatalf("%s reads as %+v", n, p)
		}
	}
	// The names differ only in their random part: without it they would be one file.
	strip := func(n string) string { return n[:strings.LastIndex(n, "-")] }
	if strip(names[0]) != strip(names[1]) {
		t.Fatalf("%s and %s differ in more than the random part", names[0], names[1])
	}
	if del, _ := Prune(names[:2], "edge", 2, ""); len(del) != 0 {
		t.Errorf("keep 2 of the two made in one second deletes %v", del)
	}
	// Control: keep 1 of them deletes one, so the count above could have seen a loss.
	if del, _ := Prune(names[:2], "edge", 1, ""); len(del) != 1 {
		t.Errorf("keep 1 of two deletes %v", del)
	}
}

func TestPruneKeepsNewestAndOnlyOwn(t *testing.T) {
	at := time.Date(2026, 11, 1, 3, 0, 0, 0, time.UTC)
	var names []string
	for i := 0; i < 6; i++ {
		names = append(names, Name("edge", i+1, at.Add(time.Duration(i)*24*time.Hour)))
	}
	other := Name("other", 1, at)
	names = append(names, other, "notes.txt", "edge-20250101T000000Z.fwbak")
	del, held := Prune(names, "edge", 4, "")
	if held != "" {
		t.Errorf("revisions and times agree, yet pruning was held: %s", held)
	}
	want := []string{names[1], names[0]}
	if !slices.Equal(del, want) {
		t.Fatalf("deleted %v, want %v", del, want)
	}
	if slices.Contains(del, other) || slices.Contains(del, "notes.txt") {
		t.Error("another box's file, or a stray one, was chosen")
	}
	if del, _ := Prune(names, "edge", 100, ""); len(del) != 0 {
		t.Error("nothing is over the limit")
	}
	// Keeping fewer than one would delete the only copy.
	if got, _ := Prune(names, "edge", 0, ""); len(got) != 5 {
		t.Errorf("keep 0 deletes %d of 6", len(got))
	}
}

// Retention when the box's clock was wrong. The expected results are worked by hand from the
// rule: a backup never takes a lower revision than one made before it, so a file whose revision and
// time disagree with another's means a wrong clock (or a revision count that went back), time can't
// be trusted to say which is newest, and nothing is pruned; and the file just written is never pruned.
func TestPruneWithAWrongClock(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2026, 6, d, 3, 0, 0, 0, time.UTC) }
	good := []string{Name("edge", 5, day(1)), Name("edge", 6, day(2)), Name("edge", 7, day(3))}

	// A dead clock: the new backup, of revision 8, says 1970. By time it was the oldest and the
	// first deleted; the old ones stayed.
	dead := Name("edge", 8, time.Unix(0, 0))
	del, held := Prune(append(slices.Clone(good), dead), "edge", 2, dead)
	if len(del) != 0 {
		t.Errorf("a backup made with a dead clock: deleted %v", del)
	}
	if !strings.Contains(held, "revision") {
		t.Errorf("nothing says why retention was held: %q", held)
	}

	// A clock far ahead, then put right: two backups of revision 7 dated 2099 rank newest by time,
	// and the next backup, revision 8 at the right time, was deleted along with every good one.
	future := []string{Name("edge", 7, time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)), Name("edge", 7, time.Date(2099, 1, 2, 0, 0, 0, 0, time.UTC))}
	next := Name("edge", 8, day(4))
	all := append(append(slices.Clone(good), future...), next)
	del, held = Prune(all, "edge", 2, next)
	if len(del) != 0 || held == "" {
		t.Errorf("after a clock far ahead: deleted %v, held %q", del, held)
	}

	// The same revision with a dead clock: the order within a revision is time's, and the file just
	// written is kept whatever its time says.
	// Keep 2 is the file just written and the newest other: day 3's.
	sevens := []string{Name("edge", 7, day(1)), Name("edge", 7, day(2)), Name("edge", 7, day(3))}
	same := Name("edge", 7, time.Unix(0, 0))
	del, held = Prune(append(slices.Clone(sevens), same), "edge", 2, same)
	if held != "" || slices.Contains(del, same) {
		t.Errorf("the file just written: deleted %v, held %q", del, held)
	}
	if want := []string{sevens[1], sevens[0]}; !slices.Equal(del, want) {
		t.Errorf("deleted %v, want %v", del, want)
	}

	// Control: the same files with a right clock prune as ever, oldest first.
	right := Name("edge", 8, day(4))
	del, held = Prune(append(slices.Clone(good), right), "edge", 2, right)
	if held != "" {
		t.Errorf("control held: %s", held)
	}
	if want := []string{good[1], good[0]}; !slices.Equal(del, want) {
		t.Errorf("control: deleted %v, want %v", del, want)
	}
	// Another box's files disagreeing with this box's don't hold this box's retention.
	other := Name("other", 99, time.Unix(0, 0))
	if _, held := Prune(append(slices.Clone(good), right, other), "edge", 2, right); held != "" {
		t.Errorf("another box's file held retention: %s", held)
	}
}

// A file with volumes is never sealed whole in memory: Seal refuses one, and makes version 1 without.
func TestSealIsForFilesWithoutVolumes(t *testing.T) {
	h, p := sample()
	plain, err := Seal(h, p, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if g, _ := ReadHeader(plain); g.Version != 1 || g.Datasets != 0 || g.Framing != "" {
		t.Fatalf("control: a file without volumes is %+v, want version 1", g)
	}
	p.Datasets = []DatasetImage{{Mount: "m1", Stream: []byte("x")}}
	if _, err := Seal(h, p, "correct horse battery"); err == nil {
		t.Fatal("a file with volumes was sealed in one piece")
	}
}
