package index

import (
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/update/sign"
	"flintwall.org/flintwall/internal/update/trust"
)

var t0 = time.Date(2026, 11, 7, 0, 0, 0, 0, time.UTC)

func rel(v, channel, severity string) Release {
	return Release{Version: v, Channel: channel, Arch: "x86_64", Counter: 1, Severity: severity, Alpine: "v3.24", Released: t0,
		File: "flintwall-" + v + "-x86_64.fwi", Size: 100, SHA256: strings.Repeat("a", 64)}
}

func idx(version int64, rs ...Release) *Index {
	return &Index{Format: Format, Version: version, Issued: t0, Expires: t0.Add(Lifetime), Releases: rs}
}

type signed struct {
	data []byte
	sig  string
}

func signIdx(t *testing.T, x *Index, k sign.SecretKey) signed {
	t.Helper()
	data, err := x.Encode()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := Sign(data, x, k)
	if err != nil {
		t.Fatal(err)
	}
	return signed{data, sig}
}

func keys(t *testing.T) (sign.SecretKey, *trust.Set) {
	k, _ := sign.Generate()
	return k, trust.New([]trust.Key{{Public: k.Public(), Roles: []string{trust.RoleIndex}, Source: "image"}})
}

func code(err error) string {
	if e, ok := err.(*Error); ok {
		return e.Code
	}
	return ""
}

// T-UPD-8's unit half.
func TestVerify(t *testing.T) {
	k, set := keys(t)
	s := signIdx(t, idx(5, rel("1.1.0", "testing", "bugfix")), k)
	c, err := Verify(s.data, s.sig, set, 4, nil, t0.Add(time.Hour))
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	if c.Expired || c.Index.Version != 5 || len(c.Index.Releases) != 1 {
		t.Errorf("%+v", c)
	}
	// An older index than the last accepted is refused: a mirror rolling it back.
	if _, err := Verify(s.data, s.sig, set, 6, nil, t0); code(err) != ErrOld {
		t.Errorf("older: %v", err)
	}
	// The same version with other contents is refused.
	other := signIdx(t, idx(5, rel("1.2.0", "testing", "bugfix")), k)
	if _, err := Verify(other.data, other.sig, set, 5, s.data, t0); code(err) != ErrOld {
		t.Errorf("same version, other contents: %v", err)
	}
	if _, err := Verify(s.data, s.sig, set, 5, s.data, t0); err != nil {
		t.Errorf("the same index again: %v", err)
	}
	// Expired: still read, and said.
	c, err = Verify(s.data, s.sig, set, 0, nil, t0.Add(Lifetime))
	if err != nil || !c.Expired {
		t.Errorf("expired: %v %+v", err, c)
	}
	// Changed after signing.
	bad := []byte(strings.Replace(string(s.data), `"version": 5`, `"version": 9`, 1))
	if _, err := Verify(bad, s.sig, set, 0, nil, t0); code(err) != ErrSig {
		t.Errorf("changed: %v", err)
	}
	// An image key can't sign the index, and an unknown key isn't trusted.
	img := trust.New([]trust.Key{{Public: k.Public(), Roles: []string{trust.RoleImage}, Channels: []string{"testing"}, Source: "image"}})
	if _, err := Verify(s.data, s.sig, img, 0, nil, t0); code(err) != ErrSig || !strings.Contains(err.Error(), "may not sign the index") {
		t.Errorf("an image key: %v", err)
	}
	_, other2 := keys(t)
	if _, err := Verify(s.data, s.sig, other2, 0, nil, t0); code(err) != ErrSig {
		t.Errorf("unknown key: %v", err)
	}
	// An unknown field is refused, as the format would have changed.
	x := idx(6, rel("1.1.0", "testing", "bugfix"))
	data, _ := x.Encode()
	data = []byte(strings.Replace(string(data), `"format": 2,`, `"format": 2, "colour": "blue",`, 1))
	sig, _ := Sign(data, x, k)
	if _, err := Verify(data, sig, set, 0, nil, t0); code(err) != ErrSig {
		t.Errorf("unknown field: %v", err)
	}
}

func TestNewestWins(t *testing.T) {
	k, set := keys(t)
	old := signIdx(t, idx(3, rel("1.1.0", "stable", "bugfix")), k)
	fresh := signIdx(t, idx(4, rel("1.1.0", "stable", "bugfix"), rel("1.2.0", "stable", "security")), k)
	var got []*Checked
	for _, s := range []signed{old, fresh} {
		c, err := Verify(s.data, s.sig, set, 0, nil, t0)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, c)
	}
	if n := Newest(got); n.Index.Version != 4 {
		t.Errorf("a mirror with an old index hid the new release: %d", n.Index.Version)
	}
	if n := Newest([]*Checked{got[1], nil, got[0]}); n.Index.Version != 4 {
		t.Errorf("order mattered: %d", n.Index.Version)
	}
}

func TestOffers(t *testing.T) {
	step := rel("1.2.5", "stable", "bugfix")
	big := rel("2.0.0", "stable", "security")
	big.MinPrevious, big.SteppingStone = "1.2.0", "1.2.5"
	x := idx(1, rel("1.1.0", "stable", "bugfix"), step, rel("1.3.0", "testing", "feature"), big, rel("1.2.6", "stable", "bugfix"))
	versions := func(os []Offer) string {
		var s []string
		for _, o := range os {
			s = append(s, o.Version+":"+o.Status)
		}
		return strings.Join(s, " ")
	}
	o, _ := Offers(x, Box{Version: "1.1.0", Arch: "x86_64", Channel: "stable"})
	if got := versions(o); got != "2.0.0:step-first 1.2.6:available 1.2.5:available" {
		t.Errorf("stable from 1.1.0: %s", got)
	}
	if o[0].Step == nil || o[0].Step.Version != "1.2.5" || !strings.Contains(o[0].Reason, "install 1.2.5 first") {
		t.Errorf("stepping-stone: %+v", o[0])
	}
	o, _ = Offers(x, Box{Version: "1.2.5", Arch: "x86_64", Channel: "stable"})
	if got := versions(o); got != "2.0.0:available 1.2.6:available" {
		t.Errorf("from 1.2.5: %s", got)
	}
	// Testing sees both channels.
	o, _ = Offers(x, Box{Version: "1.2.6", Arch: "x86_64", Channel: "testing"})
	if got := versions(o); got != "2.0.0:available 1.3.0:available" {
		t.Errorf("testing: %s", got)
	}
	// A box on testing 1.3.0 that moves to stable is offered nothing below 1.3.0.
	o, _ = Offers(x, Box{Version: "1.3.0", Arch: "x86_64", Channel: "stable"})
	if got := versions(o); got != "2.0.0:available" {
		t.Errorf("testing to stable: %s", got)
	}
	o, _ = Offers(x, Box{Version: "1.2.5", Arch: "x86_64", Channel: "stable", Skip: "1.2.6", HoldBelow: "2.0.0"})
	if got := versions(o); got != "2.0.0:held 1.2.6:skipped" {
		t.Errorf("skip and hold: %s", got)
	}
	o, _ = Offers(x, Box{Version: "1.1.0", Arch: "aarch64", Channel: "stable"})
	if len(o) != 0 {
		t.Errorf("another arch: %s", versions(o))
	}
	o, _ = Offers(x, Box{Version: "1.1.0", Arch: "x86_64", Channel: "off"})
	if len(o) != 0 {
		t.Error("channel off offered something")
	}
	// A stepping-stone the index doesn't have is said.
	lone := idx(1, big)
	o, _ = Offers(lone, Box{Version: "1.1.0", Arch: "x86_64", Channel: "stable"})
	if o[0].Status != "step-first" || o[0].Step != nil || !strings.Contains(o[0].Reason, "isn't in the index") {
		t.Errorf("missing stepping-stone: %+v", o[0])
	}
}

func TestUrgency(t *testing.T) {
	sec := Offer{Release: rel("1.2.0", "stable", "security")}
	fix := Offer{Release: rel("1.2.0", "stable", "bugfix")}
	day := 24 * time.Hour
	for _, c := range []struct {
		o    Offer
		age  time.Duration
		want string
	}{
		{fix, 100 * day, Info}, {sec, 0, Warning}, {sec, 13 * day, Warning}, {sec, 14 * day, ErrorLvl}, {sec, 29 * day, ErrorLvl}, {sec, 30 * day, Critical},
	} {
		if got := Urgency(c.o, t0.Add(c.age), 14*day); got != c.want {
			t.Errorf("%s after %v: %s, want %s", c.o.Severity, c.age, got, c.want)
		}
	}
}

func TestIndexChecks(t *testing.T) {
	r := rel("1.1.0", "stable", "bugfix")
	for name, x := range map[string]*Index{
		"a path in a file name": idx(1, func() Release { r := r; r.File = "../x.fwi"; return r }()),
		"a bad channel":         idx(1, func() Release { r := r; r.Channel = "nightly"; return r }()),
		"twice":                 idx(1, r, r),
		"version 0":             idx(0, r),
		"expires before issued": {Format: Format, Version: 1, Issued: t0, Expires: t0},
	} {
		if _, err := x.Encode(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func withNotes(v string, size int64) Release {
	r := rel(v, "stable", "bugfix")
	r.Notes, r.NotesSHA256, r.NotesSize = "flintwall-"+v+".notes", strings.Repeat("b", 64), size
	return r
}

// A-2376: the notes carry their size beside their hash and the format is 2. A release whose notes
// lack the size, or an index of format 1, is read as having no notes; the control is the same index
// with the size, which keeps them.
func TestNotesNeedASize(t *testing.T) {
	k, set := keys(t)
	if Format != 2 {
		t.Errorf("the format is %d, not the raised one", Format)
	}
	good := signIdx(t, idx(5, withNotes("1.1.0", 1234)), k)
	c, err := Verify(good.data, good.sig, set, 0, nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	if r := c.Index.Releases[0]; !r.HasNotes() || r.NotesSize != 1234 || r.Notes != "flintwall-1.1.0.notes" {
		t.Fatalf("control: %+v", r)
	}
	// The signed bytes carry notes-size.
	if !strings.Contains(string(good.data), `"notes-size": 1234`) || !strings.Contains(string(good.data), `"format": 2`) {
		t.Errorf("the encoded index: %s", good.data)
	}
	// Without the field (a generator that wrote notes and a hash only): no notes, and no error.
	nosize := strings.Replace(string(good.data), `"notes-size": 1234,`, "", 1)
	nosize = strings.Replace(nosize, `,
      "notes-size": 1234`, "", 1)
	if strings.Contains(nosize, "notes-size") {
		t.Fatalf("test setup: %s", nosize)
	}
	x := idx(5, withNotes("1.1.0", 0))
	sig, _ := Sign([]byte(nosize), x, k)
	c, err = Verify([]byte(nosize), sig, set, 0, nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	if r := c.Index.Releases[0]; r.HasNotes() || r.Notes != "" || r.NotesSHA256 != "" || r.NotesSize != 0 {
		t.Errorf("notes with no size were kept: %+v", r)
	}
	// Format 1 has no notes-size: whatever it lists of notes is dropped, even with a size.
	f1 := strings.Replace(string(good.data), `"format": 2`, `"format": 1`, 1)
	sig, _ = Sign([]byte(f1), x, k)
	if c, err = Verify([]byte(f1), sig, set, 0, nil, t0); err != nil || c.Index.Releases[0].HasNotes() {
		t.Errorf("format 1: %v %+v", err, c)
	}
	// A format this build doesn't know is refused.
	f3 := strings.Replace(string(good.data), `"format": 2`, `"format": 3`, 1)
	sig, _ = Sign([]byte(f3), x, k)
	if _, err := Verify([]byte(f3), sig, set, 0, nil, t0); code(err) != ErrSig {
		t.Errorf("format 3: %v", err)
	}
}

// The generator refuses notes with no size, a size with no notes, and a size past the bound, so an
// index a box would read as having no notes is never written.
func TestEncodeRefusesHalfNotes(t *testing.T) {
	half := withNotes("1.1.0", 10)
	nosize := half
	nosize.NotesSize = 0
	nohash := half
	nohash.NotesSHA256 = ""
	nofile := half
	nofile.Notes = ""
	big := withNotes("1.1.0", MaxNotes+1)
	neg := withNotes("1.1.0", -1)
	for name, r := range map[string]Release{"no size": nosize, "no hash": nohash, "no file": nofile, "too big": big, "negative": neg} {
		if _, err := idx(1, r).Encode(); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
	if _, err := idx(1, withNotes("1.1.0", MaxNotes)).Encode(); err != nil {
		t.Errorf("control: %v", err)
	}
	if _, err := idx(1, rel("1.1.0", "stable", "bugfix")).Encode(); err != nil {
		t.Errorf("control, no notes: %v", err)
	}
}
