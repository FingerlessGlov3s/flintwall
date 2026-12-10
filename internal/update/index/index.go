// Package index reads the release index: the small signed file a box fetches to learn what's
// available (09-updates.md, "How updates reach boxes").
//
// It's signed by an index key, a key that may sign nothing else, kept online on the release host,
// and it expires after 14 days, so a mirror can't serve an old one for ever without the box seeing
// it go stale (A-340). Its version never goes down, and a box refuses one older than the last it
// accepted, so a mirror can't roll it back either.
package index

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"time"

	"flintwall.org/flintwall/internal/update/release"
	"flintwall.org/flintwall/internal/update/sign"
	"flintwall.org/flintwall/internal/update/trust"
)

// Format is the index format this build writes. Format 2 adds notes-size beside notes-sha256
// (A-2376): the release notes can be downloaded within a size the signed index states.
const Format = 2

// MinFormat is the oldest format this build reads. A format 1 index has no notes-size, so it is read
// as having no release notes.
const MinFormat = 1

// MaxNotes is the largest release notes file an index may offer: it is text for people to read.
const MaxNotes = 64 << 10

// Lifetime is how long an index is good for, from when it's issued (A-340).
const Lifetime = 14 * 24 * time.Hour

// Release is one release, as the index lists it.
type Release struct {
	Version       string    `json:"version"`
	Channel       string    `json:"channel"`
	Arch          string    `json:"arch"`
	Counter       int       `json:"counter"`
	Severity      string    `json:"severity"`
	Advisories    []string  `json:"advisories,omitempty"`
	Alpine        string    `json:"alpine"`
	Released      time.Time `json:"released"`
	File          string    `json:"file"`
	Size          int64     `json:"size"`
	SHA256        string    `json:"sha256"`
	MinPrevious   string    `json:"min-previous,omitempty"`
	SteppingStone string    `json:"stepping-stone,omitempty"`
	Notes         string    `json:"notes,omitempty"`
	NotesSHA256   string    `json:"notes-sha256,omitempty"`
	// NotesSize is the release notes file's size in bytes, which bounds its download (A-2376). A
	// release with notes but no size is read as having none.
	NotesSize int64 `json:"notes-size,omitempty"`
}

// HasNotes says the release offers release notes a box may download: a file, its hash and its size.
func (r Release) HasNotes() bool {
	return r.Notes != "" && r.NotesSHA256 != "" && r.NotesSize > 0
}

// Index is the whole file.
type Index struct {
	Format   int       `json:"format"`
	Version  int64     `json:"version"`
	Issued   time.Time `json:"issued"`
	Expires  time.Time `json:"expires"`
	Releases []Release `json:"releases"`
}

// TrustedComment is what the index's signature carries.
func (x *Index) TrustedComment() string {
	return fmt.Sprintf("flintwall-index version=%d expires=%s", x.Version, x.Expires.UTC().Format(time.RFC3339))
}

var (
	fileRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,128}$`)
	hexRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func (x *Index) check() error {
	if x.Format < MinFormat || x.Format > Format {
		return fmt.Errorf("index format %d, and this version reads %d to %d", x.Format, MinFormat, Format)
	}
	if x.Version < 1 {
		return errors.New("index version must be 1 or more")
	}
	if !x.Expires.After(x.Issued) {
		return errors.New("the index expires before it's issued")
	}
	seen := map[string]bool{}
	for _, r := range x.Releases {
		key := r.Channel + " " + r.Arch + " " + r.Version
		switch {
		case !release.ValidVersion(r.Version):
			return fmt.Errorf("release %q: not a version", r.Version)
		case r.Channel != "testing" && r.Channel != "stable":
			return fmt.Errorf("release %s: channel %q", r.Version, r.Channel)
		case !slices.Contains([]string{"security", "bugfix", "feature"}, r.Severity):
			return fmt.Errorf("release %s: severity %q", r.Version, r.Severity)
		case !fileRe.MatchString(r.File) || (r.Notes != "" && !fileRe.MatchString(r.Notes)):
			return fmt.Errorf("release %s: a file name with a path or odd characters", r.Version)
		case !hexRe.MatchString(r.SHA256) || (r.NotesSHA256 != "" && !hexRe.MatchString(r.NotesSHA256)):
			return fmt.Errorf("release %s: a hash that isn't SHA-256 in hex", r.Version)
		case r.NotesSize < 0 || r.NotesSize > MaxNotes:
			return fmt.Errorf("release %s: notes-size %d isn't between 0 and %d", r.Version, r.NotesSize, MaxNotes)
		case r.Size <= 0 || r.Counter < 0:
			return fmt.Errorf("release %s: size or counter", r.Version)
		case r.MinPrevious != "" && !release.ValidVersion(r.MinPrevious), r.SteppingStone != "" && !release.ValidVersion(r.SteppingStone):
			return fmt.Errorf("release %s: min-previous or stepping-stone isn't a version", r.Version)
		case seen[key]:
			return fmt.Errorf("release %s on %s twice", r.Version, r.Channel)
		}
		seen[key] = true
	}
	return nil
}

// readNotes makes an index read as it must: a release whose notes lack the size or the hash, or an
// index of format 1, which has no size, offers no notes (A-2376).
func (x *Index) readNotes() {
	for i := range x.Releases {
		r := &x.Releases[i]
		if x.Format < 2 || !r.HasNotes() {
			r.Notes, r.NotesSHA256, r.NotesSize = "", "", 0
		}
	}
}

// Encode writes the index as the release host publishes it. Notes need their hash and size: one
// without either is refused here, where a box would read it as no notes.
func (x *Index) Encode() ([]byte, error) {
	if err := x.check(); err != nil {
		return nil, err
	}
	for _, r := range x.Releases {
		if (r.Notes != "" || r.NotesSHA256 != "" || r.NotesSize != 0) && !r.HasNotes() {
			return nil, fmt.Errorf("release %s: release notes need a file name, a SHA-256 and a size together", r.Version)
		}
	}
	sort.SliceStable(x.Releases, func(i, j int) bool {
		return release.CompareVersions(x.Releases[i].Version, x.Releases[j].Version) < 0
	})
	b, err := json.MarshalIndent(x, "", "  ")
	return append(b, '\n'), err
}

// Sign signs an encoded index with an index key, returning the .minisig.
func Sign(data []byte, x *Index, k sign.SecretKey) (string, error) {
	s, err := sign.Sign(k, data, x.TrustedComment())
	if err != nil {
		return "", err
	}
	return s.Minisig("signature of the Flintwall release index"), nil
}

// Codes, for the core.
const (
	ErrSig = "E-UPDATE-INDEX-SIG"
	ErrOld = "E-UPDATE-INDEX-OLD"
)

// Error is a refusal with its code.
type Error struct{ Code, Msg string }

func (e *Error) Error() string { return e.Code + ": " + e.Msg }

// Checked is an index that passed, with what a box should be told about it.
type Checked struct {
	Index *Index
	Data  []byte
	// Expired says the index is past its expiry by this box's clock. It still offers its releases
	// for a manual install, which doesn't depend on time, as an image has its own signature and
	// counter. The status says the clock may be wrong (M10's audit, "Wrong clock").
	Expired bool
	// FromFuture says the index was issued more than a day after this box's clock.
	FromFuture bool
	Signer     trust.Key
}

// MaxBytes bounds an index, as TUF bounds every download by a length it trusts.
const MaxBytes = 1 << 20

// Verify checks an index and its signature, against the keys the box trusts and the last index
// version it accepted. An index older than that is refused. One of the same version is accepted
// only if it's the same bytes.
func Verify(data []byte, minisig string, set *trust.Set, lastVersion int64, lastData []byte, now time.Time) (*Checked, error) {
	if len(data) > MaxBytes {
		return nil, &Error{ErrSig, fmt.Sprintf("the index is %d bytes, over %d", len(data), MaxBytes)}
	}
	sig, err := sign.ParseMinisig(minisig)
	if err != nil {
		return nil, &Error{ErrSig, err.Error()}
	}
	k, ok := set.Lookup(sig.ID)
	if !ok {
		return nil, &Error{ErrSig, fmt.Sprintf("signed by key %s, which isn't trusted here", sig.ID)}
	}
	if !k.Can(trust.RoleIndex, "") {
		return nil, &Error{ErrSig, fmt.Sprintf("key %s may not sign the index", sig.ID)}
	}
	if err := k.Public.Verify(data, sig); err != nil {
		return nil, &Error{ErrSig, err.Error()}
	}
	var x Index
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&x); err != nil {
		return nil, &Error{ErrSig, "the index isn't one this version reads: " + err.Error()}
	}
	if err := x.check(); err != nil {
		return nil, &Error{ErrSig, err.Error()}
	}
	x.readNotes()
	if sig.Trusted != x.TrustedComment() {
		return nil, &Error{ErrSig, "the signature's trusted comment doesn't describe this index"}
	}
	switch {
	case x.Version < lastVersion:
		return nil, &Error{ErrOld, fmt.Sprintf("index version %d is older than %d, the last this box accepted: a mirror may be serving an old one", x.Version, lastVersion)}
	case x.Version == lastVersion && lastData != nil && !bytes.Equal(data, lastData):
		return nil, &Error{ErrOld, fmt.Sprintf("index version %d differs from the one this box accepted with that version", x.Version)}
	}
	return &Checked{Index: &x, Data: data, Expired: !now.Before(x.Expires), FromFuture: x.Issued.After(now.Add(24 * time.Hour)), Signer: k}, nil
}

// Newest picks the newest of several sources' indexes that passed, so a mirror serving an old one
// beside a good one can't hide a release (M10's audit, "Several sources").
func Newest(checked []*Checked) *Checked {
	var best *Checked
	for _, c := range checked {
		if c != nil && (best == nil || c.Index.Version > best.Index.Version) {
			best = c
		}
	}
	return best
}

// Box is what the box is running, and its update settings, for Offer.
type Box struct {
	Version   string
	Arch      string
	Channel   string // testing, stable or off
	Skip      string // a version not to offer, until a newer one
	HoldBelow string // offer nothing at or above this, except to alarm on security releases
}

// Offer is one release the box could install, with why it isn't simply offered.
type Offer struct {
	Release
	// Status: available, skipped, held, or step-first.
	Status string
	// Step is the release to install first, when this one needs a newer starting point.
	Step *Release
	// Reason says why, in words.
	Reason string
}

// Offers lists the releases newer than the box's, newest first. A box on stable sees stable
// releases only. A box on testing sees both, and moving from testing to stable never offers a
// version below the running one: the box waits until stable passes it.
func Offers(x *Index, b Box) ([]Offer, error) {
	if b.Channel == "off" {
		return nil, nil
	}
	var out []Offer
	for _, r := range x.Releases {
		if r.Arch != b.Arch || (b.Channel == "stable" && r.Channel != "stable") || release.CompareVersions(r.Version, b.Version) <= 0 {
			continue
		}
		o := Offer{Release: r, Status: "available"}
		switch {
		case r.MinPrevious != "" && release.CompareVersions(b.Version, r.MinPrevious) < 0:
			o.Status = "step-first"
			o.Reason = fmt.Sprintf("this box runs %s, below %s, the oldest %s can update from", b.Version, r.MinPrevious, r.Version)
			if r.SteppingStone == "" {
				o.Reason += ", and the index names no stepping-stone"
				break
			}
			for i := range x.Releases {
				s := x.Releases[i]
				if s.Version == r.SteppingStone && s.Arch == b.Arch && (b.Channel != "stable" || s.Channel == "stable") {
					o.Step = &s
				}
			}
			if o.Step == nil {
				o.Reason += fmt.Sprintf(", and %s, the stepping-stone, isn't in the index for this channel", r.SteppingStone)
			} else {
				o.Reason += fmt.Sprintf(": install %s first", r.SteppingStone)
			}
		case b.Skip != "" && r.Version == b.Skip:
			o.Status, o.Reason = "skipped", "skipped by the operator, until a newer release"
		case b.HoldBelow != "" && release.CompareVersions(r.Version, b.HoldBelow) >= 0:
			o.Status, o.Reason = "held", fmt.Sprintf("held below %s by the operator", b.HoldBelow)
		}
		out = append(out, o)
	}
	sort.SliceStable(out, func(i, j int) bool { return release.CompareVersions(out[i].Version, out[j].Version) > 0 })
	return out, nil
}

// Alarm levels, from 10-observability.md.
const (
	Info     = "info"
	Warning  = "warning"
	ErrorLvl = "error"
	Critical = "critical"
)

// Urgency is how loud an available release is (M10's audit, "Notification"): info for a routine
// one, and for a security release warning at once, error after overdue, critical after 30 days.
// A held or skipped security release is still loud: holding it doesn't make it safe.
func Urgency(o Offer, now time.Time, overdue time.Duration) string {
	if o.Severity != "security" {
		return Info
	}
	age := now.Sub(o.Released)
	switch {
	case age >= 30*24*time.Hour:
		return Critical
	case age >= overdue:
		return ErrorLvl
	}
	return Warning
}
