package fetch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"flintwall.org/flintwall/internal/update/index"
	"flintwall.org/flintwall/internal/update/release"
	"flintwall.org/flintwall/internal/update/trust"
)

// Last is the last index this box accepted, kept on the state dataset: the version it can't go
// below, and the bytes that version must be (index.Verify's lastVersion and lastData).
type Last struct {
	Version int64     `json:"version"`
	Data    []byte    `json:"data"` // base64 in the file
	Minisig string    `json:"minisig"`
	Source  string    `json:"source"`
	Saved   time.Time `json:"saved"`
}

// Store keeps Last and the last check's result under Dir (/var/lib/flintwall/update).
type Store struct{ Dir string }

const (
	lastFile  = "index-state.json"
	checkFile = "index-check.json"
)

// Load reads the kept index. None kept is nil with no error. A file that is there and can't be
// read, or doesn't hold a coherent index, is an error and never taken as none: a damaged record
// must not turn the rollback protection off.
func (s Store) Load() (*Last, error) {
	b, err := os.ReadFile(filepath.Join(s.Dir, lastFile))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, &Error{ErrState, err.Error()}
	}
	var l Last
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, &Error{ErrState, lastFile + " is damaged: " + err.Error()}
	}
	var x index.Index
	if err := json.Unmarshal(l.Data, &x); err != nil || l.Version < 1 || x.Version != l.Version {
		return nil, &Error{ErrState, lastFile + " is damaged: its index isn't its version"}
	}
	return &l, nil
}

// Save keeps an accepted index, atomically and synced.
func (s Store) Save(l Last) error {
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(s.Dir, lastFile), append(b, '\n'))
}

// CheckRecord is the last check: when, and what came of it (status: last check, result).
type CheckRecord struct {
	Time    time.Time `json:"time"`
	OK      bool      `json:"ok"`
	Code    string    `json:"code,omitempty"`
	Error   string    `json:"error,omitempty"`
	Version int64     `json:"index-version,omitempty"`
	// Channel is the channel the check ran for, and Available what the last check that worked
	// offered. A failed check keeps the offers of the one before it (the record says it failed, and
	// when), so a security release stays known while the network is down. An expired index offers
	// nothing (A-340): the record's Code says so, and the core shows no offers then, while its
	// alarms still know of the release it last heard of.
	Channel   string  `json:"channel,omitempty"`
	Available []Offer `json:"available,omitempty"`
	// Refused are the releases in the index that can't be offered at all.
	Refused []Refused `json:"refused,omitempty"`
}

// SaveCheck records a check's result.
func (s Store) SaveCheck(r CheckRecord) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(s.Dir, checkFile), append(b, '\n'))
}

// LoadCheck reads it; none is nil.
func (s Store) LoadCheck() (*CheckRecord, error) {
	b, err := os.ReadFile(filepath.Join(s.Dir, checkFile))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r CheckRecord
	return &r, json.Unmarshal(b, &r)
}

// writeFile writes a file atomically: a temporary file in the same directory, synced, renamed over
// it, and the directory synced, so a power cut leaves the old or the new whole.
func writeFile(p string, data []byte) error {
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(p)+"-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// Settings are the update settings a check honours.
type Settings struct {
	Channel   string // testing, stable or off
	Skip      string
	HoldBelow string
	Version   string // what the box runs
	Arch      string
	Floor     string // the security floor, or empty
}

// SourceResult is one source's outcome.
type SourceResult struct {
	URL     string `json:"url"`
	OK      bool   `json:"ok"`
	Version int64  `json:"index-version,omitempty"`
	Code    string `json:"code,omitempty"`
	Error   string `json:"error,omitempty"`
}

// IndexInfo is the index a check settled on (status: index).
type IndexInfo struct {
	Version    int64     `json:"version"`
	Issued     time.Time `json:"issued"`
	Expires    time.Time `json:"expires"`
	Expired    bool      `json:"expired"`
	FromFuture bool      `json:"issued-in-the-future,omitempty"`
	Source     string    `json:"source"`
	Signer     string    `json:"signer"`
}

// Offer is one release on offer, in the status table's terms.
type Offer struct {
	Version    string    `json:"version"`
	Channel    string    `json:"channel"`
	Severity   string    `json:"severity"`
	Advisories []string  `json:"advisories,omitempty"`
	Alpine     string    `json:"alpine"`
	Size       int64     `json:"size"`
	File       string    `json:"file"`
	SHA256     string    `json:"sha256"`
	Released   time.Time `json:"released"`
	Status     string    `json:"status"` // available, skipped, held or step-first
	Reason     string    `json:"reason,omitempty"`
	Step       string    `json:"stepping-stone,omitempty"`
	Urgency    string    `json:"urgency"`
	// Notes are the release notes, fetched within the size the index states and checked against its
	// hash. NotesProblem says why a release that offers notes has none here (A-2376).
	Notes        string `json:"notes,omitempty"`
	NotesProblem string `json:"notes-problem,omitempty"`
}

// Refused is a release in the index that can't be offered at all.
type Refused struct {
	Version string `json:"version"`
	Code    string `json:"code"`
	Reason  string `json:"reason"`
}

// Result is a check's whole answer. Code and Error are set when the check failed; the rest says
// what was learned anyway.
type Result struct {
	Time      time.Time      `json:"time"`
	Channel   string         `json:"channel"`
	Sources   []SourceResult `json:"sources,omitempty"`
	Index     *IndexInfo     `json:"index,omitempty"`
	Available []Offer        `json:"available"`
	Refused   []Refused      `json:"refused,omitempty"`
	Warnings  []string       `json:"warnings,omitempty"`
	Code      string         `json:"code,omitempty"`
	Error     string         `json:"error,omitempty"`
}

// Err is the result as an error, or nil if the check succeeded.
func (r *Result) Err() error {
	if r.Code == "" {
		return nil
	}
	return &Error{r.Code, r.Error}
}

// Check fetches the index from every source, keeps the newest valid one, and says what's on
// offer. A source that fails, serves a bad signature, or serves an index older than the last this
// box accepted is reported and passed over: the newest valid index from any source wins. If none
// is valid, or the winner is expired, the check fails and offers nothing.
func Check(ctx context.Context, cfg Config, set *trust.Set, st Store, s Settings, now time.Time, overdue time.Duration) *Result {
	res := &Result{Time: now.UTC(), Channel: s.Channel, Available: []Offer{}}
	// A check that fails keeps the offers of the one before it, for the same channel.
	var kept []Offer
	if prev, err := st.LoadCheck(); err == nil && prev != nil && prev.Channel == s.Channel {
		kept = prev.Available
	}
	fail := func(code, msg string) *Result {
		res.Code, res.Error = code, msg
		cr := CheckRecord{Time: res.Time, Code: code, Error: msg, Channel: s.Channel, Available: kept}
		if err := st.SaveCheck(cr); err != nil {
			res.Warnings = append(res.Warnings, "the check's result couldn't be recorded: "+err.Error())
		}
		return res
	}
	if s.Channel == "off" {
		// Nothing is fetched: off is a standing info, not a failure.
		return res
	}
	if s.Channel != "testing" && s.Channel != "stable" {
		return fail(ErrConfig, fmt.Sprintf("channel %q is testing, stable or off", s.Channel))
	}
	srcs, warns, err := cfg.sources()
	if err != nil {
		return fail(err.(*Error).Code, err.(*Error).Msg)
	}
	res.Warnings = append(res.Warnings, warns...)
	cl, err := cfg.Client()
	if err != nil {
		return fail(err.(*Error).Code, err.(*Error).Msg)
	}
	last, err := st.Load()
	if err != nil {
		return fail(err.(*Error).Code, err.(*Error).Msg)
	}
	var lastVer int64
	var lastData []byte
	if last != nil {
		lastVer, lastData = last.Version, last.Data
	}
	max := cfg.MaxBytes
	if max <= 0 {
		max = MaxIndex
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	var good []*index.Checked
	from := map[*index.Checked]string{}
	bases := map[*index.Checked]*url.URL{}
	sigs := map[*index.Checked]string{}
	for _, u := range srcs {
		sr := SourceResult{URL: u.Redacted()}
		var data []byte
		var sig string
		var err error
		if cfg.Fetched != nil {
			data, sig, err = cfg.Fetched.lookup(u.String(), max)
		} else {
			data, sig, err = fetchOne(ctx, cl, u, max, timeout)
		}
		if err != nil {
			sr.Code, sr.Error = ErrFetch, err.Error()
			res.Sources = append(res.Sources, sr)
			continue
		}
		c, err := index.Verify(data, sig, set, lastVer, lastData, now)
		if err != nil {
			var ie *index.Error
			sr.Code, sr.Error = ErrFetch, err.Error()
			if errors.As(err, &ie) {
				sr.Code, sr.Error = ie.Code, ie.Msg
			}
			res.Sources = append(res.Sources, sr)
			continue
		}
		sr.OK, sr.Version = true, c.Index.Version
		res.Sources = append(res.Sources, sr)
		good = append(good, c)
		from[c], sigs[c] = u.Redacted(), sig
		bases[c] = u
	}
	best := index.Newest(good)
	if best == nil {
		code, msg := ErrFetch, "no source gave a usable index"
		for _, sr := range res.Sources {
			if sr.Code == index.ErrOld || sr.Code == index.ErrSig {
				code = sr.Code
				break
			}
		}
		for _, sr := range res.Sources {
			msg += fmt.Sprintf("; %s: %s", sr.URL, sr.Error)
		}
		return fail(code, msg)
	}

	// Keep it before anything else is said about it: the rollback protection has to hold for the
	// next check even if this one goes on to refuse the index as expired. If it can't be kept,
	// the check fails rather than pretend the protection holds.
	switch {
	case last != nil && best.Index.Version == last.Version && !bytes.Equal(best.Data, last.Data):
		// Verify refuses this; belt and braces.
		return fail(index.ErrOld, "an index of the kept version with other contents")
	case last == nil || best.Index.Version > last.Version:
		if err := st.Save(Last{Version: best.Index.Version, Data: best.Data, Minisig: sigs[best], Source: from[best], Saved: res.Time}); err != nil {
			return fail(ErrState, "the accepted index couldn't be kept, so the check can't be trusted to stop a rollback: "+err.Error())
		}
	}

	res.Index = &IndexInfo{Version: best.Index.Version, Issued: best.Index.Issued, Expires: best.Index.Expires, Expired: best.Expired,
		FromFuture: best.FromFuture, Source: from[best], Signer: best.Signer.Public.ID.String()}
	if best.FromFuture {
		res.Warnings = append(res.Warnings, "the index was issued more than a day after this box's clock: the clock may be wrong")
	}
	if best.Expired {
		// Fail closed (A-340): an expired index can't say what's current, since a mirror may have
		// been serving it for ever. Nothing is offered from it. A manual install of a file doesn't
		// depend on it.
		res.Warnings = append(res.Warnings, "the clock may be wrong: expiry is judged by this box's clock")
		if err := st.SaveCheck(CheckRecord{Time: res.Time, Code: ErrExpired, Version: best.Index.Version, Channel: s.Channel, Available: kept,
			Error: fmt.Sprintf("the newest index, version %d, expired at %s", best.Index.Version, best.Index.Expires.UTC().Format(time.RFC3339))}); err != nil {
			res.Warnings = append(res.Warnings, "the check's result couldn't be recorded: "+err.Error())
		}
		res.Code = ErrExpired
		res.Error = fmt.Sprintf("the newest index, version %d, expired at %s: no source has a current one", best.Index.Version, best.Index.Expires.UTC().Format(time.RFC3339))
		return res
	}

	// The notes the winning source's index offers: the unprivileged half fetched them, or, with no
	// such half, they are fetched here. Each is checked against the verified index below.
	var notes map[string][]byte
	var notesErrs map[string]string
	if cfg.Fetched != nil {
		notes, notesErrs = cfg.Fetched.notesFor(bases[best].String())
	} else {
		d := timeout
		notes, notesErrs = fetchNotes(ctx, cl, bases[best], best.Data, d)
	}
	offers, err := index.Offers(best.Index, index.Box{Version: s.Version, Arch: s.Arch, Channel: s.Channel, Skip: s.Skip, HoldBelow: s.HoldBelow})
	if err != nil {
		return fail(ErrConfig, err.Error())
	}
	for _, o := range offers {
		if s.Floor != "" && release.CompareVersions(o.Version, s.Floor) < 0 {
			res.Refused = append(res.Refused, Refused{o.Version, "E-UPDATE-FLOOR", fmt.Sprintf("older than the security floor %s", s.Floor)})
			continue
		}
		out := Offer{Version: o.Version, Channel: o.Channel, Severity: o.Severity, Advisories: o.Advisories, Alpine: o.Alpine,
			Size: o.Size, File: o.File, SHA256: o.SHA256, Released: o.Released, Status: o.Status, Reason: o.Reason,
			Urgency: index.Urgency(o, now, overdue)}
		if o.Step != nil {
			out.Step = o.Step.Version
		}
		if o.HasNotes() {
			if b, ok := notes[o.Release.Notes]; ok {
				out.Notes, out.NotesProblem = notesText(o.Release, b)
			} else if why := notesErrs[o.Release.Notes]; why != "" {
				out.NotesProblem = "the release notes couldn't be fetched: " + why
			} else {
				out.NotesProblem = "the release notes weren't fetched"
			}
		}
		res.Available = append(res.Available, out)
	}
	if err := st.SaveCheck(CheckRecord{Time: res.Time, OK: true, Version: best.Index.Version, Channel: s.Channel, Available: res.Available, Refused: res.Refused}); err != nil {
		res.Warnings = append(res.Warnings, "the check's result couldn't be recorded: "+err.Error())
	}
	return res
}
