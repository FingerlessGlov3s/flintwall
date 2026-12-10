package box

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/fetch"
	"flintwall.org/flintwall/internal/update/index"
	"flintwall.org/flintwall/internal/update/trial"
)

// Status is fw-update status: everything the core shows for /system/update, read from the box.
type Status struct {
	Version    string     `json:"version"`
	Alpine     string     `json:"alpine"`
	Kernel     string     `json:"kernel"`
	ZFS        string     `json:"zfs"`
	Running    string     `json:"running"`
	Default    string     `json:"default"`
	State      string     `json:"state"`
	Reason     string     `json:"reason,omitempty"`
	Since      time.Time  `json:"since,omitempty"`
	Floor      string     `json:"security-floor"`
	FloorError string     `json:"security-floor-error,omitempty"`
	BelowFloor []Override `json:"below-floor,omitempty"`
	Watchdog   string     `json:"watchdog"`
	// Acked is what an operator has acknowledged once for this box (no-watchdog), kept across installs.
	Acked        []string       `json:"acked,omitempty"`
	SelfTest     *SelfTest      `json:"self-test,omitempty"`
	Prepared     *Prepared      `json:"prepared,omitempty"`
	Trial        *trial.Record  `json:"trial,omitempty"`
	History      []trial.Record `json:"history,omitempty"`
	Environments []bootenv.BE   `json:"boot-environments"`
	Alarms       []Alarm        `json:"alarms,omitempty"`
	Staged       []string       `json:"staged,omitempty"`
	TrustedKeys  []string       `json:"trusted-keys,omitempty"`
	ChainWarning string         `json:"key-chain-warning,omitempty"`
	// AlpineEOL is when the running image's Alpine branch stops being supported (its manifest's
	// alpine-eol), empty when the manifest has none.
	AlpineEOL string `json:"alpine-eol,omitempty"`
	// Check is the last check's record (index-check.json) and Index the index it kept
	// (index-state.json): what a check left on this box, whoever ran it.
	Check *fetch.CheckRecord `json:"check,omitempty"`
	Index *IndexState        `json:"index,omitempty"`
	// IndexError says the kept index or the last check's record is damaged or unreadable, which is
	// shown and never read as "no check yet".
	IndexError string `json:"index-error,omitempty"`
}

// IndexState is the kept index, as status shows it.
type IndexState struct {
	Version int64     `json:"version"`
	Issued  time.Time `json:"issued"`
	Expires time.Time `json:"expires"`
	Expired bool      `json:"expired"`
	Source  string    `json:"source"`
	Saved   time.Time `json:"saved"`
}

// Status reads it all. history is how many past attempts to include.
func (u *Updater) Status(history int, board string) (*Status, error) {
	s := &Status{State: "idle"}
	img, err := u.P.Image()
	if err == nil {
		s.Version, s.Alpine, s.Kernel, s.ZFS = img.Version, img.Alpine, img.Kernel, img.ZFS
		s.AlpineEOL = img.Fields["alpine-eol"]
	}
	if s.Running, err = u.P.Running(); err != nil {
		return nil, err
	}
	s.Default, _ = u.ZFS.Bootfs()
	if f, err := u.P.Floor(); err != nil {
		s.FloorError = err.Error()
	} else {
		s.Floor = f
	}
	s.BelowFloor, _ = u.P.Overrides()
	s.Watchdog = u.P.ProvedWatchdog(board)
	s.Acked = u.P.Acked()
	if st, err := readSelftest(u.P); err == nil {
		s.SelfTest = &st
	}
	if s.Environments, err = u.bem().List(s.Running); err != nil {
		return nil, err
	}
	s.Prepared, _ = u.loadPrepared()
	if s.Prepared != nil {
		s.State = "prepared"
	}
	rec, err := u.store().Load()
	switch {
	case err == nil:
		s.Trial = rec
		s.Since = rec.Armed
		switch {
		case rec.Result != "":
			s.State, s.Reason = rec.Result, rec.Reason
		case rec.Dataset == s.Running:
			s.State = "on-trial"
			if _, ok := u.Unconfirmed(); ok {
				// Nothing is on trial: the default was set to this version by hand (A-2912).
				s.State = "unconfirmed"
				s.Reason = "this version is the default with no trial behind it: keep it, or revert to " + rec.FromVersion
				_ = u.P.RaiseUnchanged(Alarm{Kind: KindUnconfirmed, Severity: "warning", Time: u.Now().UTC(),
					Detail: rec.ToVersion + " is the default and was never confirmed by a trial: keep it or revert it"})
			}
		case rec.Has(trial.StageRebooting):
			s.State = "rebooting"
		default:
			s.State = "armed"
		}
	case !errors.Is(err, trial.ErrNoRecord):
		return nil, err
	}
	if s.State != "unconfirmed" {
		// Clear writes nothing when the alarm is not there, so a read still writes nothing; one
		// left by a record that ended another way is not kept.
		_ = u.P.Clear(KindUnconfirmed)
	}
	h, _ := u.store().History()
	if len(h) > history {
		h = h[len(h)-history:]
	}
	s.History = h
	if s.State == "idle" && len(h) > 0 {
		last := h[len(h)-1]
		if last.Result == trial.ResultFailed || last.Result == trial.ResultReverted {
			s.State, s.Reason, s.Since = "reverted", last.Reason, last.Ended
		}
	}
	// The key chain first, as it raises an alarm the list below carries.
	set, warn, terr := u.P.Trust()
	u.keyChainAlarm(warn, terr)
	s.Alarms, _ = u.P.Alarms()
	s.Check, s.Index, s.IndexError = u.CheckState()
	if ents, err := os.ReadDir(u.P.Staging); err == nil {
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".fwi") {
				s.Staged = append(s.Staged, filepath.Join(u.P.Staging, e.Name()))
			}
		}
	}
	if terr == nil {
		for _, k := range set.Keys() {
			s.TrustedKeys = append(s.TrustedKeys, k.Public.ID.String()+" "+k.Source+" "+strings.Join(k.Roles, ",")+" "+strings.Join(k.Channels, ","))
		}
		if warn != nil {
			s.ChainWarning = warn.Error()
		}
	}
	return s, nil
}

// keyChainAlarm raises update-key-chain when the key chain stops part-way or the kept chain can't be
// read, which leaves a box unable to say which keys it trusts, and clears it when a walk is whole.
func (u *Updater) keyChainAlarm(warn, err error) {
	switch {
	case err != nil:
		_ = u.P.RaiseUnchanged(Alarm{Kind: "update-key-chain", Severity: "error", Detail: "the trusted keys can't be worked out: " + err.Error(), Time: u.Now().UTC()})
	case warn != nil:
		_ = u.P.RaiseUnchanged(Alarm{Kind: "update-key-chain", Severity: "warning", Detail: "the key chain stops part-way, and what follows the stop may be a revocation: " + warn.Error(), Time: u.Now().UTC()})
	default:
		_ = u.P.Clear("update-key-chain")
	}
}

// CheckState reads what the last check left: its record, and the index it kept.
func (u *Updater) CheckState() (*fetch.CheckRecord, *IndexState, string) {
	st := fetch.Store{Dir: u.P.State}
	var problems []string
	rec, err := st.LoadCheck()
	if err != nil {
		problems = append(problems, "the last check's record can't be read: "+err.Error())
	}
	var is *IndexState
	last, err := st.Load()
	switch {
	case err != nil:
		problems = append(problems, err.Error())
	case last != nil:
		var x index.Index
		if err := json.Unmarshal(last.Data, &x); err != nil {
			problems = append(problems, "the kept index can't be read: "+err.Error())
			break
		}
		is = &IndexState{Version: last.Version, Issued: x.Issued, Expires: x.Expires, Source: last.Source, Saved: last.Saved,
			Expired: !u.Now().Before(x.Expires)}
	}
	return rec, is, strings.Join(problems, "; ")
}
