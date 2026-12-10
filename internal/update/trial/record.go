// Package trial runs a trial boot and reports on it: the record kept on the state dataset, the
// health check's checks and its decision, and what the old version says when it boots again after
// a trial that didn't commit (09-updates.md, "Trial boot and automatic revert" and "Health check").
//
// The record is written before BootNext is set, and only ever gains stages and then a result, so
// whichever version boots next can say how far the trial got, even when the trial's boot
// environment is gone (M10's audit, "A trial record that survives").
package trial

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Results a trial ends with.
const (
	ResultCommitted = "committed"
	ResultFailed    = "failed"
	ResultReverted  = "reverted" // ended by an operator
	ResultCancelled = "cancelled"
)

// Stages a trial passes, in order. The alarm after a failure names the last one reached.
const (
	StageArmed        = "armed"
	StageRebooting    = "rebooting"
	StageOSReached    = "os-reached"
	StageWatchdog     = "watchdog-open"
	StageSealed       = "modules-sealed"
	StageChecking     = "checking"
	StageChecksCore   = "core-checks-passed"
	StageChecksFull   = "all-checks-passed"
	StageAwaitingKeep = "awaiting-keep"
	StageCommitting   = "committing"
)

// Stage is one step reached, with when.
type Stage struct {
	Name   string    `json:"name"`
	Time   time.Time `json:"time"`
	Detail string    `json:"detail,omitempty"`
}

// Item is one thing that was healthy before the reboot, which the trial expects back: a route
// check, tunnel, PPP session, DHCP lease, delegated prefix or BGP session, on its family.
type Item struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	Row    string `json:"row"`
	Name   string `json:"name,omitempty"`
	Field  string `json:"field"`
	Want   string `json:"want"`
	Family string `json:"family,omitempty"`
}

func (i Item) String() string {
	n := i.Name
	if n == "" {
		n = i.Row
	}
	s := fmt.Sprintf("%s %s %s", i.Kind, i.Path, n)
	if i.Family != "" {
		s += " (" + i.Family + ")"
	}
	return s
}

// Before is what the old version recorded as true just before the reboot. The trial compares the
// new version with it, so only what was healthy then counts, and a failure that was already there
// doesn't fail the update (09-updates.md).
type Before struct {
	Revision    int      `json:"revision"`
	Forwarding4 bool     `json:"forwarding4"`
	Forwarding6 bool     `json:"forwarding6"`
	Interfaces  []string `json:"interfaces"` // hardware addresses of configured physical interfaces present
	Management  []string `json:"management"` // [addr]:port the box was listening on for management, each family
	Up          []Item   `json:"up"`
	// BaseChains are the firewall's base chains with their hook, priority and policy, as
	// ParseBaseChains writes them. The trial expects each back unchanged.
	BaseChains []string `json:"base-chains,omitempty"`
	// Listeners are the listening sockets that some non-management zone's input policy let traffic
	// reach, one "proto addr:port -> zone" each, as the core's /firewall/listener said before the
	// reboot (UPD-LISTEN-1). ListenerIDs are every listening socket then, exposed or not. The trial
	// fails on a new exposed one. ListenersRead is false when the core couldn't answer before the
	// reboot, and the trial then has nothing to compare and says so.
	Listeners     []string `json:"listeners,omitempty"`
	ListenerIDs   []string `json:"listener-ids,omitempty"`
	ListenersRead bool     `json:"listeners-read,omitempty"`
	// HealthChecks are /routing/check rows the operator named in health-checks: they must be up.
	HealthChecks []string `json:"health-checks,omitempty"`
	// PoolDegraded is set when the pool was DEGRADED at arming and the install said so (the degraded-pool
	// acknowledgement). The trial then accepts DEGRADED, never worse: a mirror on one disk has no way to
	// read "healthy", and an update that could never pass its trial would be refused for nothing.
	PoolDegraded bool `json:"pool-degraded,omitempty"`
}

// Settings are /system/update's settings the trial follows, copied into the record at arming so
// the trial doesn't need the core to read them.
type Settings struct {
	Strictness     string        `json:"strictness"` // core or full
	Confirm        string        `json:"confirm"`    // auto or manual
	ConfirmTimeout time.Duration `json:"confirm-timeout"`
	Grace          time.Duration `json:"grace"`
	Timeout        time.Duration `json:"timeout"`
	Watchdog       time.Duration `json:"watchdog"`
	// Keep is keep-versions: how many previous versions retention keeps after a commit.
	Keep int `json:"keep"`
	// HealthChecks are health-checks: /routing/check rows that must be up after the reboot, beside
	// the automatic checks. They are copied into the trial's Before when the update is armed.
	HealthChecks []string `json:"health-checks,omitempty"`
	// IncludeAddons is health-include-addons: an addon that was running before the reboot has to be
	// running after it. Off, addons are listed and never a reason to revert (A-606).
	IncludeAddons bool `json:"include-addons,omitempty"`
}

// PreflightRow is one preflight check as the record keeps it.
type PreflightRow struct {
	Name      string `json:"name"`
	Status    string `json:"status"`
	Value     string `json:"value"`
	Threshold string `json:"threshold"`
	Code      string `json:"code,omitempty"`
}

// Record is one update's trial.
type Record struct {
	ID          string    `json:"id"`
	BE          string    `json:"be"`
	Dataset     string    `json:"dataset"`
	GUID        string    `json:"guid"`
	From        string    `json:"from"`
	FromVersion string    `json:"from-version"`
	ToVersion   string    `json:"to-version"`
	Entry       string    `json:"entry"` // the firmware's trial entry
	By          string    `json:"by"`
	How         string    `json:"how"` // index, file, upload, sftp, usb, activate, retry
	Armed       time.Time `json:"armed"`
	// Source is where the release came from: a staged file's name, or the mirror's URL.
	Source string `json:"source,omitempty"`
	// Preflight is what preflight said when the update was prepared, with the warnings that were
	// acknowledged marked so.
	Preflight []PreflightRow `json:"preflight,omitempty"`
	Settings  Settings       `json:"settings"`
	Before    Before         `json:"before"`
	Stages    []Stage        `json:"stages"`
	Checks    []Result       `json:"checks,omitempty"`
	Result    string         `json:"result,omitempty"`
	Reason    string         `json:"reason,omitempty"`
	Ended     time.Time      `json:"ended,omitempty"`
	// RebootAt and UpAt measure the downtime: from the reboot command to forwarding again.
	RebootAt time.Time `json:"reboot-at,omitempty"`
	UpAt     time.Time `json:"up-at,omitempty"`
}

// Reached adds a stage.
func (r *Record) Reached(name, detail string, at time.Time) {
	r.Stages = append(r.Stages, Stage{Name: name, Time: at.UTC(), Detail: detail})
}

// Last is the last stage reached.
func (r *Record) Last() Stage {
	if len(r.Stages) == 0 {
		return Stage{}
	}
	return r.Stages[len(r.Stages)-1]
}

// Has says whether a stage was reached.
func (r *Record) Has(name string) bool {
	for _, s := range r.Stages {
		if s.Name == name {
			return true
		}
	}
	return false
}

// Downtime is from the reboot to forwarding again, if both were recorded.
func (r *Record) Downtime() time.Duration {
	if r.RebootAt.IsZero() || r.UpAt.IsZero() {
		return 0
	}
	return r.UpAt.Sub(r.RebootAt)
}

// Store keeps the record and the history on the state dataset.
type Store struct{ Dir string }

const (
	recordFile  = "trial.json"
	historyFile = "history.json"
	// EntryFile holds the trial entry's number alone, for the boot's shell library to read.
	EntryFile = "trial-entry"
	// MaxHistory is how many attempts history keeps (M10's audit, "History").
	MaxHistory = 50
)

// ErrNoRecord says there's no trial record.
var ErrNoRecord = errors.New("no trial record")

func (s Store) write(name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return s.writeFile(name, append(b, '\n'), 0o600)
}

// writeFile replaces a file whole: written beside it, synced, then renamed over it, so a power cut leaves
// the old file or the new one and never an empty or half-written one. The entry file was once written in
// place, and a reset in the countdown left it empty: the trial's boot then did not know it was one, and
// ran no health check and fed no watchdog (found by OS test 41).
func (s Store) writeFile(name string, b []byte, perm os.FileMode) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	p := filepath.Join(s.Dir, name)
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	return syncDir(s.Dir)
}

// Load reads the record.
func (s Store) Load() (*Record, error) {
	b, err := os.ReadFile(filepath.Join(s.Dir, recordFile))
	if os.IsNotExist(err) {
		return nil, ErrNoRecord
	}
	if err != nil {
		return nil, err
	}
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("the trial record is damaged: %w", err)
	}
	return &r, nil
}

// Save writes the record, synced, and the entry file beside it.
func (s Store) Save(r *Record) error {
	if err := s.write(recordFile, r); err != nil {
		return err
	}
	return s.writeFile(EntryFile, []byte(r.Entry+"\n"), 0o644)
}

// Close moves a record with a result into history, and removes it, so the next trial starts with
// none. A record without a result is never closed: it's what says a trial didn't finish.
func (s Store) Close(r *Record) error {
	if r.Result == "" {
		return errors.New("a trial record without a result can't be closed")
	}
	h, err := s.History()
	if err != nil {
		return err
	}
	h = append(h, *r)
	if len(h) > MaxHistory {
		h = h[len(h)-MaxHistory:]
	}
	if err := s.write(historyFile, h); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(s.Dir, EntryFile))
	return os.Remove(filepath.Join(s.Dir, recordFile))
}

// History lists past attempts, oldest first.
func (s Store) History() ([]Record, error) {
	b, err := os.ReadFile(filepath.Join(s.Dir, historyFile))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var h []Record
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, fmt.Errorf("the update history is damaged: %w", err)
	}
	return h, nil
}

// syncDir makes a rename in dir durable. A directory that cannot be opened or synced (a platform that does
// not allow it) is not an error: the file itself is synced.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return nil
	}
	defer d.Close()
	_ = d.Sync()
	return nil
}
