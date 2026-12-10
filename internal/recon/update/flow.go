package update

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flintwall.org/flintwall/internal/update/bootenv"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/trial"
)

// The install state machine (update-flow-design.md, "State machine"). The core keeps one state in
// flow.json, so a core that restarts resumes or reports it and never forgets it. After the reboot
// the trial is fw-update's: its state (on-trial, committed, reverted) is read from fw-update
// status, and this machine is idle again.
const (
	StIdle         = "idle"
	StPreflight    = "preflight"     // check=yes: everything an install does, then discarded
	StPreparing    = "preparing"     // verifying the file, preflight, extracting, migrating the config
	StPrepared     = "prepared"      // ready: waits for install, or for cancel
	StScheduled    = "scheduled"     // prepared, and armed at a time
	StArmed        = "armed"         // armed, counting down reboot-delay
	StRebooting    = "rebooting"     // the reboot has been asked for
	StDownloading  = "downloading"   // install version=: the release file is being fetched
	StWaitingRoute = "waiting-route" // download-via allows no route to a source right now
	StFailed       = "failed"        // the last install failed, until the next starts
	maxHistory     = 50
	maxSchedule    = 30 * 24 * time.Hour
	armTimeout     = 10 * time.Minute
	prepTimeout    = 45 * time.Minute
	cancelWait     = 30 * time.Second
)

// Event is something that happens to the machine.
type Event string

// The events the table below covers.
const (
	EvInstall         Event = "install"          // a staged file to prepare, and go on
	EvInstallCheck    Event = "install-check"    // the same with check=yes
	EvInstallPrepare  Event = "install-prepare"  // the same with prepare=yes
	EvInstallAt       Event = "install-at"       // the same with at=
	EvInstallArm      Event = "install-prepared" // install with no file: arm what is prepared
	EvRetry           Event = "retry"            // arm a version that failed its trial again
	EvDone            Event = "done"             // the work of the state finished well
	EvFail            Event = "fail"
	EvAtReached       Event = "at-reached"
	EvArmed           Event = "armed"
	EvRebootNow       Event = "reboot-now"
	EvCancel          Event = "cancel"
	EvBooted          Event = "booted"           // the core started again after the reboot
	EvInstallVersion  Event = "install-version"  // install version=: fetch the release first
	EvWaitRoute       Event = "wait-route"       // no route download-via allows
	EvRouteBack       Event = "route-back"       // there is one
	EvDownloaded      Event = "downloaded"       // the file is here, checked against its entry
	EvDownloadedCheck Event = "downloaded-check" // the same, for check=yes
)

// ErrBusy is an action refused because the machine is not where it needs to be.
type stateError struct {
	code, msg string
}

func (e *stateError) Error() string { return e.code + ": " + e.msg }

// Unwrap lets the API see it as a refusal of the box's state: a 409 with its code.
func (e *stateError) Unwrap() error { return recon.Refused(e.code, "%s", e.msg) }

// IsBusy reports whether err is E-UPDATE-BUSY.
func IsBusy(err error) bool {
	var se *stateError
	return errors.As(err, &se) && se.code == "E-UPDATE-BUSY"
}

func busy(state string) error {
	return &stateError{"E-UPDATE-BUSY", "an update is " + state + ": cancel it, or wait for it to end, before starting another"}
}

// Transition is the table: the state an event leads to, or the refusal. It is pure, so every cell is
// tested, and the code never moves the machine except through it.
func Transition(state string, ev Event, hasAt, prepareOnly bool) (string, error) {
	idle := state == StIdle || state == StFailed || state == ""
	switch ev {
	case EvInstall, EvInstallPrepare, EvInstallAt, EvRetry:
		if idle {
			return StPreparing, nil
		}
		return "", busy(state)
	case EvInstallCheck:
		if idle {
			return StPreflight, nil
		}
		return "", busy(state)
	case EvInstallVersion:
		if idle {
			return StDownloading, nil
		}
		return "", busy(state)
	case EvWaitRoute:
		if state == StDownloading {
			return StWaitingRoute, nil
		}
	case EvRouteBack:
		if state == StWaitingRoute {
			return StDownloading, nil
		}
	case EvDownloaded:
		if state == StDownloading {
			return StPreparing, nil
		}
	case EvDownloadedCheck:
		if state == StDownloading {
			return StPreflight, nil
		}
	case EvInstallArm:
		switch state {
		case StPrepared, StScheduled:
			return StPreparing, nil
		case StIdle, StFailed, "":
			return "", &stateError{"E-UPDATE-STATE", "nothing is prepared: name a staged file with file="}
		}
		return "", busy(state)
	case EvDone:
		switch state {
		case StPreflight:
			return StIdle, nil
		case StPreparing:
			switch {
			case prepareOnly:
				return StPrepared, nil
			case hasAt:
				return StScheduled, nil
			}
			return StPreparing, nil // on to arming: backup-before, then the arm itself
		}
	case EvAtReached:
		if state == StScheduled {
			return StPreparing, nil
		}
	case EvArmed:
		if state == StPreparing {
			return StArmed, nil
		}
	case EvRebootNow:
		if state == StArmed {
			return StRebooting, nil
		}
	case EvFail:
		switch state {
		case StDownloading, StWaitingRoute, StPreflight, StPreparing, StPrepared, StScheduled, StArmed, StRebooting:
			return StFailed, nil
		}
	case EvCancel:
		switch state {
		case StDownloading, StWaitingRoute, StPreflight, StPreparing, StPrepared, StScheduled, StArmed:
			return StIdle, nil
		case StRebooting:
			return "", &stateError{"E-UPDATE-STATE", "the reboot has started, and can't be cancelled"}
		}
		return "", &stateError{"E-UPDATE-STATE", "nothing to cancel: no update is waiting"}
	case EvBooted:
		return StIdle, nil
	}
	return "", &stateError{"E-UPDATE-STATE", fmt.Sprintf("%s can't happen while the update is %s", ev, state)}
}

// installState is the install in progress (or the last that failed), as flow.json keeps it.
type installState struct {
	ID       string    `json:"id"`
	State    string    `json:"state"`
	File     string    `json:"file,omitempty"`
	Version  string    `json:"version,omitempty"`
	BE       string    `json:"be,omitempty"`
	By       string    `json:"by,omitempty"`
	How      string    `json:"how,omitempty"`
	Check    bool      `json:"check,omitempty"`
	Prepare  bool      `json:"prepare,omitempty"`
	Retry    bool      `json:"retry,omitempty"`
	Acks     []string  `json:"acks,omitempty"`
	At       time.Time `json:"at,omitempty"`
	RebootAt time.Time `json:"reboot-at,omitempty"`
	Started  time.Time `json:"started,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Stage    string    `json:"stage,omitempty"`
	// From is the version the box ran when it was asked.
	From string `json:"from,omitempty"`
	// Activate says this is an activation of a version already on the box, and Force that it failed its trial.
	Activate bool `json:"activate,omitempty"`
	NoDelay  bool `json:"no-delay,omitempty"`
	Force    bool `json:"force,omitempty"`
	// Since is when a wait for a route began.
	Since time.Time `json:"since,omitzero"`
	// Expect is the index entry a downloaded file was fetched for: root's install checks the file
	// against it (A-1395). Nil for a file put there by hand.
	Expect *expectDoc `json:"expect,omitempty"`
}

// histItem is an attempt that ended before it was armed, or whose arming failed. An armed one has
// a trial record, which is fw-update's.
type histItem struct {
	ID        string               `json:"id"`
	Time      time.Time            `json:"time"`
	Ended     time.Time            `json:"ended"`
	From      string               `json:"from"`
	To        string               `json:"to"`
	By        string               `json:"by"`
	How       string               `json:"how"`
	Source    string               `json:"source,omitempty"`
	Result    string               `json:"result"`
	Reason    string               `json:"reason,omitempty"`
	Stage     string               `json:"stage"`
	Preflight []trial.PreflightRow `json:"preflight,omitempty"`
}

// reportDoc is the last preflight report: what check=yes found, or what the last install's
// preflight said.
type reportDoc struct {
	Time    time.Time            `json:"time"`
	File    string               `json:"file,omitempty"`
	Version string               `json:"version,omitempty"`
	Check   bool                 `json:"check,omitempty"`
	OK      bool                 `json:"ok"`
	Error   string               `json:"error,omitempty"`
	Rows    []trial.PreflightRow `json:"rows,omitempty"`
}

var (
	ackName     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	beName      = regexp.MustCompile(`^fw-[A-Za-z0-9][A-Za-z0-9._-]{0,60}$`)
	versionName = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-[0-9A-Za-z.]{1,32})?$`)
)

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ackNoBackup is the acknowledgement that goes ahead without the backup backup-before asks for.
const ackNoBackup = "no-backup"

// Hold is the reason commits can't go now, or empty: from the last config clone, which arming
// makes, until the reboot or a cancel (E-UPDATE-BUSY). A commit after the clone would be on neither
// side of the update.
func (s *Subsystem) Hold() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.arming || (s.flow.Install != nil && (s.flow.Install.State == StArmed || s.flow.Install.State == StRebooting)) {
		v := ""
		if s.flow.Install != nil {
			v = s.flow.Install.Version
		}
		if v != "" {
			v = " to " + v
		}
		return "an update" + v + " is waiting for its reboot, and a commit now would be lost by it: wait for the reboot, or cancel it (/system/update cancel)"
	}
	return ""
}

// trialReadWait bounds the fresh read of fw-update's status that the trial guards make.
const trialReadWait = 10 * time.Second

// onTrial says which version is on trial, or empty. It reads fw-update's status first: a trial ends
// without the core (fw-update's own health check keeps it at boot, or someone runs fw-update keep or
// revert), and the snapshot is re-read only every AlertEvery, so a commit or reboot just after the
// trial was kept was refused for a trial that was over (A-1691). A read that fails keeps the last
// snapshot, which errs on the side of the warning.
func (s *Subsystem) onTrial() string {
	ctx, cancel := context.WithTimeout(context.Background(), trialReadWait)
	s.refreshStatus(ctx)
	cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snap.St == nil || s.snap.St.State != "on-trial" {
		return ""
	}
	if t := s.snap.St.Trial; t != nil {
		return t.ToVersion
	}
	return "the new version"
}

// unconfirmedVersion is the version that is the default with no trial behind it, or empty.
func (s *Subsystem) unconfirmedVersion() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snap.St == nil || s.snap.St.State != "unconfirmed" {
		return ""
	}
	if t := s.snap.St.Trial; t != nil {
		return t.ToVersion
	}
	return "the new version"
}

// TrialNote is the warning a commit carries while an update is on trial (W-UPDATE-TRIAL), or empty. An
// unconfirmed version carries it too: a revert of it is as much a loss of this commit.
func (s *Subsystem) TrialNote() string {
	v := s.onTrial()
	if v == "" {
		if u := s.unconfirmedVersion(); u != "" {
			return fmt.Sprintf("%s is the default and was never confirmed, and a revert goes back to the version before it: this commit is lost by it. keep the update first, or accept that it can be lost", u)
		}
		return ""
	}
	return fmt.Sprintf("%s is on trial, and a revert goes back to the version before it: this commit is lost by it. keep the update first, or accept that it can be lost", v)
}

// RebootGuard is why /system/reboot is refused without force, or empty (E-REBOOT-2).
func (s *Subsystem) RebootGuard() string {
	v := s.onTrial()
	if v == "" {
		return ""
	}
	return fmt.Sprintf("%s is on trial, and a reboot now reverts it: keep the update first (/system/update keep), or say force=yes", v)
}

// transition applies an event to the machine under the lock and saves it. A refusal changes
// nothing.
func (s *Subsystem) transition(ev Event, mutate func(*installState)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.transitionLocked(ev, mutate)
}

func (s *Subsystem) transitionLocked(ev Event, mutate func(*installState)) error {
	s.loadFlow()
	cur := StIdle
	hasAt, prep := false, false
	if s.flow.Install != nil {
		cur = s.flow.Install.State
		hasAt, prep = !s.flow.Install.At.IsZero(), s.flow.Install.Prepare
	}
	next, err := Transition(cur, ev, hasAt, prep)
	if err != nil {
		return err
	}
	if s.flow.Install == nil {
		s.flow.Install = &installState{}
	}
	if mutate != nil {
		mutate(s.flow.Install)
	}
	s.flow.Install.State = next
	s.saveFlow()
	return nil
}

// InstallArgs are install's arguments, after the action has read them.
type InstallArgs struct {
	NoDelay bool // update-pair's: reboot as soon as it is armed
	Expect  *expectDoc
	File    string
	How     string // index, file, usb or upload: where the file came from, for the history
	Version string
	Check   bool
	Prepare bool
	At      time.Time
	Acks    []string
	By      string
}

// ParseAt reads install's at=: an RFC 3339 time in UTC, or a duration from now. It must be in the
// future and within 30 days.
func ParseAt(text string, now time.Time) (time.Time, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return time.Time{}, nil
	}
	var at time.Time
	if t, err := time.Parse(time.RFC3339, text); err == nil {
		at = t.UTC()
	} else if d, derr := durationOf(text); derr == nil {
		at = now.Add(d).UTC()
	} else {
		return time.Time{}, badArg("at", "E-UPDATE-7", "at %q: must be a time such as 2026-12-01T03:00:00Z, or a duration from now such as 6h", text)
	}
	if !at.After(now) {
		return time.Time{}, badArg("at", "E-UPDATE-7", "at %s is not in the future", at.Format(time.RFC3339))
	}
	if at.Sub(now) > maxSchedule {
		return time.Time{}, badArg("at", "E-UPDATE-7", "at %s is more than 30 days away", at.Format(time.RFC3339))
	}
	return at, nil
}

func durationOf(s string) (time.Duration, error) {
	d, err := schema.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, errors.New("not a duration")
	}
	return d, nil
}

func (s *Subsystem) fwState() *box.Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snap.St == nil {
		return nil
	}
	c := *s.snap.St
	return &c
}

// install starts an install: validation here, the work in the background. The answer says the state
// it began in, and what to watch.
func (s *Subsystem) install(ctx context.Context, env *recon.ActionEnv, st Settings, a InstallArgs) (map[string]any, error) {
	now := s.o.Now()
	// A trial or an armed update that fw-update knows of, whichever started it, is busy too.
	s.refreshStatus(ctx)
	if b := s.fwState(); b != nil && (b.State == "armed" || b.State == "rebooting" || b.State == "on-trial" || b.State == "unconfirmed") {
		s.mu.Lock()
		own := s.flow.Install != nil && (s.flow.Install.State == StArmed || s.flow.Install.State == StScheduled)
		s.mu.Unlock()
		if !own {
			return nil, &stateError{"E-UPDATE-BUSY", "an update is " + b.State + ": " + map[string]string{
				"armed": "cancel it first", "rebooting": "wait for the reboot", "on-trial": "keep it or revert it first", "unconfirmed": "keep it or revert it first"}[b.State]}
		}
	}
	// One box of a pair is updated by update-pair, standby first. Outside it, with the peer reachable, it
	// takes ack=pair (A-1403): the manual steps stay possible, and the refusal names the safe order.
	if err := s.pairGuard(a); err != nil {
		return nil, err
	}
	// Arming what is prepared.
	if a.File == "" && a.Version == "" {
		if a.Check {
			return nil, badArg("file", "E-UPDATE-8", "check=yes needs a file: name a staged release file with file=")
		}
		return s.armPrepared(ctx, env, st, a)
	}
	if a.Version != "" {
		if a.File != "" {
			return nil, badArg("version", "E-UPDATE-8", "file= and version= each name what to install: give one")
		}
		return s.installVersion(ctx, env, st, a)
	}
	path := filepath.Join(s.o.Staging, a.File)
	if !stagedName.MatchString(a.File) {
		return nil, badArg("file", "E-UPDATE-2", "file %q: must be a staged release file's name, letters, digits, dots, - and _, ending in .fwi", a.File)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, badArg("file", "E-UPDATE-4", "file %q isn't staged: %v", a.File, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, badArg("file", "E-UPDATE-4", "file %q isn't a regular file", a.File)
	}
	ev := EvInstall
	switch {
	case a.Check:
		ev = EvInstallCheck
	case !a.At.IsZero():
		ev = EvInstallAt
	case a.Prepare:
		ev = EvInstallPrepare
	}
	if a.Check && (a.Prepare || !a.At.IsZero()) {
		return nil, badArg("check", "E-UPDATE-8", "check=yes goes as far as the reboot and then discards everything: it can't be given with prepare=yes or at=")
	}
	if a.Prepare && !a.At.IsZero() {
		return nil, badArg("prepare", "E-UPDATE-8", "prepare=yes stops before arming and at= arms at a time: give one")
	}
	id := newID()
	from := ""
	if b := s.fwState(); b != nil {
		from = b.Version
	}
	if err := s.transition(ev, func(in *installState) {
		*in = installState{ID: id, File: a.File, By: a.By, How: orWord(a.How, "file"), NoDelay: a.NoDelay, Expect: a.Expect, Check: a.Check, Prepare: a.Prepare, At: a.At, Acks: a.Acks, Started: now, From: from, Stage: "preparing"}
	}); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.flow.Missed = ""
	s.saveFlow()
	s.mu.Unlock()
	s.startJob(id, func(jctx context.Context) { s.runPrepare(jctx, env, id) })
	return s.startedReply(), nil
}

// startedReply is the answer of an action that began work in the background.
func (s *Subsystem) startedReply() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]any{"state": StIdle}
	if in := s.flow.Install; in != nil {
		out["state"], out["id"] = in.State, in.ID
		if !in.At.IsZero() {
			out["at"] = rfc(in.At)
		}
	}
	return out
}

func (s *Subsystem) armPrepared(ctx context.Context, env *recon.ActionEnv, st Settings, a InstallArgs) (map[string]any, error) {
	s.mu.Lock()
	cur := StIdle
	if s.flow.Install != nil {
		cur = s.flow.Install.State
	}
	s.mu.Unlock()
	if err := s.transition(EvInstallArm, func(in *installState) {
		in.By, in.Acks = a.By, mergeAcks(in.Acks, a.Acks)
		in.At = time.Time{}
	}); err != nil {
		_ = cur
		return nil, err
	}
	s.mu.Lock()
	id := s.flow.Install.ID
	s.mu.Unlock()
	s.startJob(id, func(jctx context.Context) { s.runArm(jctx, env, id) })
	return s.startedReply(), nil
}

func mergeAcks(a, b []string) []string {
	out := slices.Clone(a)
	for _, x := range b {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// startJob runs work in the background under a context that cancel can end.
func (s *Subsystem) startJob(id string, work func(context.Context)) {
	base := s.baseCtx()
	ctx, cancel := context.WithCancel(base)
	done := make(chan struct{})
	s.mu.Lock()
	s.job = &job{id: id, cancel: cancel, done: done}
	s.mu.Unlock()
	go func() {
		defer close(done)
		defer cancel()
		work(ctx)
	}()
}

type job struct {
	id     string
	cancel context.CancelFunc
	done   chan struct{}
}

func (s *Subsystem) baseCtx() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.base != nil {
		return s.base
	}
	return context.Background()
}

// isCurrent says whether the install the job was started for is still the current one: a cancel and a
// new install may have come between.
func (s *Subsystem) isCurrent(id string) bool {
	return s.flow.Install != nil && s.flow.Install.ID == id
}

// settingsArgs are the trial's settings as fw-update's flags.
func settingsArgs(st Settings) []string {
	var a []string
	add := func(k, v string) {
		if v != "" {
			a = append(a, k, v)
		}
	}
	add("-strictness", st.Strictness)
	add("-confirm", st.Confirm)
	if st.ConfirmTimeout > 0 {
		add("-confirm-timeout", st.ConfirmTimeout.String())
	}
	if st.Grace > 0 {
		add("-grace", st.Grace.String())
	}
	if st.Timeout > 0 {
		add("-timeout", st.Timeout.String())
	}
	if st.Watchdog > 0 {
		add("-watchdog", st.Watchdog.String())
	}
	if st.Keep > 0 {
		add("-keep", fmt.Sprint(st.Keep))
	}
	for _, h := range st.HealthChecks {
		a = append(a, "-health-check", h)
	}
	if st.IncludeAddons {
		a = append(a, "-include-addons")
	}
	return a
}

func ackArgs(acks []string) []string {
	var a []string
	for _, x := range acks {
		// no-backup is the core's: fw-update has no such acknowledgement.
		if x != ackNoBackup && x != ackPair {
			a = append(a, "-ack", x)
		}
	}
	return a
}

func (s *Subsystem) settingsNow(env *recon.ActionEnv) Settings {
	if env != nil && env.Running != nil {
		if st, ok := settingsOf(env.Running()); ok {
			return st
		}
	}
	return Settings{}
}

// runPrepare is fw-update install up to (not including) the arming: verify, preflight, a boot
// environment, the payload, the migrations. Then the machine moves on.
func (s *Subsystem) runPrepare(ctx context.Context, env *recon.ActionEnv, id string) {
	s.mu.Lock()
	in := *s.flow.Install
	s.mu.Unlock()
	st := s.settingsNow(env)
	path := filepath.Join(s.o.Staging, in.File)
	argv := []string{"install", path, "-by", in.By, "-how", in.How, "-source", in.File}
	argv = append(argv, in.Expect.args()...)
	argv = append(argv, ackArgs(in.Acks)...)
	argv = append(argv, settingsArgs(st)...)
	if in.Check {
		argv = append(argv, "-check")
	} else {
		argv = append(argv, "-prepare")
	}
	cctx, cancel := context.WithTimeout(ctx, prepTimeout)
	defer cancel()
	out, errOut, err := s.o.Exec(cctx, s.o.FWUpdate, argv...)
	rows, rerr := parseRows(out, errOut)
	if err != nil {
		if ctx.Err() != nil {
			return // cancelled: cancel does the rest
		}
		s.fail(id, "preparing", failReason(err, errOut), rows)
		return
	}
	if rerr != "" {
		s.fail(id, "preparing", "fw-update install printed something that isn't preflight's rows: "+rerr, nil)
		return
	}
	version := versionOf(rows, in)
	s.mu.Lock()
	if !s.isCurrent(id) {
		s.mu.Unlock()
		return
	}
	s.flow.Report = &reportDoc{Time: s.o.Now(), File: in.File, Version: version, Check: in.Check, OK: true, Rows: rows}
	s.mu.Unlock()
	if in.Check {
		if err := s.transition(EvDone, func(i *installState) { i.Version = version }); err != nil {
			s.o.Log.Error("update install", "error", err)
			return
		}
		s.mu.Lock()
		s.flow.Install = nil
		s.saveFlow()
		s.mu.Unlock()
		s.refreshStatus(ctx)
		s.refreshAlerts(ctx, env)
		return
	}
	if err := s.transition(EvDone, func(i *installState) { i.Version = version; i.Stage = "prepared" }); err != nil {
		s.o.Log.Error("update install", "error", err)
		return
	}
	s.refreshStatus(ctx)
	s.mu.Lock()
	arm := s.flow.Install.State == StPreparing
	s.mu.Unlock()
	if arm {
		s.runArm(ctx, env, id)
		return
	}
	s.refreshAlerts(ctx, env)
}

func versionOf(rows []trial.PreflightRow, in installState) string {
	for _, r := range rows {
		if r.Name == "version" {
			if _, to, ok := strings.Cut(r.Value, " to "); ok {
				to, _, _ = strings.Cut(to, ",")
				return strings.TrimSpace(to)
			}
		}
	}
	return in.Version
}

// parseRows reads preflight's rows from what fw-update printed: its stdout after a good run, or the
// last line of its stderr after a refusal.
func parseRows(out, errOut []byte) ([]trial.PreflightRow, string) {
	var rows []trial.PreflightRow
	if b := strings.TrimSpace(string(out)); b != "" {
		if err := json.Unmarshal([]byte(b), &rows); err != nil {
			return nil, err.Error()
		}
		return rows, ""
	}
	lines := strings.Split(strings.TrimSpace(string(errOut)), "\n")
	if n := len(lines); n > 0 && strings.HasPrefix(strings.TrimSpace(lines[n-1]), "[") {
		_ = json.Unmarshal([]byte(lines[n-1]), &rows)
	}
	return rows, ""
}

// failReason is the error fw-update stopped with. It logs its progress and its warnings on stderr
// with the same "fw-update: " prefix before that error, which it prints last, then preflight's rows:
// so the error is the last prefixed line, with the lines of a multi-line error after it. Reading the
// first line showed "preparing 1.1.0 in ..." as the reason a peer's install failed, and hid the error
// (OS test 47, A-2190). Output with no prefixed line (a crash) gives its first line.
func failReason(err error, errOut []byte) string {
	var lines []string
	for _, l := range strings.Split(string(errOut), "\n") {
		// The rows are a JSON list, or null for a refusal with none.
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "[") && l != "null" {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		return err.Error()
	}
	start := 0
	for i, l := range lines {
		if strings.HasPrefix(l, "fw-update: ") {
			start = i
		}
	}
	if !strings.HasPrefix(lines[start], "fw-update: ") {
		return lines[0]
	}
	return strings.TrimPrefix(strings.Join(lines[start:], "; "), "fw-update: ")
}

// fail ends the install as failed: discards what fw-update prepared, and keeps the reason in the
// history, the status and flow.json, never only in a log.
func (s *Subsystem) fail(id, stage, reason string, rows []trial.PreflightRow) {
	s.mu.Lock()
	if !s.isCurrent(id) {
		s.mu.Unlock()
		return
	}
	in := *s.flow.Install
	s.arming = false
	s.mu.Unlock()
	if in.Activate {
		s.dropActivationKeepAuth()
	}
	if in.Check {
		// A check that fails is a report: the rows are the answer.
		s.mu.Lock()
		s.flow.Report = &reportDoc{Time: s.o.Now(), File: in.File, Version: in.Version, Check: true, OK: false, Error: reason, Rows: rows}
		s.mu.Unlock()
	}
	// Whatever is half-made goes: a failed install leaves nothing.
	cctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	_, _, cerr := s.o.Exec(cctx, s.o.FWUpdate, "cancel")
	cancel()
	if cerr != nil {
		s.o.Log.Warn("update: fw-update cancel after a failure", "error", cerr)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.transitionLocked(EvFail, func(i *installState) { i.Reason, i.Stage = reason, stage }); err != nil {
		s.o.Log.Error("update install", "error", err)
		return
	}
	s.endNoticeLocked()
	if !in.Check {
		s.addHistoryLocked(histItem{ID: in.ID, Time: in.Started, Ended: s.o.Now(), From: in.From, To: in.Version, By: in.By, How: in.How, Source: in.File,
			Result: "failed", Reason: reason, Stage: stage, Preflight: rows})
		s.flow.Report = &reportDoc{Time: s.o.Now(), File: in.File, Version: in.Version, OK: false, Error: reason, Rows: rows}
	}
	s.o.Log.Warn("update install failed", "stage", stage, "reason", reason)
	s.saveFlow()
}

func (s *Subsystem) addHistoryLocked(h histItem) {
	s.flow.History = append(s.flow.History, h)
	if n := len(s.flow.History); n > maxHistory {
		s.flow.History = s.flow.History[n-maxHistory:]
	}
}

func (s *Subsystem) endNoticeLocked() {
	if s.endNotice != nil {
		s.endNotice()
		s.endNotice = nil
	}
}

// runArm backs up (backup-before), then arms the prepared boot environment, which makes the last
// config clone, and starts the reboot-delay countdown. The commit hold starts before the arm.
func (s *Subsystem) runArm(ctx context.Context, env *recon.ActionEnv, id string) {
	s.mu.Lock()
	if !s.isCurrent(id) {
		s.mu.Unlock()
		return
	}
	in := *s.flow.Install
	s.mu.Unlock()
	st := s.settingsNow(env)
	if !slices.Contains(in.Acks, ackNoBackup) {
		if err := s.backupBefore(ctx, env, st); err != nil {
			if ctx.Err() == nil {
				s.fail(id, "backup", err.Error()+"; say ack=no-backup to go ahead without it", nil)
			}
			return
		}
	}
	s.mu.Lock()
	if !s.isCurrent(id) {
		s.mu.Unlock()
		return
	}
	s.arming = true
	s.mu.Unlock()
	var argv []string
	switch {
	case in.Activate:
		argv = []string{"be", "activate", in.BE, "-no-reboot", "-by", in.By}
		if in.Force {
			argv = append(argv, "-force")
		}
		// An activation reads the pool and nothing else, so degraded-pool is the one it takes.
		if slices.Contains(in.Acks, "degraded-pool") {
			argv = append(argv, "-ack", "degraded-pool")
		}
	case in.Retry:
		argv = []string{"retry", in.BE, "-no-reboot", "-by", in.By, "-source", in.File}
	default:
		argv = []string{"arm", "-no-reboot", "-by", in.By}
	}
	// arm takes no acknowledgements: install already checked them, and retry (which runs preflight
	// again) takes them.
	if in.Retry {
		argv = append(argv, ackArgs(in.Acks)...)
	}
	argv = append(argv, settingsArgs(st)...)
	cctx, cancel := context.WithTimeout(ctx, armTimeout)
	defer cancel()
	out, errOut, err := s.o.Exec(cctx, s.o.FWUpdate, argv...)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		rows, _ := parseRows(nil, errOut)
		s.fail(id, "arming", failReason(err, errOut), rows)
		return
	}
	if in.Retry {
		// retry prints why the version failed first.
		if t := strings.TrimSpace(string(out)); t != "" {
			s.o.Log.Info("update retry", "said", t)
		}
	}
	delay := st.RebootDelay
	if in.NoDelay {
		// update-pair has its own order and its own waits: the box does not count down.
		delay = 0
	}
	s.mu.Lock()
	if !s.isCurrent(id) {
		s.mu.Unlock()
		return
	}
	now := s.o.Now()
	if err := s.transitionLocked(EvArmed, func(i *installState) { i.RebootAt = now.Add(delay); i.Stage = "armed" }); err != nil {
		s.mu.Unlock()
		s.o.Log.Error("update install", "error", err)
		return
	}
	s.arming = false
	version := s.flow.Install.Version
	at := s.flow.Install.RebootAt
	s.mu.Unlock()
	if delay > 0 {
		s.postNotice(fmt.Sprintf("This box will reboot at %s (in %s) to install %s. Commits are held until then. /system/update cancel stops it.",
			at.UTC().Format("15:04:05")+"Z", delay.Round(time.Second), orWord(version, "an update")), at.Add(time.Minute))
	}
	s.refreshStatus(ctx)
	s.refreshAlerts(ctx, env)
	if delay <= 0 {
		s.reboot(ctx, env, id)
	}
}

func orWord(v, w string) string {
	if v == "" {
		return w
	}
	return v
}

func (s *Subsystem) postNotice(text string, until time.Time) {
	if s.o.Notify == nil {
		return
	}
	end := s.o.Notify(text, until)
	s.mu.Lock()
	s.endNoticeLocked()
	s.endNotice = end
	s.mu.Unlock()
}

// reboot asks fw-update to record the reboot and restart the box. The state is saved first, so a
// core that is killed by the reboot finds, at the next start, that it was one.
func (s *Subsystem) reboot(ctx context.Context, env *recon.ActionEnv, id string) {
	s.mu.Lock()
	if !s.isCurrent(id) {
		s.mu.Unlock()
		return
	}
	if err := s.transitionLocked(EvRebootNow, func(i *installState) { i.Stage = "rebooting" }); err != nil {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, armTimeout)
	defer cancel()
	_, errOut, err := s.o.Exec(cctx, s.o.FWUpdate, "reboot")
	if err != nil && ctx.Err() == nil {
		s.fail(id, "rebooting", "the reboot could not be started: "+failReason(err, errOut), nil)
	}
}

// flowTick runs what time makes due: a scheduled install's arming, and the end of the countdown.
func (s *Subsystem) flowTick(ctx context.Context, env *recon.ActionEnv) {
	now := s.o.Now()
	s.mu.Lock()
	s.loadFlow()
	in := s.flow.Install
	if in == nil || s.job != nil && !jobDone(s.job) {
		s.mu.Unlock()
		return
	}
	switch {
	case in.State == StScheduled && !now.Before(in.At):
		id := in.ID
		if err := s.transitionLocked(EvAtReached, nil); err != nil {
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
		s.startJob(id, func(jctx context.Context) { s.runArm(jctx, env, id) })
	case in.State == StArmed && !in.RebootAt.IsZero() && !now.Before(in.RebootAt):
		id := in.ID
		s.mu.Unlock()
		s.startJob(id, func(jctx context.Context) { s.reboot(jctx, env, id) })
	default:
		s.mu.Unlock()
	}
}

func jobDone(j *job) bool {
	select {
	case <-j.done:
		return true
	default:
		return false
	}
}

// cancel ends an install before the reboot: the work in progress is stopped, and what fw-update
// prepared or armed is discarded. A download kept for resume is step 3's.
func (s *Subsystem) cancel(ctx context.Context, env *recon.ActionEnv, by string) (map[string]any, error) {
	s.mu.Lock()
	s.loadFlow()
	in := s.flow.Install
	var err error
	if in == nil {
		_, err = Transition(StIdle, EvCancel, false, false)
	} else {
		_, err = Transition(in.State, EvCancel, false, false)
	}
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	cp := *in
	j := s.job
	s.mu.Unlock()
	if j != nil {
		j.cancel()
		select {
		case <-j.done:
		case <-time.After(cancelWait):
			return nil, refused("E-UPDATE-BUSY", "the work in progress did not stop in 30 seconds; try cancel again")
		}
	}
	cctx, c2 := context.WithTimeout(ctx, 5*time.Minute)
	_, errOut, cerr := s.o.Exec(cctx, s.o.FWUpdate, "cancel")
	c2()
	if cerr != nil {
		return nil, fmt.Errorf("fw-update cancel: %s", failReason(cerr, errOut))
	}
	// An activation's keep-auth file is not applied once it is cancelled (A-1882).
	if cp.Activate && env != nil && env.DropKeepAuth != nil {
		env.DropKeepAuth()
	}
	s.mu.Lock()
	s.flow.DownloadFailures, s.flow.DownloadError = 0, ""
	s.arming = false
	if err := s.transitionLocked(EvCancel, nil); err == nil {
		s.flow.Install = nil
	}
	s.endNoticeLocked()
	if !cp.Check {
		s.addHistoryLocked(histItem{ID: cp.ID, Time: cp.Started, Ended: s.o.Now(), From: cp.From, To: cp.Version, By: orWord(by, cp.By), How: cp.How, Source: cp.File,
			Result: "cancelled", Reason: "cancelled by " + orWord(by, "an operator") + " while " + cp.State, Stage: cp.State})
	}
	s.saveFlow()
	s.mu.Unlock()
	s.refreshStatus(ctx)
	s.refreshAlerts(ctx, env)
	return map[string]any{"state": StIdle, "was": cp.State}, nil
}

// endTrial is keep and revert: only while this boot is the trial.
func (s *Subsystem) endTrial(ctx context.Context, env *recon.ActionEnv, verb string, args map[string]any) (map[string]any, error) {
	s.refreshStatus(ctx)
	b := s.fwState()
	if b == nil || (b.State != "on-trial" && b.State != "unconfirmed") {
		state := "idle"
		if b != nil {
			state = b.State
		}
		return nil, &stateError{"E-UPDATE-STATE", fmt.Sprintf("%s ends a trial, and the state is %s: nothing is on trial", verb, state)}
	}
	if verb == "revert" && b.State == "unconfirmed" {
		// No trial ran, so this can be weeks on: the version before holds the config it had then, and
		// going back to it brings that config and its users back unasked. Held to what activate asks.
		if res, done, err := s.revertPreview(ctx, env, b, args); done || err != nil {
			return res, err
		}
	}
	out, errOut, err := s.o.Exec(ctx, s.o.FWUpdate, verb)
	if err != nil {
		return nil, fmt.Errorf("fw-update %s: %s", verb, failReason(err, errOut))
	}
	s.refreshStatus(ctx)
	s.refreshAlerts(ctx, env)
	return map[string]any{"result": verb + " asked for", "output": strings.TrimSpace(string(out))}, nil
}

// revertPreview is revert's check for an unconfirmed version: what going back to the version before would
// restore and lose. done is true when the answer is the preview itself; an error refuses the revert.
func (s *Subsystem) revertPreview(ctx context.Context, env *recon.ActionEnv, b *box.Status, args map[string]any) (map[string]any, bool, error) {
	if b.Trial == nil || b.Trial.From == "" {
		return nil, false, refused("E-UPDATE-STATE", "the version this one replaced is not known, so what a revert would restore can't be listed: choose a version with be activate")
	}
	var prev *bootenv.BE
	for i := range b.Environments {
		if b.Environments[i].Name == b.Trial.From {
			prev = &b.Environments[i]
		}
	}
	if prev == nil {
		return nil, false, refused("E-UPDATE-STATE", "%s, the version before, is not on the box, so a revert can't go back to it: choose a version with be activate", b.Trial.From)
	}
	var commits []recon.CommitInfo
	capped := ""
	if env != nil && env.CommitsSince != nil && prev.HasConfig {
		var err error
		if commits, err = env.CommitsSince(prev.ConfigRevision); err != nil {
			if !errors.Is(err, recon.ErrViewTooBig) {
				return nil, false, err
			}
			capped = err.Error()
		}
	}
	now := 0
	if env != nil && env.Revision != nil {
		now = env.Revision()
	}
	p := previewOf(*prev, now, commits)
	p.Capped = capped
	preview, _ := args["preview"].(bool)
	if preview {
		return map[string]any{"preview": p.Lines(), "commits": len(p.Commits), "needs-ack": len(p.Restored) > 0 || capped != ""}, true, nil
	}
	acks, err := ackList(args["ack"])
	if err != nil {
		return nil, false, err
	}
	if (len(p.Restored) > 0 || capped != "") && !slices.Contains(acks, ackAuth) {
		why := strings.Join(p.Restored, "; ")
		if capped != "" {
			why = capped + ", so what would come back cannot be listed"
		}
		return nil, false, refused("E-UPDATE-AUTH", "going back to %s would restore access as it was at revision %d. %s. Say ack=auth to go ahead, or preview=yes for the whole list", prev.Name, prev.ConfigRevision, why)
	}
	return nil, false, nil
}

// retry arms a version that failed its trial again, through the same countdown an install has.
func (s *Subsystem) retry(ctx context.Context, env *recon.ActionEnv, be string, acks []string, by string) (map[string]any, error) {
	s.refreshStatus(ctx)
	b := s.fwState()
	if b == nil {
		return nil, errors.New("fw-update can't be read, so which version failed is not known")
	}
	if be == "" {
		var newest *time.Time
		for i := range b.Environments {
			e := b.Environments[i]
			if e.State == "failed" && !e.Running && (newest == nil || e.Installed.After(*newest)) {
				be, newest = e.Name, &e.Installed
			}
		}
		if be == "" {
			return nil, &stateError{"E-UPDATE-STATE", "no version has failed its trial: nothing to retry"}
		}
	}
	if !beName.MatchString(be) {
		return nil, badArg("be", "E-UPDATE-9", "be %q: must be a boot environment's name, such as fw-1.1.0", be)
	}
	var found *string
	for _, e := range b.Environments {
		if e.Name == be {
			v := e.Version
			found = &v
			if e.State != "failed" {
				return nil, &stateError{"E-UPDATE-STATE", fmt.Sprintf("%s is %s, not a version that failed its trial", be, orWord(e.State, "untried"))}
			}
		}
	}
	if found == nil {
		return nil, badArg("be", "E-UPDATE-10", "no boot environment %s", be)
	}
	id := newID()
	if err := s.transition(EvRetry, func(in *installState) {
		*in = installState{ID: id, BE: be, Version: *found, By: by, How: "retry", Retry: true, Acks: acks, Started: s.o.Now(), From: b.Version, Stage: "preparing", File: be}
	}); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.flow.Missed = ""
	s.saveFlow()
	s.mu.Unlock()
	s.startJob(id, func(jctx context.Context) { s.runArm(jctx, env, id) })
	return s.startedReply(), nil
}

// backupBefore pushes a backup to the targets backup-before names, or to every enabled target when
// it names none. A target that is disabled is skipped. A failure stops the update (A-1406).
func (s *Subsystem) backupBefore(ctx context.Context, env *recon.ActionEnv, st Settings) error {
	if env == nil || env.RunAction == nil || env.Running == nil {
		return nil
	}
	rows := env.Running().Rows(system.BackupTargetPath)
	// backup-before holds the targets' row ids, which is what a reference stores; a target's name is
	// read as well, for a setting written before it was a reference.
	type target struct {
		id, name string
		on       bool
	}
	byKey := map[string]target{}
	enabled := 0
	for _, r := range rows {
		t := target{id: r.ID, name: r.Get("name").Str(), on: r.Get("push").Bool()}
		byKey[t.name] = t
		byKey[t.id] = t
		if t.on {
			enabled++
		}
	}
	if len(st.BackupBefore) == 0 {
		if enabled == 0 {
			s.o.Log.Info("update: no backup target is enabled, so nothing was pushed before the update")
			return nil
		}
		if _, err := env.RunAction(ctx, system.BackupPath, "", "run-now", nil); err != nil {
			return fmt.Errorf("the backup before the update failed: %w", err)
		}
		return nil
	}
	for _, key := range st.BackupBefore {
		t, ok := byKey[key]
		switch {
		case !ok:
			return fmt.Errorf("backup-before names %s, which isn't a backup target", key)
		case !t.on:
			s.o.Log.Info("update: a backup target is disabled, so it is skipped", "target", t.name)
			continue
		}
		if _, err := env.RunAction(ctx, system.BackupTargetPath, t.id, "run-now", nil); err != nil {
			return fmt.Errorf("the backup before the update to %s failed: %w", t.name, err)
		}
	}
	return nil
}

// recover reconciles flow.json with what fw-update says, at the start of the core. Whatever was
// running when the core stopped is not running now: it is reported, never forgotten and never
// carried on late.
func (s *Subsystem) recoverFlow(ctx context.Context, env *recon.ActionEnv) {
	s.refreshStatus(ctx)
	b := s.fwState()
	now := s.o.Now()
	s.mu.Lock()
	s.loadFlow()
	in := s.flow.Install
	s.recoverDeferred = false
	if b == nil && in != nil && in.State != StFailed {
		// A status that can't be read is not an answer: the box may be running the trial, or fw-update may
		// still be armed. The state and the commit hold stay as they are, the status read's own alarm says
		// why, and this runs again at the first good read.
		s.recoverDeferred = true
		s.mu.Unlock()
		s.o.Log.Warn("update: the flow is kept as it was until fw-update's status can be read", "state", in.State)
		s.refreshAlerts(ctx, env)
		return
	}
	s.mu.Unlock()
	switch {
	case in == nil:
		if b != nil && b.Prepared != nil && b.State == "prepared" {
			// Prepared by hand with fw-update: adopted, so install and cancel work on it.
			s.mu.Lock()
			s.flow.Install = &installState{ID: newID(), State: StPrepared, Version: b.Prepared.Version, BE: b.Prepared.BE, By: b.Prepared.By, How: b.Prepared.How,
				Started: now, From: b.Version, Stage: "prepared"}
			s.saveFlow()
			s.mu.Unlock()
		}
	case in.State == StRebooting:
		// The reboot happened (this is the next boot) or it did not. fw-update knows.
		if b != nil && (b.State == "armed" || b.State == "idle") {
			s.failRecovered(ctx, in, "the reboot was asked for and did not happen")
			return
		}
		s.mu.Lock()
		s.flow.Install = nil
		s.saveFlow()
		s.mu.Unlock()
	case in.State == StScheduled && !now.Before(in.At):
		s.cancelRecovered(ctx, in, "scheduled for "+in.At.UTC().Format(time.RFC3339)+", and the core was not running then: not started late")
		s.mu.Lock()
		s.flow.Missed = fmt.Sprintf("the update to %s scheduled for %s was not started: the core was not running then", orWord(in.Version, "a new version"), in.At.UTC().Format(time.RFC3339))
		s.saveFlow()
		s.mu.Unlock()
	case in.State == StScheduled || in.State == StPrepared:
		if b != nil && b.Prepared == nil && b.State != "armed" {
			s.failRecovered(ctx, in, "what was prepared is gone")
		}
	case in.State == StFailed:
	case in.State == StArmed && b != nil && (b.State == "on-trial" || b.State == "committed" || b.State == "reverted"):
		// Reset in the countdown with BootNext already set: the box booted the trial. It is the trial's
		// to report, and a cancel here would be refused and recorded as something that did not happen
		// Dropped as it is for a reboot that was asked for and happened.
		s.mu.Lock()
		s.flow.Install = nil
		s.saveFlow()
		s.mu.Unlock()
	default: // preflight, preparing, armed (counting down)
		s.cancelRecovered(ctx, in, "the core restarted while the update was "+in.State+"; nothing was carried on")
	}
	s.refreshStatus(ctx)
	s.refreshAlerts(ctx, env)
}

// recoverAgain reconciles a start that could not read the status, once it can.
func (s *Subsystem) recoverAgain(ctx context.Context, env *recon.ActionEnv) {
	s.mu.Lock()
	again := s.recoverDeferred
	s.mu.Unlock()
	if again {
		s.recoverFlow(ctx, env)
	}
}

func (s *Subsystem) failRecovered(ctx context.Context, in *installState, why string) {
	s.fail(in.ID, in.State, why, nil)
}

// dropActivationKeepAuth removes an activation's keep-auth file when the activation ends without its trial:
// it would be applied by that version if it is ever booted from the menu. It acts as the system.
func (s *Subsystem) dropActivationKeepAuth() {
	s.mu.Lock()
	pe := s.o.PairEnv
	s.mu.Unlock()
	if pe == nil {
		return
	}
	if env := pe(); env != nil && env.DropKeepAuth != nil {
		env.DropKeepAuth()
	}
}

func (s *Subsystem) cancelRecovered(ctx context.Context, in *installState, why string) {
	if in.Activate {
		s.dropActivationKeepAuth()
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	_, _, cerr := s.o.Exec(cctx, s.o.FWUpdate, "cancel")
	cancel()
	if cerr != nil {
		s.o.Log.Warn("update: fw-update cancel at start", "error", cerr)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !in.Check {
		s.addHistoryLocked(histItem{ID: in.ID, Time: in.Started, Ended: s.o.Now(), From: in.From, To: in.Version, By: in.By, How: in.How, Source: in.File,
			Result: "cancelled", Reason: why, Stage: in.State})
	}
	s.flow.Install = nil
	s.saveFlow()
}

// ackPair is the acknowledgement of an install on one box of a pair, and ByHAPeer who update-pair acts as.
const (
	ackPair = "pair"
	// ByPair is the name update-pair installs as; it passes the acknowledgement itself.
	ByPair = "update-pair"
)

// pairGuard refuses an install on a box that is one of a pair and can reach its peer, unless it says
// ack=pair or is update-pair. A check=yes changes nothing and passes.
func (s *Subsystem) pairGuard(a InstallArgs) error {
	if s.o.Pair == nil || a.Check || slices.Contains(a.Acks, ackPair) || a.By == ByPair {
		return nil
	}
	if in, reach := s.o.Pair(); in && reach {
		return refused("W-UPDATE-PAIR", "this box is one of a pair and its peer answers: update-pair updates the standby first, fails over to it and updates this box last. Say ack=pair to install on this box alone")
	}
	return nil
}
