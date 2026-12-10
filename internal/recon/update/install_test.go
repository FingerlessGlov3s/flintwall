package update

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/sign"
	"flintwall.org/flintwall/internal/update/trial"
)

// sim stands in for the install half of fw-update: what is prepared, armed and on trial, and what it
// was asked. The real flags are cmd/fw-update's tests; what is tested here is what the core asks of
// it, and in what order, and what the core does with the answers.
type sim struct {
	mu       sync.Mutex
	prepared *box.Prepared
	armed    bool
	onTrial  bool
	// unconfirmed: the new version is the default with no trial behind it, replacing fw-0.9.0.
	unconfirmed bool
	cancelled   int
	rebooted    int
	kept        int
	reverted    int
	// failInstall makes install refuse with this message and these preflight rows.
	failInstall string
	failRows    []trial.PreflightRow
	// failCheck makes only an install with -check refuse, and failReboot makes the reboot refuse.
	failCheck, failReboot string
	// progress is what the real fw-update logs on stderr, with the same "fw-update: " prefix, before
	// the error it ends with (OS test 47: "preparing 1.1.0 in ..." was taken for the error).
	progress []string
	failArm  string
	block    chan struct{} // install waits for it, or for its context
	envs     []bootenv.BE
	order    []string // the verbs in the order they came
}

func (s *sim) saw(verb string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, v := range s.order {
		if v == verb {
			n++
		}
	}
	return n
}

func goodRows() []trial.PreflightRow {
	return []trial.PreflightRow{{Name: "arch", Status: "pass", Value: "x86_64", Threshold: "x86_64"},
		{Name: "version", Status: "pass", Value: "1.0.0 to 1.1.0", Threshold: "a newer version"}}
}

func (s *sim) install(e *env) {
	e.fw.ext = func(ctx context.Context, a []string) ([]byte, []byte, error, bool) {
		verb := a[0]
		s.mu.Lock()
		switch verb {
		case "install", "arm", "retry", "cancel", "reboot", "keep", "revert":
			s.order = append(s.order, verb)
		}
		s.mu.Unlock()
		switch verb {
		case "install":
			if s.block != nil {
				select {
				case <-s.block:
				case <-ctx.Done():
					return nil, []byte("killed"), errors.New("signal: killed"), true
				}
			}
			if s.failInstall != "" {
				rows, _ := json.Marshal(s.failRows)
				var log string
				for _, p := range s.progress {
					log += "fw-update: " + p + "\n"
				}
				return nil, []byte(log + "fw-update: " + s.failInstall + "\n" + string(rows) + "\n"), errors.New("exit status 3"), true
			}
			check := slices.Contains(a, "-check")
			if check && s.failCheck != "" {
				return nil, []byte("fw-update: " + s.failCheck + "\n"), errors.New("exit status 3"), true
			}
			if !check {
				by := ""
				for i, x := range a {
					if x == "-by" {
						by = a[i+1]
					}
				}
				s.mu.Lock()
				s.prepared = &box.Prepared{BE: "fw-1.1.0", Version: "1.1.0", By: by, How: "file"}
				s.mu.Unlock()
			}
			b, _ := json.Marshal(goodRows())
			return b, nil, nil, true
		case "arm", "retry":
			// arm has no -ack flag (the lab found the core passing one); retry has.
			if verb == "arm" && slices.Contains(a, "-ack") {
				return nil, []byte("fw-update: flag provided but not defined: -ack\n"), errors.New("exit status 1"), true
			}
			if s.failArm != "" {
				return nil, []byte("fw-update: " + s.failArm + "\n"), errors.New("exit status 1"), true
			}
			s.mu.Lock()
			s.armed = true
			s.mu.Unlock()
			if verb == "retry" {
				return []byte("fw-1.1.0 failed its trial: the core did not answer\n"), nil, nil, true
			}
			return nil, nil, nil, true
		case "cancel":
			s.mu.Lock()
			s.prepared, s.armed = nil, false
			s.cancelled++
			s.mu.Unlock()
			return nil, nil, nil, true
		case "reboot":
			if s.failReboot != "" {
				return nil, []byte("fw-update: " + s.failReboot + "\n"), errors.New("exit status 1"), true
			}
			s.mu.Lock()
			s.rebooted++
			s.mu.Unlock()
			return nil, nil, nil, true
		case "keep":
			s.mu.Lock()
			s.kept++
			s.mu.Unlock()
			return nil, nil, nil, true
		case "revert":
			s.mu.Lock()
			s.reverted++
			s.mu.Unlock()
			return nil, nil, nil, true
		}
		return nil, nil, nil, false
	}
	e.fw.extra = func(st *box.Status) {
		s.mu.Lock()
		defer s.mu.Unlock()
		st.Environments = s.envs
		switch {
		case s.unconfirmed:
			st.State = "unconfirmed"
			st.Trial = &trial.Record{ToVersion: "1.1.0", FromVersion: "0.9.0", From: "fw-0.9.0"}
		case s.onTrial:
			st.State = "on-trial"
			st.Trial = &trial.Record{ToVersion: "1.1.0", FromVersion: "1.0.0"}
		case s.armed:
			st.State = "armed"
			st.Prepared = s.prepared
		case s.prepared != nil:
			st.State = "prepared"
			st.Prepared = s.prepared
		}
	}
}

// stage puts a release file in staging; the simulated fw-update never reads it, but the core checks it
// is a regular file there.
func (e *env) stage(name string) {
	e.t.Helper()
	if err := os.WriteFile(filepath.Join(e.sub.o.Staging, name), []byte("x"), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

// wait lets the background work of the install end.
func (e *env) wait() {
	e.t.Helper()
	e.sub.mu.Lock()
	j := e.sub.job
	e.sub.mu.Unlock()
	if j == nil {
		return
	}
	select {
	case <-j.done:
	case <-time.After(10 * time.Second):
		e.t.Fatal("the install's work did not end")
	}
}

func (e *env) action(name string, args map[string]any) (map[string]any, error) {
	ae := e.ae()
	ae.User = "alice"
	return e.sub.Action(recon.WithActionEnv(context.Background(), ae), system.UpdatePath, name, nil, "", args)
}

func (e *env) state() string {
	e.sub.mu.Lock()
	defer e.sub.mu.Unlock()
	if e.sub.flow.Install == nil {
		return StIdle
	}
	return e.sub.flow.Install.State
}

func (e *env) status() map[string]any {
	e.t.Helper()
	st, err := e.sub.Status(context.Background(), mustRow(e.t, e))
	if err != nil {
		e.t.Fatal(err)
	}
	return st
}

// commitOne makes a small commit and returns its report, for the hold and the trial's warning.
func (e *env) commitOne(dry bool, ack ...string) *commit.Report {
	e.t.Helper()
	e.commits++
	c := e.box.Candidate(e.act)
	if !e.box.Set(e.act, c, system.UpdatePath, "", testbox.F{"keep-versions": testbox.Num(1 + e.commits%9)}) {
		e.t.Fatal("set refused")
	}
	return e.box.Commit(e.act, c, func(r *commit.Request) { r.DryRun = dry; r.Acknowledge = ack })
}

// actionCode is the code of the problem an engine action error carries.
func actionCode(err error) string {
	var ce *commit.Error
	if errors.As(err, &ce) && len(ce.Problems) > 0 {
		return ce.Problems[0].Code
	}
	return ""
}

func problemCodes(r *commit.Report) []string {
	var out []string
	for _, p := range r.Problems {
		out = append(out, p.Code)
	}
	return out
}

func installEnv(t *testing.T) (*env, *sim) {
	k, _ := sign.Generate()
	e := newEnv(t, k, "")
	s := &sim{}
	s.install(e)
	e.stage("flintwall-1.1.0-x86_64.fwi")
	// reboot-delay 30s is the default; tests that want another set it.
	return e, s
}

// ----- the table -----

// The state machine, every state against every event, from an independent statement of the design:
// which states each event may start from, and where it goes. A refusal is E-UPDATE-BUSY for a new
// install against one in progress, and E-UPDATE-STATE for an event that makes no sense.
func TestTransitionTable(t *testing.T) {
	states := []string{StIdle, StFailed, StDownloading, StWaitingRoute, StPreflight, StPreparing, StPrepared, StScheduled, StArmed, StRebooting}
	events := []Event{EvInstall, EvInstallCheck, EvInstallPrepare, EvInstallAt, EvInstallArm, EvRetry, EvDone, EvFail, EvAtReached, EvArmed, EvRebootNow, EvCancel, EvBooted, EvInstallVersion, EvWaitRoute, EvRouteBack, EvDownloaded, EvDownloadedCheck}
	type want struct{ to, code string }
	W := func(to string) want { return want{to: to} }
	E := func(code string) want { return want{code: code} }
	idleLike := func(s string) bool { return s == StIdle || s == StFailed }
	expect := func(s string, ev Event) want {
		switch ev {
		case EvInstallVersion:
			if idleLike(s) {
				return W(StDownloading)
			}
			return E("E-UPDATE-BUSY")
		case EvWaitRoute:
			if s == StDownloading {
				return W(StWaitingRoute)
			}
			return E("E-UPDATE-STATE")
		case EvRouteBack:
			if s == StWaitingRoute {
				return W(StDownloading)
			}
			return E("E-UPDATE-STATE")
		case EvDownloaded:
			if s == StDownloading {
				return W(StPreparing)
			}
			return E("E-UPDATE-STATE")
		case EvDownloadedCheck:
			if s == StDownloading {
				return W(StPreflight)
			}
			return E("E-UPDATE-STATE")
		case EvInstall, EvInstallPrepare, EvInstallAt, EvRetry:
			if idleLike(s) {
				return W(StPreparing)
			}
			return E("E-UPDATE-BUSY")
		case EvInstallCheck:
			if idleLike(s) {
				return W(StPreflight)
			}
			return E("E-UPDATE-BUSY")
		case EvInstallArm:
			switch {
			case s == StPrepared || s == StScheduled:
				return W(StPreparing)
			case idleLike(s):
				return E("E-UPDATE-STATE")
			}
			return E("E-UPDATE-BUSY")
		case EvDone:
			switch s {
			case StPreflight:
				return W(StIdle)
			case StPreparing:
				return W(StPreparing) // neither prepare nor at: on to arming
			}
			return E("E-UPDATE-STATE")
		case EvAtReached:
			if s == StScheduled {
				return W(StPreparing)
			}
			return E("E-UPDATE-STATE")
		case EvArmed:
			if s == StPreparing {
				return W(StArmed)
			}
			return E("E-UPDATE-STATE")
		case EvRebootNow:
			if s == StArmed {
				return W(StRebooting)
			}
			return E("E-UPDATE-STATE")
		case EvFail:
			if !idleLike(s) {
				return W(StFailed)
			}
			return E("E-UPDATE-STATE")
		case EvCancel:
			if s == StRebooting || idleLike(s) {
				return E("E-UPDATE-STATE")
			}
			return W(StIdle)
		case EvBooted:
			return W(StIdle)
		}
		t.Fatalf("event %s is not in the table", ev)
		return want{}
	}
	n := 0
	for _, s := range states {
		for _, ev := range events {
			w := expect(s, ev)
			to, err := Transition(s, ev, false, false)
			n++
			switch {
			case w.code != "" && (err == nil || !strings.HasPrefix(err.Error(), w.code)):
				t.Errorf("%s + %s: want %s, got %q %v", s, ev, w.code, to, err)
			case w.code == "" && (err != nil || to != w.to):
				t.Errorf("%s + %s: want %s, got %q %v", s, ev, w.to, to, err)
			}
		}
	}
	if n != len(states)*len(events) {
		t.Fatal("the table is incomplete")
	}
	// done after preparing goes where the install asked.
	if to, _ := Transition(StPreparing, EvDone, false, true); to != StPrepared {
		t.Errorf("prepare=yes ends in %s", to)
	}
	if to, _ := Transition(StPreparing, EvDone, true, false); to != StScheduled {
		t.Errorf("at= ends in %s", to)
	}
	// A cancel once the reboot is asked for says so, and does not say there is nothing to cancel.
	if _, err := Transition(StRebooting, EvCancel, false, false); err == nil || !strings.Contains(err.Error(), "reboot has started") {
		t.Errorf("cancel while rebooting: %v", err)
	}
	// The busy refusal names the state.
	if _, err := Transition(StArmed, EvInstall, false, false); err == nil || !strings.Contains(err.Error(), "armed") {
		t.Errorf("busy does not name the state: %v", err)
	}
}

// ----- install, end to end -----

// T-UPD-10: a staged file goes through preparation, arming and the countdown to the reboot, in that order and
// no sooner. Before the arm commits go through; from the arm to the reboot they are refused
// (E-UPDATE-BUSY) except a dry run; a message goes to every session; and the reboot comes at
// reboot-delay, not before.
func TestInstallCountsDownThenReboots(t *testing.T) {
	e, s := installEnv(t)
	// Control: with nothing going on a commit is accepted.
	if r := e.commitOne(false); r.Status != commit.StatusApplied {
		t.Fatalf("a commit before the install: %s %v", r.Status, problemCodes(r))
	}
	res, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "ack": []any{"no-watchdog"}})
	if err != nil {
		t.Fatal(err)
	}
	if res["state"] == "" {
		t.Errorf("no state in the answer: %v", res)
	}
	e.wait()
	if got := e.state(); got != StArmed {
		t.Fatalf("state %s, want armed", got)
	}
	if s.saw("install") != 1 || s.saw("arm") != 1 || s.saw("reboot") != 0 {
		t.Errorf("order %v", s.order)
	}
	// The order: install before arm.
	if i, a := slices.Index(s.order, "install"), slices.Index(s.order, "arm"); i > a {
		t.Errorf("arm before install: %v", s.order)
	}
	e.mu.Lock()
	if len(e.notes) != 1 || !strings.Contains(e.notes[0], "reboot") || !strings.Contains(e.notes[0], "1.1.0") {
		t.Errorf("the message to every session: %q", e.notes)
	}
	e.mu.Unlock()
	if r := e.status()["reboot-at"]; r == "" {
		t.Error("status has no reboot-at during the countdown")
	}
	// The hold: a commit is refused with E-UPDATE-BUSY, a dry run is not.
	if r := e.commitOne(false); r.Status == commit.StatusApplied || !slices.Contains(problemCodes(r), "E-UPDATE-BUSY") {
		t.Errorf("a commit in the hold: %s %v", r.Status, problemCodes(r))
	}
	if r := e.commitOne(true); slices.Contains(problemCodes(r), "E-UPDATE-BUSY") {
		t.Errorf("a dry run was held: %v", problemCodes(r))
	}
	// Not before the delay.
	e.advance(29 * time.Second)
	e.tick()
	e.wait()
	if s.saw("reboot") != 0 {
		t.Fatal("rebooted before reboot-delay")
	}
	e.advance(2 * time.Second)
	e.tick()
	e.wait()
	if s.saw("reboot") != 1 || e.state() != StRebooting {
		t.Fatalf("reboots %d, state %s", s.saw("reboot"), e.state())
	}
	// Still held until the box goes down.
	if r := e.commitOne(false); !slices.Contains(problemCodes(r), "E-UPDATE-BUSY") {
		t.Errorf("a commit after the reboot was asked for: %v", problemCodes(r))
	}
	// The settings reach fw-update as flags.
	if got := e.fw.called("arm")[0]; slices.Contains(got, "-ack") {
		t.Errorf("arm was given -ack: %v", got)
	}
	args := e.fw.called("install")[0]
	for _, want := range []string{"-prepare", "-by", "alice", "-source", "flintwall-1.1.0-x86_64.fwi", "-strictness", "full", "-watchdog", "2m0s"} {
		if !slices.Contains(args, want) {
			t.Errorf("install was not given %s: %v", want, args)
		}
	}
	if slices.Contains(args, "-check") {
		t.Errorf("install -check without check=yes: %v", args)
	}
}

// reboot-delay=0 reboots at once, with no message.
func TestInstallWithNoDelayRebootsAtOnce(t *testing.T) {
	e, s := installEnv(t)
	e.set(testbox.F{"reboot-delay": "0"})
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi"}); err != nil {
		t.Fatal(err)
	}
	e.wait()
	if s.saw("reboot") != 1 {
		t.Fatalf("no reboot: %v", s.order)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.notes) != 0 {
		t.Errorf("a message for a reboot with no delay: %q", e.notes)
	}
}

// cancel in the countdown: nothing reboots, the hold goes, the message is taken down, and the attempt
// is in the history as cancelled. The control is the same install left alone, which reboots.
func TestCancelInTheCountdown(t *testing.T) {
	e, s := installEnv(t)
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi"}); err != nil {
		t.Fatal(err)
	}
	e.wait()
	if e.state() != StArmed {
		t.Fatalf("state %s", e.state())
	}
	if _, err := e.action("cancel", nil); err != nil {
		t.Fatal(err)
	}
	if s.cancelled != 1 || e.state() != StIdle {
		t.Errorf("cancelled %d, state %s", s.cancelled, e.state())
	}
	e.advance(time.Hour)
	e.tick()
	e.wait()
	if s.saw("reboot") != 0 {
		t.Error("rebooted after a cancel")
	}
	if r := e.commitOne(false); r.Status != commit.StatusApplied {
		t.Errorf("the hold stayed after the cancel: %v", problemCodes(r))
	}
	e.mu.Lock()
	if len(e.ended) != 1 {
		t.Errorf("the message was not taken down: %q", e.ended)
	}
	e.mu.Unlock()
	h, _ := e.sub.View(context.Background(), system.UpdateHistoryPath, nil)
	if len(h) != 1 || h[0]["result"] != "cancelled" || h[0]["to"] != "1.1.0" || h[0]["by"] != "alice" || h[0]["source"] != "flintwall-1.1.0-x86_64.fwi" {
		t.Errorf("history %v", h)
	}
	// A second cancel has nothing to cancel.
	if _, err := e.action("cancel", nil); err == nil || !strings.Contains(err.Error(), "E-UPDATE-STATE") {
		t.Errorf("cancel with nothing: %v", err)
	}
}

// check=yes does everything up to the arming and keeps the report, and arms nothing.
func TestInstallCheckKeepsOnlyTheReport(t *testing.T) {
	e, s := installEnv(t)
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "check": true}); err != nil {
		t.Fatal(err)
	}
	e.wait()
	if s.saw("arm") != 0 || s.prepared != nil || e.state() != StIdle {
		t.Errorf("check=yes left something: order %v prepared %v state %s", s.order, s.prepared, e.state())
	}
	if !slices.Contains(e.fw.called("install")[0], "-check") {
		t.Errorf("install was not told -check: %v", e.fw.called("install")[0])
	}
	e.sub.mu.Lock()
	left := e.sub.flow.Install
	e.sub.mu.Unlock()
	if left != nil {
		t.Errorf("check=yes left an install behind: %+v", left)
	}
	pf, _ := e.status()["preflight"].([]string)
	if len(pf) < 3 || !strings.Contains(pf[0], "passed") || !strings.Contains(pf[0], "check of") {
		t.Errorf("preflight %q", pf)
	}
	// Nothing in the history for a check, and no hold.
	if h, _ := e.sub.View(context.Background(), system.UpdateHistoryPath, nil); len(h) != 0 {
		t.Errorf("a check is in the history: %v", h)
	}
	// A refused check is a report too, and leaves the machine in failed, which the next install may leave.
	s.failInstall, s.failRows = "the update can't go ahead: E-UPDATE-FLOOR", []trial.PreflightRow{{Name: "floor", Status: "fail", Value: "0.9.0", Threshold: "1.0.0", Code: "E-UPDATE-FLOOR"}}
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "check": true}); err != nil {
		t.Fatal(err)
	}
	e.wait()
	pf, _ = e.status()["preflight"].([]string)
	if len(pf) < 2 || !strings.Contains(pf[0], "refused") || !strings.Contains(strings.Join(pf, "\n"), "E-UPDATE-FLOOR") {
		t.Errorf("a refused check's report: %q", pf)
	}
	s.failInstall = ""
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "check": true}); err != nil {
		t.Errorf("a failed check blocked the next: %v", err)
	}
	e.wait()
}

// A preflight refusal is a failed install: the reason and the rows are in the status and the
// history, fw-update cancel runs so nothing is left, nothing is armed or held, and the next install is
// allowed. The control is the same file passing.
func TestPreflightRefusalIsAFailureInTheHistory(t *testing.T) {
	e, s := installEnv(t)
	s.failInstall = "the update can't go ahead: E-UPDATE-FLOOR version: 0.9.0 (needs 1.0.0)"
	s.failRows = []trial.PreflightRow{{Name: "floor", Status: "fail", Value: "0.9.0", Threshold: "1.0.0", Code: "E-UPDATE-FLOOR"}}
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi"}); err != nil {
		t.Fatal(err)
	}
	e.wait()
	if s.saw("arm") != 0 || s.cancelled != 1 {
		t.Errorf("order %v, cancelled %d", s.order, s.cancelled)
	}
	st := e.status()["state"].(string)
	if !strings.HasPrefix(st, "failed: ") || !strings.Contains(st, "E-UPDATE-FLOOR") {
		t.Errorf("state %q", st)
	}
	h, _ := e.sub.View(context.Background(), system.UpdateHistoryPath, nil)
	if len(h) != 1 || h[0]["result"] != "failed" || !strings.Contains(h[0]["reason"].(string), "E-UPDATE-FLOOR") || h[0]["stage-reached"] != "preparing" {
		t.Fatalf("history %v", h)
	}
	if pf, _ := h[0]["preflight"].([]string); len(pf) != 1 || !strings.Contains(pf[0], "floor") {
		t.Errorf("the preflight rows in the history: %v", h[0]["preflight"])
	}
	if r := e.commitOne(false); r.Status != commit.StatusApplied {
		t.Errorf("a commit after a failed install: %v", problemCodes(r))
	}
	// Control: the honest file goes through to the arm.
	s.failInstall = ""
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi"}); err != nil {
		t.Fatalf("the next install after a failure: %v", err)
	}
	e.wait()
	if e.state() != StArmed {
		t.Errorf("state %s", e.state())
	}
}

// fw-update logs its progress on stderr ("preparing 1.1.0 in ...", a key-chain warning) before the
// error it stops with, all with the same prefix. The install's reason is the error, not the first of
// those lines: OS test 47 on the final image showed only "preparing 1.1.0 in zroot/ROOT/fw-1.1.0" for
// the peer's failed install, and the error itself was nowhere in the box's status or history. The
// control is the same refusal with no progress logged.
func TestFailedInstallSaysItsErrorNotItsProgress(t *testing.T) {
	const why = "E-UPDATE-MIGRATION: the config can't be read"
	for _, progress := range [][]string{nil, {"warning: the key chain this box keeps stopped: expired", "preparing 1.1.0 in zroot/ROOT/fw-1.1.0"}} {
		e, s := installEnv(t)
		s.failInstall, s.progress = why, progress
		if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi"}); err != nil {
			t.Fatal(err)
		}
		e.wait()
		h, _ := e.sub.View(context.Background(), system.UpdateHistoryPath, nil)
		if len(h) != 1 || h[0]["reason"] != why {
			t.Errorf("with %d progress lines: history %v", len(progress), h)
		}
		if st := e.status()["state"].(string); !strings.Contains(st, why) || strings.Contains(st, "preparing 1.1.0") {
			t.Errorf("with %d progress lines: state %q", len(progress), st)
		}
	}
}

// failReason reads what fw-update printed: the error is its last "fw-update: " line, with any lines
// of a multi-line error after it, and before the preflight rows. Output with no such line (a crash, or
// another program) gives its first line, and no output gives the exit status.
func TestFailReason(t *testing.T) {
	exit := errors.New("exit status 1")
	for _, c := range []struct{ errOut, want string }{
		{"fw-update: the error\n", "the error"},
		{"fw-update: preparing 1.1.0 in zroot/ROOT/fw-1.1.0\nfw-update: the error\n[{\"name\":\"x\"}]\n", "the error"},
		{"fw-update: warning: a warning\nfw-update: E-UPDATE-MIGRATION: line one\nline two\n", "E-UPDATE-MIGRATION: line one; line two"},
		{"panic: boom\n\ngoroutine 1 [running]:\n", "panic: boom"},
		{"", "exit status 1"},
		{"[{\"name\":\"x\"}]\n", "exit status 1"},
		{"fw-update: the error\nnull\n", "the error"},
	} {
		if got := failReason(exit, []byte(c.errOut)); got != c.want {
			t.Errorf("failReason(%q) = %q, want %q", c.errOut, got, c.want)
		}
	}
}

// An arm that fails (the config would not migrate on the clone made again, say) fails the install,
// lifts the hold, and discards what was prepared.
func TestArmFailureLiftsTheHold(t *testing.T) {
	e, s := installEnv(t)
	s.failArm = "E-UPDATE-MIGRATION: on the config as it is now, so nothing is armed"
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi"}); err != nil {
		t.Fatal(err)
	}
	e.wait()
	if e.state() != StFailed || s.cancelled != 1 {
		t.Fatalf("state %s, cancelled %d", e.state(), s.cancelled)
	}
	if e.sub.Hold() != "" {
		t.Error("the hold stayed after a failed arm")
	}
	h, _ := e.sub.View(context.Background(), system.UpdateHistoryPath, nil)
	if len(h) != 1 || h[0]["stage-reached"] != "arming" || !strings.Contains(h[0]["reason"].(string), "MIGRATION") {
		t.Errorf("history %v", h)
	}
}

// prepare=yes stops at prepared; a second install with a file is busy; install with no file arms it;
// cancel from prepared discards it.
func TestPrepareThenInstallThenCancel(t *testing.T) {
	e, s := installEnv(t)
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "prepare": true}); err != nil {
		t.Fatal(err)
	}
	e.wait()
	if e.state() != StPrepared || s.saw("arm") != 0 {
		t.Fatalf("state %s order %v", e.state(), s.order)
	}
	// Prepared is not armed: commits still go.
	if r := e.commitOne(false); r.Status != commit.StatusApplied {
		t.Errorf("a commit while prepared: %v", problemCodes(r))
	}
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi"}); err == nil || !IsBusy(err) || !strings.Contains(err.Error(), "prepared") {
		t.Errorf("install while prepared: %v", err)
	}
	if _, err := e.action("install", nil); err != nil {
		t.Fatalf("install of the prepared: %v", err)
	}
	e.wait()
	if e.state() != StArmed || s.saw("arm") != 1 || s.saw("install") != 1 {
		t.Errorf("state %s order %v", e.state(), s.order)
	}
	// Cancel, prepare again and cancel from prepared.
	if _, err := e.action("cancel", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "prepare": true}); err != nil {
		t.Fatal(err)
	}
	e.wait()
	if _, err := e.action("cancel", nil); err != nil || s.prepared != nil || e.state() != StIdle {
		t.Errorf("cancel from prepared: %v state %s prepared %v", err, e.state(), s.prepared)
	}
}

// at= prepares now and arms at the time: scheduled before, armed after, never early. The status
// shows who and when. A schedule that the core missed while down is cancelled with an alarm, never run
// late; the control is a schedule still in the future after a restart, which stays.
func TestScheduledInstall(t *testing.T) {
	e, s := installEnv(t)
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "at": "2h"}); err != nil {
		t.Fatal(err)
	}
	e.wait()
	if e.state() != StScheduled || s.saw("arm") != 0 {
		t.Fatalf("state %s order %v", e.state(), s.order)
	}
	if sc := e.status()["scheduled"].(string); !strings.Contains(sc, "alice") || !strings.Contains(sc, "flintwall-1.1.0") || !strings.Contains(sc, "2026-11-07T03:") {
		t.Errorf("scheduled %q", sc)
	}
	e.advance(119 * time.Minute)
	e.tick()
	e.wait()
	if s.saw("arm") != 0 || e.state() != StScheduled {
		t.Fatal("armed early")
	}
	// A restart with the time still ahead keeps it.
	again := New(Options{FWUpdate: "fw-update", Dir: e.sub.o.Dir, Exec: e.fw.exec, Staging: e.sub.o.Staging, Now: e.sub.o.Now, Notify: e.notify, Rand: func(int64) int64 { return 1 }})
	again.recoverFlow(context.Background(), e.ae())
	if again.flow.Install == nil || again.flow.Install.State != StScheduled {
		t.Fatalf("a restart before the time lost the schedule: %+v", again.flow.Install)
	}
	if s.cancelled != 0 {
		t.Error("the restart cancelled a live schedule")
	}
	e.advance(2 * time.Minute)
	e.tick()
	e.wait()
	if s.saw("arm") != 1 || e.state() != StArmed {
		t.Fatalf("not armed at the time: state %s order %v", e.state(), s.order)
	}

	// Missed: prepared and scheduled, then the core is down past the time.
	e2, s2 := installEnv(t)
	if _, err := e2.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "at": "1h"}); err != nil {
		t.Fatal(err)
	}
	e2.wait()
	e2.advance(3 * time.Hour)
	back := New(Options{FWUpdate: "fw-update", Dir: e2.sub.o.Dir, Exec: e2.fw.exec, Staging: e2.sub.o.Staging, Now: e2.sub.o.Now, Notify: e2.notify, Rand: func(int64) int64 { return 1 }})
	back.recoverFlow(context.Background(), e2.ae())
	if s2.saw("arm") != 0 || s2.cancelled != 1 || back.flow.Install != nil {
		t.Errorf("a missed schedule ran or stayed: order %v cancelled %d install %+v", s2.order, s2.cancelled, back.flow.Install)
	}
	if back.flow.Missed == "" {
		t.Error("no note of the missed schedule")
	}
	found := false
	for _, a := range Judge(AlertInput{Settings: Settings{Channel: "testing"}, Now: e2.sub.o.Now(), Flow: back.flow}) {
		if a.Kind == KindMissed && a.Severity == "warning" {
			found = true
		}
	}
	if !found {
		t.Error("no update-schedule-missed alarm")
	}
}

// A cancel while fw-update is still preparing stops it: the work ends, fw-update cancel runs, nothing
// is armed. The install then ends in idle with a history row.
func TestCancelWhilePreparing(t *testing.T) {
	e, s := installEnv(t)
	s.block = make(chan struct{})
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi"}); err != nil {
		t.Fatal(err)
	}
	if e.state() != StPreparing {
		t.Fatalf("state %s", e.state())
	}
	// A second install is busy while it runs.
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi"}); !IsBusy(err) {
		t.Errorf("install while preparing: %v", err)
	}
	if _, err := e.action("cancel", nil); err != nil {
		t.Fatal(err)
	}
	if s.saw("arm") != 0 || s.cancelled != 1 || e.state() != StIdle {
		t.Errorf("order %v cancelled %d state %s", s.order, s.cancelled, e.state())
	}
}

// The core restarted in the countdown: nothing is carried on, the attempt is cancelled and said so.
func TestRestartDuringTheCountdownCancels(t *testing.T) {
	e, s := installEnv(t)
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi"}); err != nil {
		t.Fatal(err)
	}
	e.wait()
	back := New(Options{FWUpdate: "fw-update", Dir: e.sub.o.Dir, Exec: e.fw.exec, Staging: e.sub.o.Staging, Now: e.sub.o.Now, Notify: e.notify, Rand: func(int64) int64 { return 1 }})
	back.recoverFlow(context.Background(), e.ae())
	if s.cancelled != 1 || back.flow.Install != nil || s.saw("reboot") != 0 {
		t.Errorf("cancelled %d install %+v reboots %d", s.cancelled, back.flow.Install, s.saw("reboot"))
	}
	if len(back.flow.History) != 1 || back.flow.History[0].Result != "cancelled" || !strings.Contains(back.flow.History[0].Reason, "restarted") {
		t.Errorf("history %+v", back.flow.History)
	}
	if back.Hold() != "" {
		t.Error("the hold survived the restart")
	}
	// After the reboot itself: the machine was rebooting, fw-update says on-trial: idle again, no cancel.
	e2, s2 := installEnv(t)
	e2.set(testbox.F{"reboot-delay": "0"})
	if _, err := e2.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi"}); err != nil {
		t.Fatal(err)
	}
	e2.wait()
	if e2.state() != StRebooting {
		t.Fatalf("state %s", e2.state())
	}
	s2.mu.Lock()
	s2.armed, s2.onTrial = false, true
	s2.mu.Unlock()
	next := New(Options{FWUpdate: "fw-update", Dir: e2.sub.o.Dir, Exec: e2.fw.exec, Staging: e2.sub.o.Staging, Now: e2.sub.o.Now, Rand: func(int64) int64 { return 1 }})
	next.recoverFlow(context.Background(), e2.ae())
	if next.flow.Install != nil || s2.cancelled != 0 {
		t.Errorf("after the reboot: install %+v cancelled %d", next.flow.Install, s2.cancelled)
	}
	// If the box never went down (fw-update still says armed), that is a failure, not silence.
	e3, s3 := installEnv(t)
	e3.set(testbox.F{"reboot-delay": "0"})
	e3.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi"})
	e3.wait()
	third := New(Options{FWUpdate: "fw-update", Dir: e3.sub.o.Dir, Exec: e3.fw.exec, Staging: e3.sub.o.Staging, Now: e3.sub.o.Now, Rand: func(int64) int64 { return 1 }})
	third.recoverFlow(context.Background(), e3.ae())
	if third.flow.Install == nil || third.flow.Install.State != StFailed || s3.cancelled != 1 {
		t.Errorf("a reboot that did not happen: %+v cancelled %d", third.flow.Install, s3.cancelled)
	}
}

// A reset in the countdown, with BootNext already set, boots the trial. fw-update says
// on-trial, the flow entry is dropped as it is for a reboot that happened, and the history does not say
// "cancelled" for an update that is on trial. The control is the restart above, where nothing booted.
func TestResetInTheCountdownIsNotACancel(t *testing.T) {
	e, s := installEnv(t)
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi"}); err != nil {
		t.Fatal(err)
	}
	e.wait()
	if e.state() != StArmed {
		t.Fatalf("state %s", e.state())
	}
	s.mu.Lock()
	s.armed, s.onTrial = false, true
	s.mu.Unlock()
	back := New(Options{FWUpdate: "fw-update", Dir: e.sub.o.Dir, Exec: e.fw.exec, Staging: e.sub.o.Staging, Now: e.sub.o.Now, Notify: e.notify, Rand: func(int64) int64 { return 1 }})
	back.recoverFlow(context.Background(), e.ae())
	if s.cancelled != 0 {
		t.Errorf("fw-update cancel was run on a trial: %d", s.cancelled)
	}
	for _, h := range back.flow.History {
		if h.Result == "cancelled" {
			t.Errorf("the history says cancelled for an update that is on trial: %+v", h)
		}
	}
	if back.flow.Install != nil {
		t.Errorf("the flow entry stayed: %+v", back.flow.Install)
	}
}

// Prepared by hand with fw-update is adopted, so install and cancel work on it.
func TestAdoptsWhatWasPreparedByHand(t *testing.T) {
	e, s := installEnv(t)
	s.mu.Lock()
	s.prepared = &box.Prepared{BE: "fw-1.1.0", Version: "1.1.0", By: "root", How: "file"}
	s.mu.Unlock()
	e.sub.recoverFlow(context.Background(), e.ae())
	if e.state() != StPrepared {
		t.Fatalf("state %s", e.state())
	}
	if _, err := e.action("install", nil); err != nil {
		t.Fatal(err)
	}
	e.wait()
	if e.state() != StArmed {
		t.Errorf("state %s", e.state())
	}
}

// ----- refusals, each with its control -----

func TestInstallRefusals(t *testing.T) {
	e, s := installEnv(t)
	ok := map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "check": true}
	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{"a name with a path", map[string]any{"file": "../etc/passwd.fwi", "check": true}, "must be a staged release file's name"},
		{"a name that is not a release", map[string]any{"file": "notes.txt", "check": true}, "must be a staged release file's name"},
		{"a file that is not staged", map[string]any{"file": "gone-1.1.0.fwi", "check": true}, "isn't staged"},
		{"a version when this daemon has no updater user", map[string]any{"version": "1.1.0"}, "cannot run the updater"},
		{"nothing prepared and no file", nil, "E-UPDATE-STATE"},
		{"check with prepare", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "check": true, "prepare": true}, "can't be given with"},
		{"prepare with at", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "prepare": true, "at": "1h"}, "give one"},
		{"an at in the past", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "at": "2026-01-01T00:00:00Z"}, "not in the future"},
		{"an at too far away", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "at": "2026-12-25T00:00:00Z"}, "more than 30 days"},
		{"an at that is nothing", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "at": "tomorrow"}, "must be a time"},
		{"an ack that is not a name", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "ack": []any{"No Watchdog!"}}, "acknowledgement's name"},
		{"check with no file", map[string]any{"check": true}, "needs a file"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := len(s.order)
			_, err := e.action("install", c.args)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
			if e.state() != StIdle || len(s.order) != before {
				t.Errorf("a refused install changed something: state %s, order %v", e.state(), s.order[before:])
			}
		})
	}
	// Control: the same file with good arguments goes.
	if _, err := e.action("install", ok); err != nil {
		t.Fatalf("the control was refused: %v", err)
	}
	e.wait()
	// at= in the future is accepted (control for the at refusals).
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "at": "2026-11-09T00:00:00Z", "ack": []any{"no-watchdog"}}); err != nil {
		t.Fatalf("a good at and ack: %v", err)
	}
	e.wait()
	if got := e.fw.called("install"); !slices.Contains(got[len(got)-1], "no-watchdog") {
		t.Errorf("the acknowledgement did not reach fw-update: %v", got[len(got)-1])
	}
}

// An install while an update is armed, rebooting or on trial is refused by name, whoever started it.
// The control is idle, which installs.
func TestInstallRefusedWhileFWUpdateIsBusy(t *testing.T) {
	for _, state := range []string{"armed", "on-trial"} {
		t.Run(state, func(t *testing.T) {
			e, s := installEnv(t)
			s.mu.Lock()
			s.prepared = &box.Prepared{BE: "fw-1.1.0", Version: "1.1.0"}
			s.armed, s.onTrial = state == "armed", state == "on-trial"
			s.mu.Unlock()
			_, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "check": true})
			if !IsBusy(err) || !strings.Contains(err.Error(), state) {
				t.Fatalf("install while %s: %v", state, err)
			}
		})
	}
	e, _ := installEnv(t)
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "check": true}); err != nil {
		t.Fatal(err)
	}
	e.wait()
}

// keep and revert end a trial, and only a trial. The control is the same call on a trial.
func TestKeepAndRevertNeedATrial(t *testing.T) {
	for _, verb := range []string{"keep", "revert"} {
		t.Run(verb, func(t *testing.T) {
			e, s := installEnv(t)
			if _, err := e.action(verb, nil); err == nil || !strings.Contains(err.Error(), "E-UPDATE-STATE") || !strings.Contains(err.Error(), "idle") {
				t.Fatalf("%s with no trial: %v", verb, err)
			}
			if s.saw(verb) != 0 {
				t.Errorf("%s ran with no trial", verb)
			}
			s.mu.Lock()
			s.onTrial = true
			s.mu.Unlock()
			if _, err := e.action(verb, nil); err != nil {
				t.Fatalf("%s on a trial: %v", verb, err)
			}
			if s.saw(verb) != 1 {
				t.Errorf("%s did not reach fw-update: %v", verb, s.order)
			}
		})
	}
}

// retry arms the newest version that failed, or the one named; a version that did not fail, or none,
// is refused. It goes through the same countdown and hold as an install.
func TestRetry(t *testing.T) {
	e, s := installEnv(t)
	if _, err := e.action("retry", nil); err == nil || !strings.Contains(err.Error(), "E-UPDATE-STATE") {
		t.Fatalf("retry with none failed: %v", err)
	}
	t0 := e.sub.o.Now()
	s.mu.Lock()
	s.envs = []bootenv.BE{{Name: "fw-1.0.0", Version: "1.0.0", Running: true, State: "committed", Installed: t0},
		{Name: "fw-1.1.0", Version: "1.1.0", State: "failed", Reason: "the core did not answer", Installed: t0.Add(time.Hour)},
		{Name: "fw-1.0.5", Version: "1.0.5", State: "failed", Installed: t0}}
	s.mu.Unlock()
	if _, err := e.action("retry", map[string]any{"be": "fw-1.0.0"}); err == nil || !strings.Contains(err.Error(), "committed") {
		t.Errorf("retry of a version that did not fail: %v", err)
	}
	if _, err := e.action("retry", map[string]any{"be": "fw-9.9.9"}); err == nil || !strings.Contains(err.Error(), "no boot environment") {
		t.Errorf("retry of a version that is not there: %v", err)
	}
	if s.saw("retry") != 0 {
		t.Fatal("a refused retry reached fw-update")
	}
	if _, err := e.action("retry", nil); err != nil {
		t.Fatal(err)
	}
	e.wait()
	got := e.fw.called("retry")
	if len(got) != 1 || got[0][1] != "fw-1.1.0" || !slices.Contains(got[0], "-no-reboot") {
		t.Errorf("retry call %v", got)
	}
	if e.state() != StArmed || e.sub.Hold() == "" {
		t.Errorf("state %s hold %q", e.state(), e.sub.Hold())
	}
	e.advance(time.Minute)
	e.tick()
	e.wait()
	if s.saw("reboot") != 1 {
		t.Errorf("no reboot after the countdown: %v", s.order)
	}
}

// ----- E-REBOOT-2 and W-UPDATE-TRIAL through the real engine -----

// While an update is on trial a reboot is refused (E-REBOOT-2) unless forced, and a commit warns
// (W-UPDATE-TRIAL) and needs it acknowledged. The control is the same calls with no trial.
func TestRebootAndCommitDuringATrial(t *testing.T) {
	e, s := installEnv(t)
	reboot := func(args map[string]any) error {
		_, err := e.box.Engine.RunAction(context.Background(), e.act, system.RebootPath, "", "reboot", args)
		return err
	}
	// No trial: both go.
	if err := reboot(nil); err != nil || e.powered != 1 {
		t.Fatalf("a reboot with no trial: %v (%d)", err, e.powered)
	}
	if r := e.commitOne(false); r.Status != commit.StatusApplied || slices.Contains(problemCodes(r), "W-UPDATE-TRIAL") {
		t.Fatalf("a commit with no trial: %s %v", r.Status, problemCodes(r))
	}
	s.mu.Lock()
	s.onTrial = true
	s.mu.Unlock()
	e.sub.refreshStatus(context.Background())
	err := reboot(nil)
	if actionCode(err) != "E-REBOOT-2" || !strings.Contains(err.Error(), "1.1.0") || e.powered != 1 {
		t.Errorf("a reboot on trial: %v (%d)", err, e.powered)
	}
	if err := reboot(map[string]any{"force": true}); err != nil || e.powered != 2 {
		t.Errorf("a forced reboot: %v (%d)", err, e.powered)
	}
	r := e.commitOne(false)
	if r.Status != commit.StatusNeedsAck || !slices.Contains(problemCodes(r), "W-UPDATE-TRIAL") {
		t.Fatalf("a commit on trial: %s %v", r.Status, problemCodes(r))
	}
	if r := e.commitOne(false, "W-UPDATE-TRIAL"); r.Status != commit.StatusApplied {
		t.Errorf("an acknowledged commit on trial: %s %v", r.Status, problemCodes(r))
	}
	// After keep the trial is over: both go again.
	s.mu.Lock()
	s.onTrial = false
	s.mu.Unlock()
	e.sub.refreshStatus(context.Background())
	if err := reboot(nil); err != nil {
		t.Errorf("a reboot after the trial: %v", err)
	}
	if r := e.commitOne(false); r.Status != commit.StatusApplied {
		t.Errorf("a commit after the trial: %s", r.Status)
	}
}

// A trial ends without the core: fw-update's health check keeps it at boot, or fw-update keep or
// revert is run by hand. A commit or a reboot straight after must see that, not the core's last
// periodic read of the status (OS test 15 had a restore refused for W-UPDATE-TRIAL some seconds after
// the trial was kept, A-1691). The other way too: a trial the core hasn't read yet is still guarded.
// Nothing here calls refreshStatus, which the periodic re-read would.
func TestTrialGuardsReadTheTrialAsItIsNow(t *testing.T) {
	e, s := installEnv(t)
	// commitOne sets keep-versions to 1 + commits%9: start past 3, the default, which the first
	// commit here (refused) leaves running, so each commit is a real change.
	e.commits = 3
	s.mu.Lock()
	s.onTrial = true
	s.mu.Unlock()
	e.sub.refreshStatus(context.Background()) // the core's last read: on trial
	// Control: on trial, and the core knows it.
	if r := e.commitOne(false); r.Status != commit.StatusNeedsAck || !slices.Contains(problemCodes(r), "W-UPDATE-TRIAL") {
		t.Fatalf("control, a commit on trial: %s %v", r.Status, problemCodes(r))
	}
	// fw-update keeps the trial by itself.
	s.mu.Lock()
	s.onTrial = false
	s.mu.Unlock()
	if r := e.commitOne(false); r.Status != commit.StatusApplied || slices.Contains(problemCodes(r), "W-UPDATE-TRIAL") {
		t.Errorf("a commit after fw-update kept the trial: %s %v", r.Status, problemCodes(r))
	}
	if _, err := e.box.Engine.RunAction(context.Background(), e.act, system.RebootPath, "", "reboot", nil); err != nil || e.powered != 1 {
		t.Errorf("a reboot after fw-update kept the trial: %v (%d)", err, e.powered)
	}
	// And a trial the core's last read didn't see is guarded all the same.
	s.mu.Lock()
	s.onTrial = true
	s.mu.Unlock()
	if r := e.commitOne(false); r.Status != commit.StatusNeedsAck || !slices.Contains(problemCodes(r), "W-UPDATE-TRIAL") {
		t.Errorf("a commit on a trial the core hadn't read yet: %s %v", r.Status, problemCodes(r))
	}
	if _, err := e.box.Engine.RunAction(context.Background(), e.act, system.RebootPath, "", "reboot", nil); actionCode(err) != "E-REBOOT-2" || e.powered != 1 {
		t.Errorf("a reboot on a trial the core hadn't read yet: %v (%d)", err, e.powered)
	}
}

// ----- backup-before -----

// pushes runs backupBefore against a fake set of targets and returns what it asked the engine to run.
type pushed struct {
	path, sel string
}

func TestBackupBefore(t *testing.T) {
	e, _ := installEnv(t)
	run := func(want error) (*[]pushed, func(ctx context.Context, path, selector, name string, args map[string]any) (map[string]any, error)) {
		var got []pushed
		return &got, func(_ context.Context, path, sel, name string, _ map[string]any) (map[string]any, error) {
			got = append(got, pushed{path, sel})
			return nil, want
		}
	}
	addTargets := func(rows ...testbox.F) {
		c := e.box.Candidate(e.act)
		for _, f := range rows {
			e.box.Add(e.act, c, system.BackupTargetPath, f)
		}
		e.box.MustApply(e.act, c)
	}
	// No target at all: nothing to push, and the update goes ahead.
	got, fn := run(nil)
	env := e.ae()
	env.RunAction = fn
	if err := e.sub.backupBefore(context.Background(), env, Settings{}); err != nil || len(*got) != 0 {
		t.Errorf("no targets: %v %v", err, *got)
	}
	addTargets(testbox.F{"name": "offsite"}, testbox.F{"name": "spare", "push": false})
	// The default is every enabled target, through the backup object's own run.
	got, fn = run(nil)
	env.RunAction = fn
	if err := e.sub.backupBefore(context.Background(), env, Settings{}); err != nil || len(*got) != 1 || (*got)[0].path != system.BackupPath {
		t.Errorf("default: %v %v", err, *got)
	}
	// The setting is a reference, so it holds the targets' row ids, not their names (found on a real box,
	// where the id was read as a name that is no target).
	ids := map[string]string{}
	for _, r := range env.Running().Rows(system.BackupTargetPath) {
		ids[r.Get("name").Str()] = r.ID
	}
	if ids["offsite"] == "" || ids["offsite"] == "offsite" {
		t.Fatalf("this test needs row ids that are not the names: %v", ids)
	}
	// Named: the disabled one is skipped, the enabled one is pushed to by its id.
	got, fn = run(nil)
	env.RunAction = fn
	if err := e.sub.backupBefore(context.Background(), env, Settings{BackupBefore: []string{ids["spare"], ids["offsite"]}}); err != nil || len(*got) != 1 || (*got)[0] != (pushed{system.BackupTargetPath, ids["offsite"]}) {
		t.Errorf("named by id: %v %v", err, *got)
	}
	// A name still works, for a setting written before it was a reference.
	got, fn = run(nil)
	env.RunAction = fn
	if err := e.sub.backupBefore(context.Background(), env, Settings{BackupBefore: []string{"offsite"}}); err != nil || len(*got) != 1 || (*got)[0] != (pushed{system.BackupTargetPath, ids["offsite"]}) {
		t.Errorf("named by name: %v %v", err, *got)
	}
	// A name that is not a target stops it.
	got, fn = run(nil)
	env.RunAction = fn
	if err := e.sub.backupBefore(context.Background(), env, Settings{BackupBefore: []string{"nowhere"}}); err == nil || !strings.Contains(err.Error(), "isn't a backup target") || len(*got) != 0 {
		t.Errorf("unknown name: %v %v", err, *got)
	}
	// A failed push stops the install, and ack=no-backup goes ahead: through the whole flow.
	_, fn = run(errors.New("sftp: connection refused"))
	e.sub.mu.Lock()
	e.sub.mu.Unlock()
	envFail := e.ae()
	envFail.RunAction = fn
	s2 := &sim{}
	s2.install(e)
	if _, err := e.sub.install(context.Background(), envFail, Settings{BackupBefore: []string{ids["offsite"]}}, InstallArgs{File: "flintwall-1.1.0-x86_64.fwi", By: "alice"}); err != nil {
		t.Fatal(err)
	}
	e.wait()
	if e.state() != StFailed || s2.saw("arm") != 0 || s2.cancelled != 1 {
		t.Fatalf("a failed backup: state %s order %v", e.state(), s2.order)
	}
	st := e.status()["state"].(string)
	if !strings.Contains(st, "connection refused") || !strings.Contains(st, "ack=no-backup") {
		t.Errorf("the reason: %q", st)
	}
	// With the acknowledgement it goes ahead although the push still fails.
	envFail2 := e.ae()
	envFail2.RunAction = fn
	if _, err := e.sub.install(context.Background(), envFail2, Settings{BackupBefore: []string{ids["offsite"]}}, InstallArgs{File: "flintwall-1.1.0-x86_64.fwi", By: "alice", Acks: []string{ackNoBackup}}); err != nil {
		t.Fatal(err)
	}
	e.wait()
	if e.state() != StArmed {
		t.Errorf("ack=no-backup: state %s", e.state())
	}
	// no-backup is the core's: fw-update never hears of it.
	for _, c := range e.fw.called("install") {
		if slices.Contains(c, ackNoBackup) {
			t.Errorf("fw-update was passed the core's own acknowledgement: %v", c)
		}
	}
}

// ----- the check action's exit -----

// A check that fails is a failed action; the control, a check that passes, is not. Both families.
func TestCheckActionFailsWhenTheCheckFails(t *testing.T) {
	for _, f := range families {
		t.Run(f.network, func(t *testing.T) {
			good, _ := sign.Generate()
			other, _ := sign.Generate()
			bad := mirror(t, f.network, f.addr, other, 3, rel("9.9.9", "security"))
			e := newEnv(t, good, "")
			e.set(testbox.F{"source": []any{bad}})
			_, err := e.box.Engine.RunAction(context.Background(), e.act, system.UpdatePath, "", "check", nil)
			if err == nil || !strings.Contains(err.Error(), "E-UPDATE-INDEX-SIG") {
				t.Fatalf("a check of a forged index: %v", err)
			}
			ok := mirror(t, f.network, f.addr, good, 3, rel("1.1.0", "bugfix"))
			e.set(testbox.F{"source": []any{ok}})
			out, err := e.box.Engine.RunAction(context.Background(), e.act, system.UpdatePath, "", "check", nil)
			if err != nil || out["ok"] == nil && out["available"] == nil {
				t.Fatalf("a check of an honest index: %v %v", out, err)
			}
			// And nothing is listening: the fetch error.
			e.set(testbox.F{"source": []any{"http://" + map[string]string{"tcp4": "127.0.0.1:1", "tcp6": "[::1]:1"}[f.network]}})
			if _, err := e.box.Engine.RunAction(context.Background(), e.act, system.UpdatePath, "", "check", nil); err == nil || !strings.Contains(err.Error(), "E-UPDATE-INDEX-FETCH") {
				t.Errorf("a check with nothing listening: %v", err)
			}
		})
	}
}

var _ = box.Defaults

// W-UPDATE-PAIR (A-1403): an install on one box of a pair that can reach its peer needs ack=pair;
// update-pair gives it itself; a box with no peer, or an unreachable one, and check=yes, need nothing.
// Each refusal has the acknowledged install beside it.
func TestInstallOnOneBoxOfAPairNeedsAckPair(t *testing.T) {
	e, s := installEnv(t)
	inPair, reach := true, true
	e.sub.o.Pair = func() (bool, bool) { return inPair, reach }
	file := map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "prepare": true}
	_, err := e.action("install", file)
	if err == nil || !strings.Contains(err.Error(), "W-UPDATE-PAIR") || !strings.Contains(err.Error(), "ack=pair") || !strings.Contains(err.Error(), "standby first") {
		t.Fatalf("%v", err)
	}
	if e.state() != StIdle || s.saw("install") != 0 {
		t.Fatal("a refused install changed something")
	}
	// check=yes changes nothing.
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "check": true}); err != nil {
		t.Fatalf("check=yes: %v", err)
	}
	e.wait()
	// ack=pair goes ahead.
	if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "prepare": true, "ack": []any{"pair"}}); err != nil {
		t.Fatalf("with ack=pair: %v", err)
	}
	e.wait()
	if got := strings.Join(e.fw.called("install")[len(e.fw.called("install"))-1], " "); strings.Contains(got, "-ack pair") {
		t.Errorf("the core's own acknowledgement reached fw-update: %s", got)
	}
	if _, err := e.action("cancel", nil); err != nil {
		t.Fatal(err)
	}
	// A peer that does not answer, and a box that is not in a pair, are not refused.
	reach = false
	if _, err := e.action("install", file); err != nil {
		t.Fatalf("peer unreachable: %v", err)
	}
	e.wait()
	e.action("cancel", nil)
	inPair, reach = false, false
	if _, err := e.action("install", file); err != nil {
		t.Fatalf("no pair: %v", err)
	}
	e.wait()
	e.action("cancel", nil)
	// update-pair itself passes.
	inPair, reach = true, true
	ae := e.ae()
	ae.User = ByPair
	if _, err := e.sub.Action(recon.WithActionEnv(context.Background(), ae), system.UpdatePath, "install", nil, "", file); err != nil {
		t.Fatalf("update-pair: %v", err)
	}
	e.wait()
}

// A start that cannot read fw-update's status keeps the flow and the commit hold, cancels
// nothing, and reconciles at the first good read. The control is the same restart with the status
// readable, which cancels (TestRestartDuringTheCountdownCancels).
func TestRestartWithNoStatusKeepsTheFlowUntilItCanBeRead(t *testing.T) {
	for _, state := range []string{"countdown", "rebooting"} {
		e, s := installEnv(t)
		if state == "rebooting" {
			e.set(testbox.F{"reboot-delay": "0"})
		}
		if _, err := e.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi"}); err != nil {
			t.Fatal(err)
		}
		e.wait()
		broken := true
		inner := e.fw.ext
		e.fw.ext = func(ctx context.Context, a []string) ([]byte, []byte, error, bool) {
			if broken && a[0] == "status" {
				return nil, []byte("fw-update: zfs list: pool busy"), errors.New("exit status 1"), true
			}
			if inner != nil {
				return inner(ctx, a)
			}
			return nil, nil, nil, false
		}
		back := New(Options{FWUpdate: "fw-update", Dir: e.sub.o.Dir, Exec: e.fw.exec, Staging: e.sub.o.Staging, Now: e.sub.o.Now, Notify: e.notify, Rand: func(int64) int64 { return 1 }})
		back.recoverFlow(context.Background(), e.ae())
		if back.flow.Install == nil || s.cancelled != 0 || back.Hold() == "" || len(back.flow.History) != 0 {
			t.Fatalf("%s: with no status: install %+v cancelled %d hold %q history %+v", state, back.flow.Install, s.cancelled, back.Hold(), back.flow.History)
		}
		broken = false
		back.recoverAgain(context.Background(), e.ae())
		if state == "countdown" && (s.cancelled != 1 || back.flow.Install != nil) {
			t.Errorf("%s: at the first good read: install %+v cancelled %d", state, back.flow.Install, s.cancelled)
		}
		if back.recoverDeferred {
			t.Errorf("%s: still deferred after a good read", state)
		}
	}
}
