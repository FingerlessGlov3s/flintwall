package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/fetch"
)

// ErrBusy is returned when a check is already running.
var ErrBusy = refused("E-UPDATE-BUSY", "a check is already running")

// checkArgs builds fw-update check's flags from the settings. The proxy's password and the CA
// travel in files, never as arguments, which the process list shows (fw-update check's own rule).
func (s *Subsystem) checkArgs(st Settings, sources []string) (args []string, cleanup func(), err error) {
	var rm []func()
	cleanup = func() {
		for _, f := range rm {
			f()
		}
	}
	args = []string{"check", "-channel", st.Channel}
	for _, u := range sources {
		args = append(args, "-source", u)
	}
	if st.CAPEM != "" {
		p, f, err := s.tempFile([]byte(st.CAPEM))
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("source-ca: %w", err)
		}
		rm = append(rm, f)
		args = append(args, "-source-ca", p)
	}
	if st.Proxy != "" {
		args = append(args, "-proxy", st.Proxy)
	}
	if st.PasswordRef != "" {
		if isNil(s.o.Secrets) {
			cleanup()
			return nil, nil, errors.New("proxy-password is set and there is no secret store to read it from")
		}
		pw, err := s.o.Secrets.Get(st.PasswordRef)
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("proxy-password can't be read: %w", err)
		}
		p, f, err := s.secretFile(pw)
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("proxy-password: %w", err)
		}
		rm = append(rm, f)
		args = append(args, "-proxy-password-file", p)
	}
	if st.Skip != "" {
		args = append(args, "-skip", st.Skip)
	}
	if st.HoldBelow != "" {
		args = append(args, "-hold-below", st.HoldBelow)
	}
	if st.Overdue > 0 {
		args = append(args, "-security-overdue", st.Overdue.String())
	}
	return args, cleanup, nil
}

// offlineArgs are check's flags with the staged index put in. The sources, the CA and the proxy were
// never made: an offline check has nothing to fetch.
func offlineArgs(args []string, index string) []string {
	return append(append([]string{}, args...), "-index-file", index)
}

func isNil(s Secrets) bool { return s == nil }

// RunCheck runs fw-update check now, for the schedule or for the action, and keeps what came of it. It
// returns fw-update's result even when the check failed, with the error: the result says what was
// learned anyway.
func (s *Subsystem) RunCheck(ctx context.Context, env *recon.ActionEnv, st Settings, why string) (*fetch.Result, error) {
	return s.runCheck(ctx, env, st, why, "")
}

// runCheck is RunCheck, or with offline set the check of a staged index (the path of index.json, with
// index.json.minisig beside it): the same verification, the rollback protection and the expiry, with
// nothing fetched.
func (s *Subsystem) runCheck(ctx context.Context, env *recon.ActionEnv, st Settings, why, offline string) (*fetch.Result, error) {
	if s.inert() {
		return nil, unavailable("E-UPDATE-1", "this daemon has no fw-update (--fw-update), so it can't check")
	}
	if st.Channel == "none" {
		return nil, refused("E-UPDATE-15", "channel is none: set it to testing or stable to check")
	}
	if !s.checkMu.TryLock() {
		return nil, ErrBusy
	}
	defer s.checkMu.Unlock()
	var srcs []string
	if offline == "" {
		var bad string
		if srcs, bad = s.sources(st); bad != "" {
			return nil, refused("E-UPDATE-INDEX-CONFIG", "%s", bad)
		}
	}
	if st.CAMissing != "" && offline == "" {
		return nil, refused("E-UPDATE-INDEX-CONFIG", "source-ca names the certificate %s, which is disabled, isn't a trusted row, or has no certificate to trust yet", st.CAMissing)
	}
	if offline != "" {
		st.CAPEM, st.PasswordRef, st.Proxy = "", "", ""
	}
	args, cleanup, err := s.checkArgs(st, srcs)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	if offline != "" {
		// Nothing is fetched: the staged index stands for the sources.
		args = offlineArgs(args, offline)
	}

	s.mu.Lock()
	s.checking = true
	s.mu.Unlock()
	// Cleared in one place, whichever way this ends.
	defer func() {
		s.mu.Lock()
		s.checking = false
		s.mu.Unlock()
	}()
	now := s.o.Now()
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	// The network half runs as the updater's own user, so download-via and an output rule for it cover
	// the check, and nothing the network sends reaches root before its signature is checked. Root's
	// half reads what it fetched.
	if s.o.ExecUpdater != nil && offline == "" {
		netArgs, ncleanup, nerr := s.dlNetArgs(st, srcs)
		if nerr != nil {
			// A check that could not start is an attempt, or the schedule asks again at once.
			s.noteAttempt(now, false)
			return nil, nerr
		}
		defer ncleanup()
		fout, ferr, err := s.o.ExecUpdater(cctx, s.o.FWUpdate, append([]string{"fetch-index"}, netArgs...)...)
		if err != nil {
			s.mu.Lock()
			s.checking = false
			s.mu.Unlock()
			s.noteAttempt(now, false)
			s.refreshStatus(ctx)
			s.refreshAlerts(ctx, env)
			return nil, fmt.Errorf("E-UPDATE-INDEX-FETCH: fw-update fetch-index: %s", failReason(err, ferr))
		}
		fp, frm, err := s.tempFileFor(fout, false)
		if err != nil {
			// The fetch happened and could not be kept: noted as an attempt, so the schedule's gap and
			// retry delay apply and the mirrors are not asked again every second.
			s.noteAttempt(now, false)
			s.refreshStatus(ctx)
			s.refreshAlerts(ctx, env)
			return nil, err
		}
		defer frm()
		args = append(args, "-fetched", fp)
	}
	out, errOut, runErr := s.o.Exec(cctx, s.o.FWUpdate, args...)
	s.mu.Lock()
	s.checking = false
	s.mu.Unlock()

	var res fetch.Result
	if jerr := json.Unmarshal(out, &res); jerr != nil {
		// No result at all: fw-update did not run, or died before it printed one. That is a failed
		// check, with what it said.
		msg := strings.TrimSpace(string(errOut))
		if msg == "" && runErr != nil {
			msg = runErr.Error()
		}
		if msg == "" {
			msg = "fw-update printed no result"
		}
		s.noteAttempt(now, false)
		s.o.Log.Warn("update check failed", "why", why, "error", msg)
		s.refreshStatus(ctx)
		s.refreshAlerts(ctx, env)
		return nil, fmt.Errorf("E-UPDATE-INDEX-FETCH: fw-update check: %s", msg)
	}
	ok := res.Code == "" && runErr == nil
	s.noteAttempt(now, ok)
	if ok {
		s.o.Log.Info("update check", "why", why, "available", len(res.Available))
	} else {
		s.o.Log.Warn("update check failed", "why", why, "code", res.Code, "error", res.Error)
	}
	s.refreshStatus(ctx)
	s.refreshAlerts(ctx, env)
	if err := res.Err(); err != nil {
		return &res, err
	}
	if runErr != nil {
		return &res, fmt.Errorf("fw-update check: %w: %s", runErr, strings.TrimSpace(string(errOut)))
	}
	return &res, nil
}

// noteAttempt records a check that began at now, for the schedule: a good one clears the retry; a
// bad one sets the next, 15 minutes on and doubling.
func (s *Subsystem) noteAttempt(now time.Time, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadFlow()
	s.flow.LastAttempt = now
	s.lastMono, s.haveMono = s.o.Mono(), true
	s.catchup = time.Time{}
	if ok {
		s.flow.LastOK, s.flow.Failures, s.flow.RetryAt = now, 0, time.Time{}
	} else {
		s.flow.Failures++
		iv := time.Duration(s.flow.Interval) * time.Second
		if iv <= 0 {
			iv = 24 * time.Hour
		}
		s.flow.RetryAt = now.Add(RetryDelay(s.flow.Failures, iv))
	}
	s.saveFlow()
}

// refreshStatus reads fw-update status again into the snapshot the status and alarms read. A read
// that fails keeps the last good snapshot and says so in it.
func (s *Subsystem) refreshStatus(ctx context.Context) {
	if s.inert() {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, errOut, err := s.o.Exec(cctx, s.o.FWUpdate, "status", "-history", "50")
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		msg := strings.TrimSpace(string(errOut))
		if msg == "" {
			msg = err.Error()
		}
		s.snap.Err = "fw-update status: " + msg
		return
	}
	var st box.Status
	if err := json.Unmarshal(out, &st); err != nil {
		s.snap.Err = "fw-update status printed something that isn't its status: " + err.Error()
		return
	}
	s.snap = snapshot{St: &st, At: s.o.Now()}
}

// refreshAlerts re-judges the alarms after something changed, and asks the engine to raise or clear
// them when they differ from what it last heard.
func (s *Subsystem) refreshAlerts(ctx context.Context, env *recon.ActionEnv) {
	if env == nil || env.Reconcile == nil || env.Running == nil {
		return
	}
	st, ok := settingsOf(env.Running())
	if !ok {
		return
	}
	key := alertKey(s.alerts(st))
	s.mu.Lock()
	same := key == s.lastKey
	s.lastKey = key
	s.mu.Unlock()
	if same {
		return
	}
	if err := env.Reconcile(ctx, "the update state changed"); err != nil {
		s.o.Log.Warn("reconciling after an update check", "error", err)
	}
}

func alertKey(a []recon.Alert) string {
	var b strings.Builder
	for _, x := range a {
		b.WriteString(x.Kind + "\x00" + x.Severity + "\x00" + x.Detail + "\n")
	}
	return b.String()
}
