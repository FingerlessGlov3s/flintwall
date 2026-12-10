package commit

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/alarm"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/termsafe"
)

// BootResult says what boot found and did.
type BootResult struct {
	Running  int    `json:"running"`
	Resolved string `json:"resolved"` // nothing, finished, reverted, safe-mode-reverted, confirm-reverted
	Detail   string `json:"detail,omitempty"`
}

// Boot brings the kernel to the right revision. Nothing else may touch the kernel or
// accept requests before it returns: the daemon opens its socket afterwards.
//
// The rule that decides everything here is that one target is chosen first, and then
// only that target is applied. In safe mode that means the checkpoint is the first
// and only thing to reach the kernel: a commit in flight isn't finished, and the
// revision before it isn't applied on the way, even for a moment (T-SAFE-3).
func (e *Engine) Boot(ctx context.Context) (*BootResult, error) {
	// Whatever reaches a subsystem from here is the boot, a revert at boot included (CT-STARTBOOT-1).
	ctx = recon.WithBoot(ctx)
	if err := e.acquire(ctx); err != nil {
		return nil, err
	}
	defer e.release()
	e.setPhase("boot")
	defer e.setPhase("idle")
	// Root logins made while the core was down reach the audit log first (A-413).
	e.takeAudit()

	if err := e.loadCandidates(); err != nil {
		return nil, err
	}
	e.moveMenuState()
	res := &BootResult{Resolved: "nothing"}
	e.finishAfterOutcome()

	e.guardMu.Lock()
	safe, confirm := e.guard.Safe, e.guard.Confirm
	e.guardMu.Unlock()

	if rev, ok := e.commits.InFlight(); ok {
		if err := e.resolveInFlight(ctx, rev, safe, res); err != nil {
			return nil, err
		}
	}

	// Candidates of commits that finished just before the crash, which the crash
	// stopped from being removed.
	e.dropCommittedCandidates()

	// If a revert fails here, running is still the revision it was meant to undo, so
	// the guard stays for the next boot to try again, and that revision isn't applied.
	revertFailed := false
	switch {
	case safe != nil:
		rev, _ := e.Running()
		_, before := e.Running()
		if !e.alreadyReverted(rev, safe.Checkpoint) {
			reason := "safe mode was on at boot: a crash or power loss"
			rep := e.revertTo(ctx, safe.Checkpoint, store.SourceSafeModeRevert, System, reason)
			res.Resolved, res.Detail = "safe-mode-reverted", reason
			revertFailed = rep.Status == StatusRevertFailed
		}
		entry := System.entry("safe-mode.reverted")
		entry.Commit, entry.Detail, entry.Result = safe.Checkpoint, "resolved at boot", "success"
		if revertFailed {
			entry.Result = "failed"
			res.Resolved = "revert-failed"
			e.mustAudit(entry)
			e.updateGuard(func(s *guardState) { s.Safe.RevertFailed = true })
			break
		}
		e.mustAudit(entry)
		e.updateGuard(func(s *guardState) { s.Safe, s.Confirm = nil, nil })
		_, after := e.Running()
		e.afterRevertSettled(before, after)
	case confirm != nil:
		rev, before := e.Running()
		// A revert already restored the old revision if the last commit is one.
		if !e.alreadyReverted(rev, confirm.Previous) && e.commits.Status(confirm.Rev) == store.Applied {
			reason := fmt.Sprintf("commit %d was unconfirmed at boot", confirm.Rev)
			rep := e.revertTo(ctx, confirm.Previous, store.SourceConfirmRevert, System, reason)
			res.Resolved, res.Detail = "confirm-reverted", reason
			revertFailed = rep.Status == StatusRevertFailed
		}
		if revertFailed {
			res.Resolved = "revert-failed"
			e.updateGuard(func(s *guardState) { s.Confirm.RevertFailed = true })
			break
		}
		e.updateGuard(func(s *guardState) { s.Confirm = nil })
		_, after := e.Running()
		e.afterRevertSettled(before, after)
	}

	// Whatever happened above, make the kernel match. On a normal boot this is all
	// there is. After power loss, the kernel is empty and everything is created.
	e.setPhase("boot")
	rev, cfg := e.Running()
	rep := e.opts.BootSteps
	if revertFailed {
		e.log.Error("not applying the running revision: it's what a failed revert was meant to undo", "rev", rev)
		if rep != nil {
			rep.End(fmt.Errorf("revision %d isn't applied: it's what a failed revert was meant to undo", rev))
		}
	} else {
		// A managed write interrupted as it applied is applied with the revision, or undone first
		// after too many tries.
		pending := e.resolveManagedPending()
		if err := e.bootRestore(ctx, cfg); err != nil {
			e.log.Error("boot apply failed", "rev", rev, "error", err)
		} else {
			if pending {
				// The interrupted managed write is in effect now.
				e.clearManagedPending()
			}
			// The running revision is what's in the kernel now, so an alarm saying the box is in its
			// failsafe state, from an earlier boot, is no longer true.
			e.leaveFailsafe(ctx)
			// A removal the last run could not finish (the manager was down, or the core stopped between
			// a commit's outcome and its settle) is finished now.
			e.settleRemovals(ctx)
		}
	}
	e.pruneManaged(cfg)
	e.checkSecretKey()
	res.Running = rev
	entry := System.entry("boot.resolved")
	entry.Commit, entry.Detail, entry.Result = rev, res.Resolved+" "+res.Detail, "success"
	if err := e.audit.Append(entry); err != nil {
		return nil, err
	}
	return res, nil
}

// BootReporter is told how the boot's apply of the running revision goes, as it happens, so the
// consoles can show the boot's steps (A-845). Each attempt of the restore starts with Attempt; the
// apply's forward pass comes through recon.Progress; Failed names what failed outside it, or a
// failure that ends the attempt (subsystem empty when it's no one subsystem's, fatal when the
// attempt ends there); Failsafe says how loading the failsafe state went, after the last attempt
// failed, nil when it loaded; and End comes once, with nil when the revision is applied, or the error
// that sent the box to its failsafe state, or the reason it wasn't applied at all.
type BootReporter interface {
	recon.Progress
	Attempt(order []string, cfg *schema.Config)
	Failed(subsystem string, err error, fatal bool)
	Failsafe(err error)
	End(err error)
}

// bootRestore is restore with the boot's reporter told what happens.
func (e *Engine) bootRestore(ctx context.Context, cfg *schema.Config) error {
	rep := e.opts.BootSteps
	if rep == nil {
		return e.restore(ctx, cfg)
	}
	e.bootRep = rep
	err := e.restore(recon.WithProgress(ctx, rep), cfg)
	e.bootRep = nil
	rep.End(err)
	return err
}

// alreadyReverted reports whether what's running is, or was restored from, target.
// That's the state after a revert finished and a crash came before the guard cleared.
func (e *Engine) alreadyReverted(running, target int) bool {
	if running == target {
		return true
	}
	if rec, err := e.commits.Record(running); err == nil && rec.RevertTo != nil && *rec.RevertTo == target {
		return true
	}
	return false
}

// resolveInFlight decides what happens to a commit that has a record and no outcome.
//
//   - A revert commit is always finished: it's the way back to safety.
//   - Under a guard it's abandoned: a guard exists because this config isn't trusted
//     yet, and with its session gone nobody can vouch for it.
//   - After the decision to revert, the revert carries on.
//   - After too many tries it's abandoned: this commit may be what kills the daemon.
//   - Otherwise it's finished. It passed validation and was meant to happen.
//
// Abandoning writes the outcome before anything else, so the kernel's partly applied
// state is then just a difference from running, which the boot apply removes.
func (e *Engine) resolveInFlight(ctx context.Context, rev int, safe *safeGuard, res *BootResult) error {
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.opts.ApplyTimeout)
	defer cancel()
	rec, err := e.commits.Record(rev)
	if err != nil {
		return fmt.Errorf("in-flight revision %d: %w", rev, err)
	}
	var j journal
	if _, err := e.stateDir.Load(journalFile, &j); err != nil {
		return err
	}
	if j.Rev != rev {
		j = journal{Rev: rev}
	}
	abandon := func(reason string) {
		e.endRecord(rev, store.Interrupted, reason)
		res.Resolved, res.Detail = "reverted", fmt.Sprintf("revision %d: %s", rev, reason)
	}

	if rec.RevertTo != nil {
		// Safe mode outranks a smaller revert caught in flight. A confirm revert under
		// a guard goes to an intermediate revision, which must not reach the kernel on
		// the way to the checkpoint.
		if safe != nil && *rec.RevertTo != safe.Checkpoint {
			abandon("interrupted while safe mode was on")
			return nil
		}
		cfg, err := e.configAt(rev)
		if err != nil {
			return fmt.Errorf("revert revision %d: %w", rev, err)
		}
		rep := &Report{}
		e.finishRevert(actx, rec, cfg, actorOf(rec), rep)
		res.Resolved, res.Detail = "finished", fmt.Sprintf("revert revision %d: %s", rev, rep.Status)
		return nil
	}
	switch {
	case safe != nil:
		abandon("interrupted while safe mode was on")
		return nil
	case rec.ConfirmMillis > 0:
		abandon("interrupted while waiting for confirmation")
		return nil
	case j.Revert:
		abandon("interrupted while reverting: " + j.Reason)
		return nil
	case j.Attempts >= e.opts.MaxFinishAttempts:
		abandon(fmt.Sprintf("interrupted %d times, so it won't be tried again", j.Attempts))
		return nil
	}

	j.Attempts++
	if err := e.stateDir.Save(journalFile, j); err != nil {
		return err
	}
	cfg, err := e.configAt(rev)
	if err != nil {
		abandon("its snapshot can't be read: " + err.Error())
		return nil
	}
	al, err := e.ids.Resolve(e.idsNeeded(cfg))
	if err == nil {
		err = e.ids.Commit(al)
	}
	if err != nil {
		abandon("allocating numbers: " + err.Error())
		return nil
	}
	eff := e.runningEffective(cfg, al)
	e.graph.Prepare(actx, eff)
	desired, err := e.graph.Compile(eff)
	if err != nil {
		abandon("compile: " + err.Error())
		return nil
	}
	actual, err := e.graph.ReadActual(actx)
	if err != nil {
		abandon("reading the kernel: " + err.Error())
		return nil
	}
	rep := &Report{}
	if f, _ := e.applyAndVerify(actx, e.graph.MakePlan(desired, actual), desired); f != nil {
		parent, perr := e.configAt(rec.Parent)
		if perr != nil {
			return perr
		}
		e.fail(actx, rec, parent, rep, f)
		e.setPhase("boot")
		res.Resolved, res.Detail = "reverted", fmt.Sprintf("revision %d: %s", rev, f.Error)
		return nil
	}
	if err := e.finish(rev, cfg, actorOf(rec), nil); err != nil {
		return err
	}
	res.Resolved, res.Detail = "finished", fmt.Sprintf("revision %d", rev)
	return nil
}

// checkSecretKey raises an alarm if the master key can't open the secrets on disk, as
// when a box is restored without its key. A failing decrypt at apply would otherwise be
// the first anyone heard of it, possibly in the middle of a revert. It doesn't stop the
// box starting: a firewall with a bad key still has to come up.
func (e *Engine) checkSecretKey() {
	if err := e.secrets.CheckKey(); err != nil {
		e.log.Error("secret store", "error", err)
		detail := err.Error()
		// Every secret is tried, not one picked at random, and each that can't be read is named with
		// what refers to it (A-1495).
		if bad := e.secrets.Unreadable(); len(bad) > 0 {
			detail += ": " + e.describeUnreadable(bad)
		}
		e.raiseAlarm("secrets", detail)
		return
	}
	// A secret the running config names that is not in the store at all: it was given up when the master
	// key was started over (flintwalld --init-master-key moves them aside, A-1743), or the store was
	// restored without it. Said by name, never as an empty password, and the alarm stands until each is
	// entered again (MASTERKEY-GIVEUP-1).
	if miss := e.missingSecretUses(); len(miss) > 0 {
		e.raiseAlarm("secrets", fmt.Sprintf("%d secret(s) the running configuration names are not in the store, so each needs its value entered again: %s", len(miss), strings.Join(miss, "; ")))
		return
	}
	e.clearAlarm("secrets")
}

// missingSecretUses lists the rows' secret fields whose reference is not in the store, as "path id field",
// sorted.
func (e *Engine) missingSecretUses() []string {
	_, cfg := e.Running()
	if cfg == nil {
		return nil
	}
	var out []string
	for _, path := range cfg.Paths() {
		o := e.reg.Object(path)
		if o == nil {
			continue
		}
		for _, r := range cfg.Rows(path) {
			for i := range o.Fields {
				f := &o.Fields[i]
				if !f.Secret() {
					continue
				}
				if ref := r.Get(f.Name).Str(); ref != "" && !e.secrets.Has(ref) {
					out = append(out, path+" "+r.ID+" "+f.Name)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// describeUnreadable names unreadable secret references and the rows of the running config that
// use them, never a value.
func (e *Engine) describeUnreadable(bad []string) string {
	_, cfg := e.Running()
	users := map[string][]string{}
	for _, path := range cfg.Paths() {
		o := e.reg.Object(path)
		if o == nil {
			continue
		}
		for _, r := range cfg.Rows(path) {
			for i := range o.Fields {
				f := &o.Fields[i]
				if f.Secret() {
					if ref := r.Get(f.Name).Str(); ref != "" {
						users[ref] = append(users[ref], path+" "+r.ID+" "+f.Name)
					}
				}
			}
		}
	}
	var parts []string
	for _, ref := range bad {
		by := "not used by the running configuration"
		if u := users[ref]; len(u) > 0 {
			by = "used by " + strings.Join(u, ", ")
		}
		parts = append(parts, ref+" ("+by+")")
	}
	return strings.Join(parts, "; ")
}

func actorOf(rec *store.Record) Actor {
	return Actor{User: rec.Author, Via: rec.Via, Session: rec.Session}
}

func (e *Engine) dropCommittedCandidates() {
	revs := e.commits.Revisions()
	limit := min(len(revs), 8) // only the last few could have been cut short
	for _, rev := range revs[:limit] {
		if e.commits.Status(rev) != store.Applied {
			continue
		}
		rec, err := e.commits.Record(rev)
		if err != nil || rec.Candidate == "" {
			continue
		}
		e.candMu.Lock()
		c := e.candidates[rec.Candidate]
		e.candMu.Unlock()
		if c != nil {
			e.dropCandidate(c)
		}
	}
}

// Alarm is a problem that needs an operator. It stays until dealt with, through
// restarts, since a failsafe state doesn't stop being one because the daemon restarted. An alarm is
// one per kind: a new detail for a raised kind is written in place (A-1415).
type Alarm struct {
	Kind string `json:"kind"`
	// Time is when the alarm was raised, and stays while it is. Changed is when its detail or
	// severity last moved.
	Time    time.Time `json:"time"`
	Changed time.Time `json:"changed,omitempty"`
	Detail  string    `json:"detail"`
	// Subsystem says a subsystem reported it from its Alerts, so it clears once it stops.
	Subsystem bool `json:"subsystem,omitempty"`
	// Severity is info, warning, error or critical, when the raiser said (A-1397). Empty is an alarm
	// that did not say, which reads as the kind's declared severity, else warning.
	Severity string `json:"severity,omitempty"`
	// NotReadSince is set while the part of the box that raises the alarm cannot be read: the alarm
	// is kept as it was, not cleared (A-1417).
	NotReadSince time.Time `json:"not-read-since,omitempty"`
	// Ack is set while an operator has acknowledged it (A-1418).
	Ack *Ack `json:"ack,omitempty"`
}

// Ack is an acknowledgement: who, when, why, and the severity the alarm had.
type Ack struct {
	User     string    `json:"user"`
	Time     time.Time `json:"time"`
	Comment  string    `json:"comment,omitempty"`
	Severity string    `json:"severity"`
}

// withSeverity is the alarm as a message carries it: the severity it has, not only what the raise said, so a
// reader never has to know the registry.
func withSeverity(a Alarm, sev string) Alarm {
	a.Severity = sev
	return a
}

func (e *Engine) raiseAlarm(kind, detail string) { e.raiseAlarmFrom(kind, detail, false, "") }

// raiseAlarmFrom raises an alarm, and notes whether a subsystem reported it from its Alerts, and
// with what severity (empty when it didn't say). The same kind again is the same alarm: its detail
// and severity move in place and its time stays. Only a start, an end, or a change of severity is
// audited and logged (A-1415).
func (e *Engine) raiseAlarmFrom(kind, detail string, sub bool, severity string) {
	// An alarm's detail may carry text from the network (a CA's refusal, a peer's shutdown note, a host's
	// name). It also goes to traps, webhooks and the audit log, which have no client to clean it, so the
	// core cleans it once here, as it does text from the network that it stores (A-3959, A-4034).
	detail = termsafe.Clean(detail)
	e.alarmMu.Lock()
	defer e.alarmMu.Unlock()
	now := e.now().UTC()
	for i := range e.alarms {
		a := &e.alarms[i]
		if a.Kind != kind {
			continue
		}
		moved := false
		if a.Detail != detail {
			a.Detail, a.Changed, moved = detail, now, true
		}
		if !a.NotReadSince.IsZero() {
			a.NotReadSince, moved = time.Time{}, true
		}
		if a.Severity != severity {
			from := a.Severity
			a.Severity, a.Changed, moved = severity, now, true
			eff := alarm.SeverityOf(kind, severity)
			ended := ""
			if a.Ack != nil && alarm.Rank(eff) > alarm.Rank(a.Ack.Severity) {
				ended = " (acknowledgement ended)"
				a.Ack = nil
			}
			e.alarmEvent("alarm.severity", *a, store.AuditEntry{Old: orDash(from), New: orDash(severity), Detail: kind + ": " + orDash(from) + " to " + orDash(severity) + ended})
		}
		if moved {
			e.saveAlarms()
		}
		return
	}
	e.alarms = append(e.alarms, Alarm{Kind: kind, Time: now, Changed: now, Detail: detail, Subsystem: sub, Severity: severity})
	e.saveAlarms()
	a := e.alarms[len(e.alarms)-1]
	if _, ok := alarm.Lookup(kind); !ok {
		e.log.Error("an alarm kind nobody registered is raised as warning", "topic", "alarm", "kind", kind)
	}
	e.alarmEvent("alarm.raised", a, store.AuditEntry{Detail: detail})
}

func (e *Engine) saveAlarms() {
	var err error
	if len(e.alarms) == 0 {
		err = e.stateDir.Remove(alarmFile)
	} else {
		err = e.stateDir.Save(alarmFile, e.alarms)
	}
	if err != nil {
		e.log.Error("saving alarms", "error", err)
	}
}

// alarmLevel is the log level of an alarm's severity. slog has no notice or critical, so they sit
// between and above its four, where the log daemon reads them as notice and crit.
func alarmLevel(sev string) slog.Level {
	switch sev {
	case alarm.Info:
		return slog.LevelInfo + 2
	case alarm.Warning:
		return slog.LevelWarn
	case alarm.Critical:
		return slog.LevelError + 4
	}
	return slog.LevelError
}

// alarmEvent writes one audit entry and one log line for a raise, a clear or a change of severity.
// Not mustAudit: that raises an alarm on failure, which would come straight back.
func (e *Engine) alarmEvent(event string, a Alarm, en store.AuditEntry) {
	sev := alarm.SeverityOf(a.Kind, a.Severity)
	e.alarmChanged = e.now().UTC()
	en.Event, en.User, en.Via, en.Field, en.Path = event, "system", "system", a.Kind, alarm.ObjectOf(a.Kind)
	en.Result = "failed"
	if event == "alarm.cleared" {
		en.Result = "success"
	}
	if en.New == "" && event == "alarm.raised" {
		en.New = sev
	}
	if err := e.audit.Append(en); err != nil {
		e.log.Error("audit write failed", "event", event, "error", err)
	}
	e.bus.publish(Event{Kind: event, Time: e.alarmChanged, Path: alarm.ObjectOf(a.Kind), Data: map[string]any{"alarm": withSeverity(a, sev)}})
	if h := e.alarmHook.Load(); h != nil {
		ent, _ := alarm.Lookup(a.Kind)
		(*h)(AlarmEvent{Event: event, Kind: a.Kind, Severity: sev, Source: ent.Source, Detail: a.Detail, Raised: event != "alarm.cleared", Time: e.alarmChanged})
	}
	what := map[string]string{"alarm.raised": "alarm raised", "alarm.cleared": "alarm cleared", "alarm.severity": "alarm severity changed"}[event]
	e.log.Log(context.Background(), alarmLevel(sev), what, "topic", "alarm", "kind", a.Kind, "object", alarm.ObjectOf(a.Kind), "severity", sev, "detail", a.Detail)
}

func (e *Engine) clearAlarm(kind string) {
	e.alarmMu.Lock()
	defer e.alarmMu.Unlock()
	kept := e.alarms[:0:0]
	var gone *Alarm
	for _, a := range e.alarms {
		if a.Kind != kind {
			kept = append(kept, a)
		} else {
			a := a
			gone = &a
		}
	}
	if gone == nil {
		return
	}
	e.alarms = kept
	e.saveAlarms()
	e.alarmEvent("alarm.cleared", *gone, store.AuditEntry{Detail: kind})
}

// Alarms lists what needs an operator.
func (e *Engine) Alarms() []Alarm {
	e.alarmMu.Lock()
	defer e.alarmMu.Unlock()
	out := make([]Alarm, len(e.alarms))
	copy(out, e.alarms)
	return out
}

// Integrity is the result of checking the hash chains.
type Integrity struct {
	CommitLog *store.Break      `json:"commit-log,omitempty"`
	Audit     *store.AuditBreak `json:"audit,omitempty"`
	// TailMissing is set when the audit log mentions a commit newer than the log's
	// head. A chain can't show its own last link being deleted, and this can.
	TailMissing string `json:"tail-missing,omitempty"`
}

// OK reports whether both chains hold.
func (i Integrity) OK() bool { return i.CommitLog == nil && i.Audit == nil && i.TailMissing == "" }

// CheckIntegrity walks the hash chains, and raises an alarm on a break. The daemon
// runs it after boot rather than during, because reading the whole log must not delay
// the firewall coming up.
func (e *Engine) CheckIntegrity() (Integrity, error) {
	return e.CheckIntegrityCtx(context.Background())
}

// CheckIntegrityCtx is CheckIntegrity that stops when the context ends, with the context's error and no
// alarm: the daemon's walk is waited for at shutdown, so it never runs on an engine that is closing, and a
// walk cut short by a stop is not a walk that failed (A-4057).
func (e *Engine) CheckIntegrityCtx(ctx context.Context) (Integrity, error) {
	out, err := e.walkIntegrity(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return out, err
		}
		// A walk that fails is not a walk that found nothing: say that the chains are no longer
		// being checked, where an operator looks (A-1495).
		e.raiseAlarm("integrity-unchecked", "the commit log or audit log could not be read to check it: "+err.Error())
		return out, err
	}
	e.clearAlarm("integrity-unchecked")
	e.raiseIntegrity(out)
	e.verifyMu.Lock()
	e.verified, e.verifiedAt = out, e.now()
	e.verifyMu.Unlock()
	return out, nil
}

// IntegrityCacheTTL is how long VerifyIntegrity reuses a walk (A-1111).
const IntegrityCacheTTL = 30 * time.Second

// VerifyIntegrity is the check the API serves to a person: it needs the audit log's path, since it
// reports the log's state; it walks the logs at most once in IntegrityCacheTTL, however many ask; and
// it raises nothing, as a read must not change alarms or the audit log. The daemon's own check does.
func (e *Engine) VerifyIntegrity(a Actor) (Integrity, error) {
	if err := a.requirePath(PermRead, auditPath); err != nil {
		return Integrity{}, err
	}
	e.verifyMu.Lock()
	defer e.verifyMu.Unlock()
	if !e.verifiedAt.IsZero() && e.now().Sub(e.verifiedAt) < IntegrityCacheTTL {
		return e.verified, nil
	}
	out, err := e.walkIntegrity(context.Background())
	if err != nil {
		return out, err
	}
	e.verified, e.verifiedAt = out, e.now()
	return out, nil
}

func (e *Engine) walkIntegrity(ctx context.Context) (Integrity, error) {
	var out Integrity
	brk, err := e.commits.VerifyCtx(ctx)
	if err != nil {
		return out, err
	}
	out.CommitLog = brk
	// One pass over the audit log checks its chain and looks for commits the commit log lacks,
	// without loading it into memory or holding the lock an append needs.
	// The head is read after the scan, as a commit is in the log before the audit records it.
	recorded := 0
	ab, err := e.audit.VerifyEachCtx(ctx, func(en store.AuditEntry) {
		if en.Event == "commit.record" && en.Commit > recorded {
			recorded = en.Commit
		}
	})
	if err != nil {
		return out, err
	}
	out.Audit = ab
	if head := e.commits.Head(); recorded > head {
		out.TailMissing = fmt.Sprintf("the audit log records commit %d, and the log ends at %d", recorded, head)
	}
	return out, nil
}

// raiseIntegrity raises one alarm for everything the check found, as an alarm is one per kind.
func (e *Engine) raiseIntegrity(out Integrity) {
	var found []string
	if out.CommitLog != nil {
		found = append(found, fmt.Sprintf("commit log, revision %d: %s", out.CommitLog.Rev, out.CommitLog.Reason))
	}
	if out.Audit != nil {
		found = append(found, fmt.Sprintf("audit log, line %d: %s", out.Audit.Line, out.Audit.Reason))
	}
	if out.TailMissing != "" {
		found = append(found, out.TailMissing)
	}
	if len(found) > 0 {
		e.raiseAlarm("integrity", strings.Join(found, "; "))
	}
}

// Status summarises the engine. It never waits on an apply.
type Status struct {
	Running  int            `json:"running"`
	Head     int            `json:"head"`
	InFlight *int           `json:"in-flight,omitempty"`
	Safe     *SafeStatus    `json:"safe-mode,omitempty"`
	Confirm  *ConfirmStatus `json:"confirm,omitempty"`
	Alarms   []Alarm        `json:"alarms"`
	// Build is the image's version, and Instance an id made when the core started: a client that sees
	// either change reads everything again.
	Build    string `json:"build"`
	Instance string `json:"instance"`
	// Notices are messages for every open session, such as a reboot that is counting down. They
	// are shown as they come and kept until they end.
	Notices []Notice `json:"notices,omitempty"`
}

// StatusNow returns the summary.
func (e *Engine) StatusNow() Status {
	rev, _ := e.Running()
	s := Status{Running: rev, Head: e.commits.Head(), Safe: e.SafeModeStatus(), Confirm: e.ConfirmStatusNow(), Alarms: e.Alarms(), Notices: e.Notices(), Build: e.Build(), Instance: e.Instance()}
	if r, ok := e.commits.InFlight(); ok {
		s.InFlight = &r
	}
	return s
}

// Housekeep prunes history beyond the retention limit, then removes secrets that no
// retained commit, candidate or managed value uses. A revision is kept while a guard
// or a candidate still needs it.
func (e *Engine) Housekeep(ctx context.Context, secretMinAge time.Duration) error {
	e.pruneAudit()
	e.tokenAlarms() // tokens near their end come and go with the clock, not only with commits
	// The retained revisions' secret references are read first, without the commit lock: decoding
	// every snapshot under it held commits and reconcile passes for a second at 2000 revisions on a
	// desktop. What's read is kept, so only new revisions are decoded after that.
	for _, r := range e.commits.Revisions() {
		e.revisionRefs(r, false) // a failure is tried again, and returned, under the lock
	}
	if err := e.acquire(ctx); err != nil {
		return err
	}
	defer e.release()
	head := e.commits.Head()
	keepFrom := e.historyKeepFrom(head)
	rev, _ := e.Running()
	keepFrom = min(keepFrom, rev)
	e.guardMu.Lock()
	if g := e.guard.Safe; g != nil {
		keepFrom = min(keepFrom, g.Checkpoint)
	}
	if g := e.guard.Confirm; g != nil {
		keepFrom = min(keepFrom, g.Previous)
	}
	e.guardMu.Unlock()
	e.candMu.Lock()
	cands := make([]*candidate, 0, len(e.candidates))
	for _, c := range e.candidates {
		cands = append(cands, c)
	}
	e.candMu.Unlock()
	keep := map[string]bool{}
	for _, c := range cands {
		c.mu.Lock()
		keepFrom = min(keepFrom, c.base)
		keepSecretRefs(e, keep, c.changes)
		// A step back or forward may hold a reference the changes do not (a secret set and then undone is
		// named only by the redo step), and the redo must find it.
		for _, steps := range [][]changeStep{c.undo, c.redo} {
			for _, st := range steps {
				keepSecretRefs(e, keep, Changes(st.rows))
				keepFrom = min(keepFrom, st.base) // an undo goes back to it (A-2933)
			}
		}
		c.mu.Unlock()
	}
	if first := e.commits.First(); keepFrom > first && first > 0 {
		before := first
		if err := e.commits.Prune(keepFrom); err != nil {
			return err
		}
		// A pruned revision must stop being reachable through the cache as well, or a
		// rollback could reach a config whose secrets are about to go.
		e.cfgMu.Lock()
		for rev := range e.cfgCache {
			if rev < keepFrom {
				delete(e.cfgCache, rev)
			}
		}
		e.cfgMu.Unlock()
		e.refsMu.Lock()
		for rev := range e.revRefs {
			if rev < keepFrom {
				delete(e.revRefs, rev)
			}
		}
		e.refsMu.Unlock()
		e.mustAudit(store.AuditEntry{Event: "history.prune", User: "system", Via: "system", Result: "success",
			Detail: fmt.Sprintf("removed revisions %d to %d", before, keepFrom-1)})
	}
	for _, r := range e.commits.Revisions() {
		refs, err := e.revisionRefs(r, true)
		if err != nil {
			// An unreadable revision might refer to anything, so nothing can safely
			// be removed this time.
			return fmt.Errorf("revision %d: %w", r, err)
		}
		for _, ref := range refs {
			keep[ref] = true
		}
	}
	e.managedSecretRefs(keep)
	e.dynamicSecretRefs(keep)
	_, running := e.Running()
	e.pruneTOTP(running)
	if err := e.totpSecretRefs(keep); err != nil {
		// Unreadable enrolments might refer to anything, so nothing is removed this time.
		return fmt.Errorf("TOTP enrolments: %w", err)
	}
	removed, err := e.secrets.CollectGarbage(keep, secretMinAge)
	for _, ref := range removed {
		en := store.AuditEntry{Event: "secret.remove", User: "system", Via: "system", Result: "success", New: ref}
		e.mustAudit(en)
	}
	return err
}

// revisionRefs is a retained revision's secret references, decoded once and kept. Decoding goes
// past the config cache, which a pass over every revision would only churn. locked says the caller
// holds the commit lock, for a test's probe.
func (e *Engine) revisionRefs(rev int, locked bool) ([]string, error) {
	d, err := e.revisionData(rev, locked)
	if err != nil {
		return nil, err
	}
	return d.refs, nil
}

// revData is what is kept of a retained revision: its secret references, and an index of the secret values
// by path and field and of the named secrets, so the two questions that walk every revision (a named
// secret's status, and whether a reference is the value of a field somewhere in history) read it and decode
// nothing.
type revData struct {
	refs   []string
	values map[string]map[string]bool // keyed by revValueKey: the values a secret field held
	named  map[string]string          // a named secret's row id: its value
}

func revValueKey(path, field string) string { return path + "|" + field }

// revisionData is revisionRefs and the index, decoded once and kept.
func (e *Engine) revisionData(rev int, locked bool) (*revData, error) {
	e.refsMu.Lock()
	d, ok := e.revRefs[rev]
	e.refsMu.Unlock()
	if ok {
		return d, nil
	}
	if locked {
		e.Probe("housekeep:decode-locked")
	}
	cfg := schema.EmptyConfig()
	if rev != 0 {
		rec, err := e.commits.Record(rev)
		if err != nil {
			return nil, err
		}
		e.decodes.Add(1)
		c, problems, err := store.DecodeRecordConfig(e.reg, rec)
		if err != nil {
			return nil, err
		}
		if len(problems) > 0 {
			return nil, &Error{Kind: ErrInvalid, Problems: problems}
		}
		cfg = c
	}
	d = &revData{refs: cfg.SecretRefs(e.reg), values: map[string]map[string]bool{}, named: map[string]string{}}
	for _, p := range cfg.Paths() {
		o := e.reg.Object(p)
		if o == nil {
			continue
		}
		for _, r := range cfg.Rows(p) {
			for _, name := range r.Names() {
				if f := o.Field(name); f != nil && f.Secret() {
					if v := r.Get(name).Str(); v != "" {
						k := revValueKey(p, name)
						if d.values[k] == nil {
							d.values[k] = map[string]bool{}
						}
						d.values[k][v] = true
					}
				}
			}
			if p == schema.NamedSecretPath {
				d.named[r.ID] = r.Get("value").Str()
			}
		}
	}
	e.refsMu.Lock()
	if e.revRefs == nil {
		e.revRefs = map[int]*revData{}
	}
	e.revRefs[rev] = d
	e.refsMu.Unlock()
	return d, nil
}

// RaiseAlarm raises an alarm for a subsystem outside a commit, such as a trigger's alarm action or
// its change limit. The same kind and detail twice is one alarm.
func (e *Engine) RaiseAlarm(kind, detail string) { e.raiseAlarm(kind, detail) }

func orDash(s string) string {
	if s == "" {
		return "unset"
	}
	return s
}

// keepSecretRefs adds the secrets that rows name to keep.
func keepSecretRefs(e *Engine, keep map[string]bool, rows map[schema.RowKey]*RowChange) {
	for key, ch := range rows {
		if ch == nil {
			continue
		}
		o := e.reg.Object(key.Path)
		if o == nil {
			continue
		}
		for name, v := range ch.Set {
			if f := o.Field(name); f != nil && f.Secret() && !v.IsZero() {
				keep[v.Str()] = true
			}
		}
	}
}

// AlarmsFor is the alarms an actor may read: the same as the /system/health view, which an actor with path
// rules reads only where they allow it. One that may not gets none, and the counts (AlarmCounts) are all it
// is told.
func (e *Engine) AlarmsFor(a Actor) []Alarm {
	if !a.CanRead(system.HealthPath) {
		return []Alarm{}
	}
	return e.Alarms()
}

// StatusFor is StatusNow with the alarms held to what the actor may read.
func (e *Engine) StatusFor(a Actor) Status {
	s := e.StatusNow()
	if !a.CanRead(system.HealthPath) {
		s.Alarms = nil
	}
	return s
}

// finishAfterOutcome does, for a commit whose outcome was written and whose steps after it were cut
// short by a crash, what finish would have done. The note is written before the outcome and
// removed after the steps, so one found here means they are owed; with no applied outcome the commit
// never reached them, and boot's resolution of it will write its own note.
func (e *Engine) finishAfterOutcome() {
	var n postSteps
	found, err := e.stateDir.Load(postStepsFile, &n)
	if err != nil {
		e.log.Error("reading the note of what follows an outcome", "error", err)
		return
	}
	if !found {
		e.settleOwed()
		return
	}
	defer e.settleOwed()
	if e.commits.Status(n.Rev) == store.Applied {
		prev, perr := e.configAt(n.Parent)
		next, nerr := e.configAt(n.Rev)
		if perr != nil || nerr != nil {
			e.log.Error("finishing what follows a commit's outcome", "rev", n.Rev, "parent", perr, "rev-error", nerr)
			return
		}
		e.log.Warn("finishing what followed a commit's outcome, cut short by a restart", "rev", n.Rev)
		e.afterOutcome(prev, next, n.Session, nil)
	}
	if err := e.stateDir.Remove(postStepsFile); err != nil {
		e.log.Error("removing the note of what follows an outcome", "error", err)
	}
}
