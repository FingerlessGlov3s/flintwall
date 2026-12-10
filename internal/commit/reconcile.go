package commit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/paging"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/schema/tool"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/termsafe"
)

// ReconcileResult says what one pass found and did.
type ReconcileResult struct {
	Cause string        `json:"cause"`
	Ops   []recon.Op    `json:"ops"`
	Drift []recon.Drift `json:"drift,omitempty"`
	// Failed and Skipped are what the pass couldn't apply: each subsystem that failed, and each part
	// skipped because of one, while the rest was put right (A-1358).
	Failed  []string     `json:"failed,omitempty"`
	Skipped []recon.Skip `json:"skipped,omitempty"`
}

// compileRunning gives desired state for the running revision. Only a caller holding the
// lock may keep the numbers it allocates, as Commit replaces the allocator's whole state with
// what Resolve read. A reader needs nothing new: running rows have theirs already.
func (e *Engine) compileRunning(ctx context.Context, keep bool) (recon.States, error) {
	_, cfg := e.Running()
	al, err := e.ids.Resolve(e.idsNeeded(cfg))
	if err != nil {
		return nil, err
	}
	if keep {
		if err := e.ids.Commit(al); err != nil {
			return nil, err
		}
	}
	eff := e.runningEffective(cfg, al)
	e.graph.Prepare(ctx, eff)
	return e.graph.Compile(eff)
}

// Reconcile makes the kernel match the running revision, with no commit. The state watcher
// calls it when something changes, and on a timer, so an interface that returns gets its
// addresses back, and something undone by hand is put back and logged as drift. It takes
// the same lock as a commit, and does nothing in the failsafe state, which only an
// operator's commit leaves (A-20).
func (e *Engine) Reconcile(ctx context.Context, cause string) (*ReconcileResult, error) {
	// Before anything else, and in the failsafe state too: a root login is audited whatever
	// the kernel's state (A-413).
	e.takeAudit()
	t0 := time.Now()
	if err := e.acquire(ctx); err != nil {
		return nil, err
	}
	defer e.release()
	res := &ReconcileResult{Cause: cause, Ops: []recon.Op{}}
	if e.hasAlarm("failsafe") {
		return res, nil
	}
	// Where a slow pass goes, said in the log (A-777): the wait for the engine, compile, and each
	// subsystem's read, apply, verify and alerts over a tenth of a second.
	tm := &passTimes{wait: time.Since(t0)}
	defer tm.report(e.log, cause, t0)
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.opts.ApplyTimeout)
	defer cancel()
	actx = recon.WithTiming(actx, tm.add)
	tc := time.Now()
	desired, err := e.compileRunning(actx, true)
	tm.compile = time.Since(tc)
	if err != nil {
		e.raiseAlarm("reconcile", "compile: "+err.Error())
		return nil, err
	}
	// From here on the reads are a pass's, against what this pass compiled: a subsystem may read only
	// what that and its own record need (A-1360). A commit's context has no such mark.
	actx = recon.WithPass(actx, desired)
	actual, err := e.graph.ReadActual(actx)
	if err != nil {
		e.raiseAlarm("reconcile", "reading the kernel: "+err.Error())
		return nil, err
	}
	plan := e.graph.MakePlan(desired, actual)
	res.Ops = nonNilOps(plan.Ops())
	var applyErr error
	if !plan.Empty() {
		follows := recon.FollowsFrom(ctx)
		for _, op := range res.Ops {
			switch {
			case strings.HasPrefix(cause, recon.CheckCausePrefix):
				// A route or peer a check holds out, or lets back in, moves as its check says: the plan working.
				e.log.Info("a check changed, so what follows it moves", "cause", cause, "op", op.String())
			case op.Follows != "":
				// The op says it is the plan following something that moves by design, whatever woke the pass (A-5405).
				e.log.Info("following a change of our own, not drift", "follows", op.Follows, "cause", cause, "op", op.String())
			case follows != "":
				// A pass a WAN client asked for once it published what it holds now, such as a lease (A-5406).
				e.log.Info("following a change of our own, not drift", "follows", follows, "cause", cause, "op", op.String())
			default:
				e.log.Warn("drift: putting it back", "cause", cause, "op", op.String())
			}
		}
		// As at a restore, a subsystem that fails alone is held closed and the rest put right (M13-8):
		// a reconcile is how one held closed at boot comes back once whatever stopped it has gone. Unlike
		// a restore, any other failure doesn't end the pass either: only what follows the subsystem that
		// failed is skipped, and the rest is still repaired, so one refusal that persists can't hold back
		// every later subsystem (A-1358). A commit's apply still stops at the first failure (Apply).
		alone, err := e.graph.ApplyReconcile(actx, plan, nil)
		skipped := map[string]bool{}
		var pe *recon.PassError
		if errors.As(err, &pe) {
			for _, f := range pe.Failed {
				res.Failed = append(res.Failed, f.Error())
			}
			res.Skipped = pe.Skipped
			for _, s := range pe.Skipped {
				skipped[s.Subsystem] = true
			}
		} else if err != nil {
			res.Failed = []string{err.Error()}
		}
		e.holdAloneExcept(actx, alone, skipped)
		if err != nil {
			applyErr = err
			// The alarm names every failure and every skip: nothing left out is silent.
			e.raiseAlarm("reconcile", err.Error())
			e.mustAudit(store.AuditEntry{Event: "drift.repair", User: "system", Via: "system", Result: "failed", Detail: cause + ": " + err.Error()})
			if actx.Err() != nil {
				// Out of time: reading back now would only report the timeout as drift.
				return res, err
			}
		} else {
			e.mustAudit(store.AuditEntry{Event: "drift.repair", User: "system", Via: "system", Result: "success",
				Detail: fmt.Sprintf("%s: %d changes, first: %s", cause, len(res.Ops), res.Ops[0].String())})
			e.bus.publish(Event{Kind: "drift.repair", Time: e.now().UTC(), Detail: res.Ops[0].String()})
		}
	} else {
		// Nothing to put right: whatever was held closed matches its config again.
		e.holdAlone(actx, nil)
	}
	if applyErr == nil {
		e.clearAlarm("reconcile")
	}
	// After a partial failure too: what was put right is read back, and the alerts and drift of the
	// whole box are brought up to date, the failed and skipped parts' drift included. A pass that applied
	// nothing compares against what it has just read, where a subsystem can (A-4601): the truth is the
	// same read, and the kernel is not read twice every period.
	res.Drift = e.graph.VerifyPass(actx, desired, actual, plan)
	e.updateAlerts(actx, desired)
	e.noteDrift(actx, res.Drift, desired)
	// A clean pass is a chance to finish a removal an earlier settle could not. A pass that
	// failed or left drift tells nobody anything is final.
	if applyErr == nil && len(res.Drift) == 0 {
		e.settleRemovals(actx)
	}
	// A key recovered since boot (A-500) clears the alarm boot raised.
	if e.hasAlarm("secrets") {
		e.checkSecretKey()
	}
	return res, applyErr
}

// takeAudit moves what subsystems saw happen outside the core, such as root's SSH logins
// recorded by the login helper, into the audit log (A-413). Records that can't be read or
// written stay where they are for the next take, with an alarm until one works.
func (e *Engine) takeAudit() {
	if e.graph == nil {
		return
	}
	e.flushDeferred()
	e.takeMu.Lock()
	defer e.takeMu.Unlock()
	var failed []string
	for _, b := range e.graph.TakeAudit() {
		if b.Err != nil {
			failed = append(failed, b.Subsystem+": "+b.Err.Error())
			continue
		}
		written := true
		for _, r := range b.Records {
			entry := store.AuditEntry{Time: r.Time, Event: r.Event, User: r.User, Via: r.Via, Source: r.Source, Result: r.Result, Detail: r.Detail}
			if err := e.audit.Append(entry); err != nil {
				failed = append(failed, b.Subsystem+": the audit log can't be written: "+err.Error())
				written = false
				break
			}
		}
		if written && b.Done != nil {
			if err := b.Done(); err != nil {
				// They're in the log, and will be again next time: a repeat, never a loss.
				failed = append(failed, b.Subsystem+": the records taken can't be removed, so they'll be repeated: "+err.Error())
			}
		}
	}
	if len(failed) > 0 {
		detail := strings.Join(failed, "; ")
		e.log.Error("taking audit records", "error", detail)
		if !e.hasAlarmDetail("audit-records", detail) {
			e.clearAlarm("audit-records")
			e.raiseAlarm("audit-records", detail)
		}
		return
	}
	e.clearAlarm("audit-records")
}

func (e *Engine) hasAlarm(kind string) bool {
	for _, a := range e.Alarms() {
		if a.Kind == kind {
			return true
		}
	}
	return false
}

// accountsRootLogin is the accounts subsystem's alarm while root-login=key (A-414).
const accountsRootLogin = "root-login"

// legacySubsystemAlarm says an alarm saved before alarms carried their source (Alarm.Subsystem) was a
// subsystem's. The list is frozen: an alarm raised from Alerts now carries the flag itself, so a
// new subsystem's kind needs no entry here. It was
// a subsystem's, raised from its Alerts and cleared once it no longer reports it. HA's (ha-*) were missing, so every HA alarm stayed raised once raised: on the lab,
// ha-sync-link-down from before the peer first connected was still up with the peer up. BIRD's
// (bgp-*, bird-*, ospf-*), the log daemon's and NPTv6's were missing too, and containers' (container-*)
// when M13 met this check at merge.
func legacySubsystemAlarm(kind string) bool {
	k := kind
	return k == accountsRootLogin || strings.HasPrefix(k, "ha-") || strings.HasPrefix(k, "bgp-") || strings.HasPrefix(k, "bird-") || strings.HasPrefix(k, "ospf-") || k == "log-drops" || strings.HasPrefix(k, "logd-") || strings.HasPrefix(k, "nptv6-") || strings.HasPrefix(k, "sshd-") || strings.HasPrefix(k, "alias-feed-failed:") || strings.HasPrefix(k, "alias-set-wrong:") || strings.HasPrefix(k, "alias-hostname-failed:") || k == "connection-log-write-failed" || k == "connection-log-helper" || strings.HasPrefix(k, "alias-saved-data:") || strings.HasPrefix(k, "ip-database-") || k == "conntrack-early-drop" || k == "conntrack-full" || strings.HasPrefix(k, "ipv6-mtu:") || strings.HasPrefix(k, "terminal:") || strings.HasPrefix(k, "wireguard-loop:") || strings.HasPrefix(k, "set-size:") || strings.HasPrefix(k, "masquerade-no-address:") || strings.HasPrefix(k, "helper-parameter:") || k == "conntrack-expect-full" || k == "dns-down" || strings.HasPrefix(k, "dns.lease-name.conflict:") || strings.HasPrefix(k, "dns-blocklist-failed:") || strings.HasPrefix(k, "ra-other-router:") || strings.HasPrefix(k, "mdns-") || strings.HasPrefix(k, "snmp-") || strings.HasPrefix(k, "ntp-") || strings.HasPrefix(k, "disk-") || strings.HasPrefix(k, "certificate-") || strings.HasPrefix(k, "ppp-hook-missing:") || strings.HasPrefix(k, "pool-") || strings.HasPrefix(k, "dhcp-server-") || strings.HasPrefix(k, "dhcp-relay-") || strings.HasPrefix(k, "master-key-") || strings.HasPrefix(k, "backup-") || strings.HasPrefix(k, "container-") || strings.HasPrefix(k, "dad-failed:")
}

// updateAlerts raises what the subsystems report and clears what they stopped reporting. An alert
// that says it holds a family of kinds (it could not read its backend) keeps that family's alarms
// raised and marks them not read since, rather than reading silence as health (A-1417). A new detail
// for a raised kind is the same alarm (A-1415).
func (e *Engine) updateAlerts(ctx context.Context, desired recon.States) {
	want := map[string]recon.Alert{}
	var holds []string
	for _, a := range e.graph.Alerts(ctx, desired) {
		holds = append(holds, a.Hold...)
		// An alert with no kind only holds: a source that could not be read keeps the alarms it raised
		// before, as they are, and raises nothing of its own.
		if a.Kind == "" {
			continue
		}
		want[a.Kind] = a
	}
	raised := map[string]bool{}
	for _, a := range e.Alarms() {
		if a.Subsystem {
			raised[a.Kind] = true
		}
	}
	capped := capAlerts(want, raised)
	held := func(kind string) bool {
		return slices.ContainsFunc(holds, func(p string) bool { return strings.HasPrefix(kind, p) })
	}
	for _, a := range e.Alarms() {
		if !a.Subsystem {
			continue
		}
		if _, keep := want[a.Kind]; keep {
			continue
		}
		// Left out by the cap, not cleared by its condition: it stays as it is.
		if capped[a.Kind] {
			continue
		}
		if held(a.Kind) {
			e.markNotRead(a.Kind)
			continue
		}
		e.clearAlarm(a.Kind)
		e.log.Info("alert cleared", "kind", a.Kind)
	}
	for kind, w := range want {
		e.raiseAlarmFrom(kind, w.Detail, true, w.Severity)
	}
}

// MaxAlarmsPerPrefix is the most alarms of one family of kinds (the kinds that share what comes
// before the colon) the engine raises at once. A name a host on a served segment can choose must not
// make an alarm, an audit entry, a rewrite of the alarm file and a trap each; past the cap the family
// is one more alarm that says how many were left out.
const MaxAlarmsPerPrefix = 32

// capAlerts holds each prefix of kinds to MaxAlarmsPerPrefix and adds the alarm that says some were not
// raised. The alarms already raised keep their places, then new ones take the rest by name, so a host
// that names a kind which sorts early cannot push out an alarm that stands. It returns the
// kinds it left out, which are not to be cleared: their conditions still hold.
func capAlerts(want map[string]recon.Alert, raised map[string]bool) map[string]bool {
	left := map[string]bool{}
	byPrefix := map[string][]string{}
	for kind := range want {
		if i := strings.Index(kind, ":"); i > 0 {
			byPrefix[kind[:i+1]] = append(byPrefix[kind[:i+1]], kind)
		}
	}
	for prefix, kinds := range byPrefix {
		if len(kinds) <= MaxAlarmsPerPrefix {
			continue
		}
		sort.Slice(kinds, func(i, j int) bool {
			if raised[kinds[i]] != raised[kinds[j]] {
				return raised[kinds[i]]
			}
			return kinds[i] < kinds[j]
		})
		for _, k := range kinds[MaxAlarmsPerPrefix:] {
			delete(want, k)
			left[k] = true
		}
		name := "alarm-capped:" + strings.TrimSuffix(prefix, ":")
		want[name] = recon.Alert{Kind: name, Detail: fmt.Sprintf("%d alarms of kind %s were reported and only the first %d are raised; the rest are left out until some clear", len(kinds), prefix, MaxAlarmsPerPrefix)}
	}
	return left
}

// markNotRead notes that the alarm's source could not be read, from the first time it could not.
func (e *Engine) markNotRead(kind string) {
	e.alarmMu.Lock()
	defer e.alarmMu.Unlock()
	for i := range e.alarms {
		if e.alarms[i].Kind == kind && e.alarms[i].NotReadSince.IsZero() {
			e.alarms[i].NotReadSince = e.now().UTC()
			e.saveAlarms()
		}
	}
}

func (e *Engine) hasAlarmDetail(kind, detail string) bool {
	detail = termsafe.Clean(detail)
	for _, a := range e.Alarms() {
		if a.Kind == kind && a.Detail == detail {
			return true
		}
	}
	return false
}

// DriftEntry is one row of /system/drift.
type DriftEntry struct {
	Object   string    `json:"object"`
	Field    string    `json:"field,omitempty"`
	Expected string    `json:"expected"`
	Actual   string    `json:"actual"`
	Owner    string    `json:"owner"`
	Since    time.Time `json:"since"`
}

// noteDrift records what's different now, keeping when each difference was first seen, so
// "since" means what it says.
func (e *Engine) noteDrift(ctx context.Context, drift []recon.Drift, desired recon.States) {
	entries := make([]DriftEntry, 0, len(drift))
	for _, d := range drift {
		if d.Follows != "" {
			// A difference the plan follows (a route held out by its own check) is the state asked for, not
			// drift: it is not listed and never raises drift-standing (A-5433).
			continue
		}
		entries = append(entries, DriftEntry{Object: d.Object, Field: d.Field, Expected: d.Want, Actual: d.Got, Owner: d.Subsystem})
	}
	for _, d := range e.graph.Foreign(ctx, desired) {
		entries = append(entries, DriftEntry{Object: d.Object, Field: d.Field, Expected: d.Want, Actual: d.Got, Owner: "external"})
	}
	now := e.now().UTC()
	rev, _ := e.Running()
	e.driftMu.Lock()
	defer e.driftMu.Unlock()
	e.driftAt, e.driftRev = now, rev
	first := map[string]time.Time{}
	for _, old := range e.drift {
		first[old.Object+"\x00"+old.Field] = old.Since
	}
	for i := range entries {
		if t, ok := first[entries[i].Object+"\x00"+entries[i].Field]; ok {
			entries[i].Since = t
		} else {
			entries[i].Since = now
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Object+entries[i].Field < entries[j].Object+entries[j].Field })
	e.drift = entries
}

// Drift returns what's different now, from a fresh look at the kernel.
func (e *Engine) Drift(ctx context.Context) ([]DriftEntry, error) {
	// Under the lock a commit and a reconcile pass hold: compiling calls every subsystem's Prepare and
	// Desired and verifying calls every Verify, and they are written for passes that don't overlap
	// (one reads what its Apply is writing). It waits behind an apply, and gives up when ctx ends.
	if err := e.acquire(ctx); err != nil {
		return nil, err
	}
	defer e.release()
	desired, err := e.compileRunning(ctx, false)
	if err != nil {
		return nil, err
	}
	e.noteDrift(ctx, e.graph.Verify(ctx, desired), desired)
	e.driftMu.Lock()
	defer e.driftMu.Unlock()
	return append([]DriftEntry(nil), e.drift...), nil
}

// RecentDrift is the drift a read of the kernel noted no longer than maxAge ago, against the revision
// running now: the periodic reconcile pass notes it every period, so a reader on a timer of its own (the
// health check) takes that and does not read the whole kernel again beside it (A-4602). With no such
// reading (the failsafe state, where a pass reads nothing, a commit since, or a pass overdue) it is a
// fresh look, as Drift is.
func (e *Engine) RecentDrift(ctx context.Context, maxAge time.Duration) ([]DriftEntry, error) {
	rev, _ := e.Running()
	now := e.now().UTC()
	e.driftMu.Lock()
	if !e.driftAt.IsZero() && e.driftRev == rev && now.Sub(e.driftAt) <= maxAge && !now.Before(e.driftAt) {
		out := append([]DriftEntry(nil), e.drift...)
		e.driftMu.Unlock()
		return out, nil
	}
	e.driftMu.Unlock()
	return e.Drift(ctx)
}

// ViewRows answers a read-only view. /system/drift is the engine's own. The others come
// from the subsystem that owns the path.
func (e *Engine) ViewRows(ctx context.Context, a Actor, path string, query map[string]string) ([]map[string]any, error) {
	// A log read counts against this user's share of the log-read pool (A-3770).
	ctx = logd.WithUser(ctx, a.User)
	rows, err := e.viewRows(ctx, a, path, query)
	if err != nil {
		return rows, err
	}
	e.deriveViewKeys(path, rows)
	e.publishedKernelRows(path, rows)
	rows = withholdLog(ctx, a, path, rows)
	e.checkViewRows(path, rows)
	return rows, nil
}

// withholdLog leaves out of the log's rows the ones the actor may not read, and counts them for the caller that asked.
func withholdLog(ctx context.Context, a Actor, path string, rows []map[string]any) []map[string]any {
	if path != system.LogPath {
		return rows
	}
	rows, n := WithheldLogRows(a, rows)
	if p, ok := ctx.Value(withheldKey{}).(*int); ok {
		*p += n
	}
	return rows
}

// deriveViewKeys gives each row of a view that is named by several fields its id, the fields joined by a comma
// (A-4020): the key a page's cursor holds is made of what does not change while the row exists.
func (e *Engine) deriveViewKeys(path string, rows []map[string]any) {
	o := e.reg.Object(path)
	if o == nil || len(o.ViewKeyFrom) == 0 {
		return
	}
	for i, r := range rows {
		c := make(map[string]any, len(r)+1) // a producer may hand out rows it keeps
		for k, v := range r {
			c[k] = v
		}
		c["id"] = joinKey(r, o.ViewKeyFrom)
		rows[i] = c
	}
}

func joinKey(r map[string]any, from []string) string {
	var b strings.Builder
	for i, f := range from {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprint(&b, r[f])
	}
	return b.String()
}

// withheldKey carries a count of the rows a view left out, for the page to say.
type withheldKey struct{}

// CountWithheld gives a context in which ViewRows counts the rows it leaves out for the caller,
// and the count it writes to.
func CountWithheld(ctx context.Context) (context.Context, *int) {
	n := new(int)
	return context.WithValue(ctx, withheldKey{}, n), n
}

// WithheldTopics are the log topics only a holder of backup-secrets reads (A-3937): a container's output can
// hold the secrets the box passes in, which its logs action already needs backup-secrets for (A-3506).
var WithheldTopics = []string{"container"}

// WithheldLogRows leaves out of log rows those of a topic in WithheldTopics, for an actor without
// backup-secrets, and says how many it left out.
func WithheldLogRows(a Actor, rows []map[string]any) ([]map[string]any, int) {
	if a.Can(PermSecrets) || a.Via == "system" {
		return rows, 0
	}
	out := rows[:0:0]
	n := 0
	for _, r := range rows {
		if t, _ := r["topic"].(string); slices.Contains(WithheldTopics, t) {
			n++
			continue
		}
		out = append(out, r)
	}
	return out, n
}

// checkViewRows holds a view's rows to the types its columns declare, as a status read is held (A-3462).
func (e *Engine) checkViewRows(path string, rows []map[string]any) {
	o := e.reg.Object(path)
	if o == nil || !o.View {
		return
	}
	for i, r := range rows {
		if out, faults := e.checkStatus(o, r); out != nil {
			rows[i] = withFaults(out, faults)
		}
	}
}

func (e *Engine) viewRows(ctx context.Context, a Actor, path string, query map[string]string) ([]map[string]any, error) {
	if err := a.requirePath(PermRead, path); err != nil {
		return nil, err
	}
	if path == system.SessionPath {
		return e.sessionRows(), nil
	}
	if path == system.AllocationPath {
		return e.allocationRows(), nil
	}
	if path == system.HealthPath {
		return e.healthRows(), nil
	}
	if path == system.HealthHistoryPath {
		return e.healthHistory(query)
	}
	if path == system.StaleLiteralsPath {
		return e.staleLiteralRows(a), nil
	}
	if path == "/system/drift" {
		list, err := e.Drift(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]map[string]any, 0, len(list))
		for _, d := range list {
			obj := d.Object
			if d.Field != "" {
				obj += " " + d.Field
			}
			out = append(out, map[string]any{"object": obj, "expected": d.Expected, "actual": d.Actual, "owner": d.Owner, "since": schema.FormatTime(d.Since)})
		}
		return out, nil
	}
	var rows []map[string]any
	var ok bool
	var err error
	if path == fwschema.HistoryPath {
		// The History is the core's own merge of two views (fwhistory.go).
		rows, err = e.historyRows(ctx, a, query)
		ok = true
	} else {
		rows, ok, err = e.graph.View(ctx, path, query)
	}
	if errors.Is(err, recon.ErrViewTooBig) {
		return nil, refuse(ErrInvalid, "E-VIEW-SIZE", "view-size", path, err.Error())
	}
	if errors.Is(err, recon.ErrViewChanging) {
		return nil, refuse(ErrConflict, "E-VIEW-CHANGING", "view-changing", path, err.Error())
	}
	var ae *recon.ArgError
	if errors.As(err, &ae) {
		return nil, refuseField(ErrInvalid, orCode(ae.Code, "E-QUERY"), "argument", path, ae.Arg, ae.Msg)
	}
	// What the view reads is not running (logd not answering a log read): 503 with the view's own
	// code and words, not an internal error (A-3780).
	var ue *recon.UnavailableError
	if errors.As(err, &ue) {
		return nil, refuse(ErrUnavailable, orCode(ue.Code, "E-VIEW"), "unavailable", path, ue.Msg)
	}
	// The caller is over its own share (a log read at its user's share): 429 with the words (A-3890).
	var be *recon.BusyError
	if errors.As(err, &be) {
		return nil, refuse(ErrRateLimited, orCode(be.Code, "E-VIEW"), "busy", path, be.Msg)
	}
	if err != nil {
		return nil, err
	}
	if !ok {
		return []map[string]any{}, nil
	}
	return rows, nil
}

// ViewPage is ViewRows for one page of it: a view that can keep only the page while it reads (the route
// view) does, and any other is read whole and paged here, by the same cursor (A-3477).
func (e *Engine) ViewPage(ctx context.Context, a Actor, path string, query map[string]string, q paging.Query, key string) (res paging.Result, err error) {
	withheld := 0
	defer func() { res.Withheld = withheld }()
	ctx2, pr := recon.WithPageRequest(context.WithValue(ctx, withheldKey{}, &withheld), q, key)
	rows, err := e.ViewRows(ctx2, a, path, query)
	if err != nil {
		return paging.Result{}, err
	}
	if pr.Done {
		if path == system.LogPath {
			// A view that paged itself handed its page here, past ViewRows's filter.
			var n int
			pr.Result.Rows, n = WithheldLogRows(a, pr.Result.Rows)
			withheld += n
		}
		e.checkViewRows(path, pr.Result.Rows)
		return pr.Result, nil
	}
	return paging.Page(rows, q, key)
}

// HasView reports whether a path answers a kernel view as well as its rows.
func (e *Engine) HasView(ctx context.Context, path string) bool {
	_, ok, _ := e.graph.View(ctx, path, map[string]string{"probe": "1"})
	return ok
}

// checkDeclaredArgs refuses an action's arguments that the declaration does not name or whose type
// does not take them. It says nothing of required arguments, which the general path asks for.
func checkDeclaredArgs(o *schema.Object, path, name string, args map[string]any) error {
	var decl *schema.Action
	for i := range o.Actions {
		if o.Actions[i].Name == name {
			decl = &o.Actions[i]
		}
	}
	if decl == nil {
		return nil
	}
	for k, v := range args {
		if v == nil {
			continue // an argument given as null is one not given
		}
		var f *schema.Field
		for i := range decl.Args {
			if decl.Args[i].Name == k {
				f = &decl.Args[i]
			}
		}
		if f == nil {
			return refuseField(ErrInvalid, "E-UNKNOWN", "unknown-field", path, k, "this action has no such argument")
		}
		if _, err := f.Type.Normalize(v); err != nil {
			return refuseField(ErrInvalid, "E-TYPE", "type", path, k, hideSecretText(*decl, args, err.Error()))
		}
	}
	return nil
}

// RunAction carries out an action on a row, or on a whole path with an empty selector.
func (e *Engine) RunAction(ctx context.Context, a Actor, path, selector, name string, args map[string]any) (map[string]any, error) {
	o, err := e.object(path)
	if err != nil {
		return nil, err
	}
	// What the engine handles itself is checked against the declaration first, as the rest is: an
	// argument that is not declared, or of the wrong type, is refused whichever code would run it
	// An action the object does not declare is left to the code that knows it.
	if err := checkDeclaredArgs(o, path, name, args); err != nil {
		return nil, err
	}
	// What the declaration says of the selector and the caller holds for every action, those the engine
	// runs itself included, so what a client reads is what is enforced.
	if err := e.declaredRefusal(a, o, path, selector, name); err != nil {
		return nil, err
	}
	if path == system.ShellPath && name == "command" {
		cmd, _ := args["command"].(string)
		return e.RunShellCommand(ctx, a, cmd)
	}
	if o.Personal {
		return e.personalAction(a, path, name)
	}
	if path == system.RebootPath {
		return e.reboot(ctx, a, name, args)
	}
	if path == system.AuditPath && (name == "verify" || name == "print" || name == "export") {
		out, err := e.auditAction(a, name, args)
		if err == nil && name == "export" {
			return e.fileResult(a, path, name, out)
		}
		return out, err
	}
	if path == system.TokenPath && (name == "rotate" || name == "revoke") {
		return e.tokenAction(ctx, a, selector, name, args)
	}
	if path == system.GroupPath && (name == "builtins" || name == "check") {
		return e.groupAction(a, name, args)
	}
	if path == system.UserPath && (name == "set-password" || name == "expire-password") {
		return e.passwordAction(ctx, a, selector, name, args)
	}
	if path == system.UserPath && totpActions[name] {
		return e.totpAction(ctx, a, selector, name, args)
	}
	// What the action needs, and whether it only reads, come from its declaration (A-3472). An action
	// the object does not have is held to commit, as before, and refused below.
	var decl schema.Action
	known := false
	for _, act := range o.Actions {
		if act.Name == name {
			known, decl = true, act
		}
	}
	need := Perm(decl.NeedsOf())
	if !known {
		// Nothing runs for an action the object does not have, so it is held to the lowest need: the
		// path's rules apply first, and then it is said not to exist.
		decl.Needs, need = "read", PermRead
	}
	// The actor's path rules too: a read-only action reads the path, as a GET does, and any other
	// changes it (A-794). An action that needs only read is a read as well, as the update check is.
	verb := PermWrite
	if decl.ReadOnly || need == PermRead {
		verb = PermRead
	}
	if err := a.require(need, path); err != nil {
		return nil, err
	}
	if a.Allow != nil && !a.Allow(path, string(verb)) {
		return nil, refuse(ErrForbidden, "E-PERM", "permission", path, fmt.Sprintf("user %q's group doesn't allow %s on %s", a.User, verb, path))
	}
	// The further permissions the declaration lists, before the arguments are checked, on the arguments as
	// they came: a form of yes the argument check does not know is not a way round one (A-3152). A certificate's key leaves the box only for
	// someone who may take secrets off it, a backup file is only as safe as its passphrase, the
	// recovery key can take the master key off the box with the disk, an addon's code is approved by
	// the addon permission, and undoing an update needs rollback (A-474, A-503, A-500, A-138, A-1409).
	for _, n := range decl.Also {
		if n.When != "" && !needAsked(decl, n, args) {
			continue
		}
		np := n.Path
		if np == "" {
			np = path
		}
		if np == path {
			err = a.require(Perm(n.Perm), np)
		} else {
			err = a.requirePath(Perm(n.Perm), np)
		}
		if err != nil {
			return nil, err
		}
	}
	// An action worth a login or the secrets is held to what the guarded settings are (A-3990).
	if err := e.actionGuard(a, path, name, decl, args); err != nil {
		return nil, err
	}
	if !known {
		return nil, refuse(ErrNotFound, "E-ACTION", "unknown-action", path, "this object has no such action")
	}
	if err := scopeRefusal(decl, path, name, selector); err != nil {
		return nil, err
	}
	if path == system.TriggerPath && name == "fire" {
		if err := e.fireAllowed(a, args); err != nil {
			return nil, err
		}
	}
	checked := map[string]any{}
	for k, v := range args {
		var f *schema.Field
		for i := range decl.Args {
			if decl.Args[i].Name == k {
				f = &decl.Args[i]
			}
		}
		if f == nil {
			return nil, refuseField(ErrInvalid, "E-UNKNOWN", "unknown-field", path, k, "this action has no such argument")
		}
		if _, err := f.Type.Normalize(v); err != nil {
			return nil, refuseField(ErrInvalid, "E-TYPE", "type", path, k, hideSecretText(decl, args, err.Error()))
		}
		checked[k] = v
	}
	for i := range decl.Args {
		if _, set := checked[decl.Args[i].Name]; decl.Args[i].Required && !set {
			return nil, refuseField(ErrInvalid, "E-REQUIRED", "required", path, decl.Args[i].Name, "must be set")
		}
	}
	if path == system.SessionPath && name == "kill" {
		if err := e.KillSession(a, selector); err != nil {
			return nil, err
		}
		return map[string]any{"killed": selector}, nil
	}
	if path == system.AllocationPath && name == "purge" {
		return e.purgeNumbers(ctx, a, checked)
	}
	if path == system.HealthPath {
		if decl.Run == schema.RunJob && jobsAsked(ctx) {
			en := a.entry("action." + name)
			en.Path, en.Detail, en.Result = path, selector, "started"
			e.mustAudit(en)
			return e.startJob(a, path, selector, name, decl, checked, func(ctx context.Context) (map[string]any, error) {
				out, err := e.healthAction(ctx, a, name, checked)
				if err == nil && decl.Result == schema.ResultFile {
					return e.fileResult(a, path, name, out)
				}
				return out, err
			})
		}
		out, err := e.healthAction(ctx, a, name, checked)
		if err == nil && decl.Result == schema.ResultFile {
			return e.fileResult(a, path, name, out)
		}
		return out, err
	}
	if path == "/system/drift" && name == "repair" {
		res, err := e.Reconcile(ctx, "repair asked for by "+a.User)
		var pe *recon.PassError
		if err != nil && !errors.As(err, &pe) {
			return nil, err
		}
		// A pass that put the rest right past a failure answers with what it did, and with each
		// failure and skip, as the reconcile alarm has them (A-1472).
		out := map[string]any{"ops": res.Ops, "drift": res.Drift}
		if pe != nil {
			out["failed"], out["skipped"] = res.Failed, res.Skipped
		}
		return out, nil
	}
	// The bandwidth server opens a port in the firewall for as long as it runs, so its start is in the
	// audit log as it happens, not only when it ends (A-520).
	if path == tool.ServerPath && name == "run" {
		en := a.entry("tool.server.start")
		en.Path, en.Result = path, "success"
		en.Detail = fmt.Sprintf("port %v from %v", orDefault(checked["port"], 5201), orDefault(checked["source"], "anywhere"))
		e.mustAudit(en)
	}
	var row *schema.EffRow
	if selector != "" {
		_, cfg := e.Running()
		r, ok := schema.FindRow(o, cfg, selector)
		if !ok {
			if !o.View {
				return nil, refuse(ErrNotFound, "E-ROW", "row", path, "no row "+selector)
			}
		} else if er, ok := e.allocatedView(cfg).Row(path, r.ID); ok {
			row = &er
		}
	}
	// An action that stages into a candidate makes a new one when it is not given one (DESC-3), and
	// says which, so the caller can look at it and commit or discard it. A failed action takes the
	// candidate it made away again.
	newCand := ""
	if decl.Result == schema.ResultCandidate {
		if id, _ := checked["candidate"].(string); strings.TrimSpace(id) == "" {
			ci, cerr := e.NewCandidate(a)
			if cerr != nil {
				return nil, cerr
			}
			newCand = ci.ID
			checked["candidate"] = newCand
		}
	}
	exec := func(ctx context.Context) (map[string]any, error) {
		if addon, ok := addonOfPath(path); ok {
			return e.addonAction(ctx, addon, path, name, selector, row, checked)
		}
		return e.graph.Action(recon.WithActionEnv(ctx, e.ActionEnv(a)), path, name, row, selector, checked)
	}
	// A long action runs as a job: the answer is the job, at once, and the run goes on whoever listens
	// (A-3475). The permission, argument and audit work is done before the answer, as for any action.
	if decl.Run == schema.RunJob && jobsAsked(ctx) {
		en := a.entry("action." + name)
		en.Path, en.Detail, en.Result = path, selector, "started"
		e.mustAudit(en)
		return e.startJob(a, path, selector, name, decl, checked, func(ctx context.Context) (map[string]any, error) {
			out, err := exec(ctx)
			if err != nil {
				if newCand != "" {
					_ = e.Discard(a, newCand)
				}
				return nil, e.actionError(decl, checked, path, name, err)
			}
			if decl.Result == schema.ResultFile {
				return e.fileResult(a, path, name, out)
			}
			return out, nil
		})
	}
	var out map[string]any
	out, err = exec(ctx)
	if err == nil && path == system.UserSettingsPath && name == "clear-lockouts" {
		out = e.clearTokenLockouts(out)
	}
	// A private key leaves the box here, encrypted under a passphrase the caller chose. The action is on the
	// read-only list, which is not audited, so this one is, on its own, with the row and the outcome and never
	// the passphrase.
	if pass, _ := checked["passphrase"].(string); path == system.CertPath && name == "export" && pass != "" {
		en := a.entry("certificate.export-key")
		en.Path, en.Detail, en.Result = path, selector, "success"
		if err != nil {
			en.Result = "failed"
		}
		e.mustAudit(en)
	}
	if !decl.ReadOnly || decl.Audited {
		en := a.entry("action." + name)
		en.Path, en.Detail = path, selector
		en.Result = "success"
		if err != nil {
			en.Result = "failed"
		}
		e.mustAudit(en)
	}
	if errors.Is(err, recon.ErrNoAction) {
		return nil, refuse(ErrInvalid, "E-ACTION-NOT-BUILT", "not-implemented", path, err.Error())
	}
	if err != nil {
		if newCand != "" {
			_ = e.Discard(a, newCand)
		}
		return nil, e.actionError(decl, checked, path, name, err)
	}
	if decl.Result == schema.ResultFile {
		if out, err = e.fileResult(a, path, name, out); err != nil {
			return nil, err
		}
	}
	if newCand != "" {
		if out == nil {
			out = map[string]any{}
		}
		if _, ok := out["candidate"]; !ok {
			out["candidate"] = newCand
		}
	}
	return out, nil
}

// declaredRefusal enforces an action's Scope, NoToken, OwnRowOnly and TokenNotOwn. An action the object does not declare is left to the code that knows it.
func (e *Engine) declaredRefusal(a Actor, o *schema.Object, path, selector, name string) error {
	var decl *schema.Action
	for i := range o.Actions {
		if o.Actions[i].Name == name {
			decl = &o.Actions[i]
		}
	}
	if decl == nil {
		return nil
	}
	// A row action with no row is refused after the permissions (scopeRefusal), so a caller who may not run it
	// is told that first.
	if decl.Scope == schema.ScopeObject && selector != "" {
		return refuse(ErrInvalid, "E-ACTION-SCOPE", "scope", path, name+" works on the whole object, not on a row: name none")
	}
	if decl.NoToken && a.Token != "" {
		return refuse(ErrForbidden, "E-USER-7", "token-login", path, name+" changes how a user logs in, which an API token can never do: run it from a session")
	}
	if !decl.OwnRowOnly && !decl.TokenNotOwn || path != system.UserPath {
		return nil
	}
	_, cfg := e.Running()
	row, ok := schema.FindRow(o, cfg, selector)
	own := ok && row.Get("name").Str() == a.User
	if decl.TokenNotOwn && own && a.Token != "" {
		return refuse(ErrForbidden, "E-USER-7", "token-login", path, "an API token can't run "+name+" on its own user: run it from a session")
	}
	if decl.OwnRowOnly && !own {
		// The same words for a row that is there and one that is not.
		return refuse(ErrForbidden, "E-PERM", "own", path, name+" works on your own row only")
	}
	return nil
}

// scopeRefusal is a row action asked with no row, asked once the caller's permissions have passed.
func scopeRefusal(decl schema.Action, path, name, selector string) error {
	if decl.Scope == schema.ScopeRow && selector == "" {
		return refuse(ErrInvalid, "E-REQUIRED", "selector", path, name+" works on one row: name it")
	}
	return nil
}

// hideSecretText takes the value of each secret-text argument out of a message about the action, so an
// error that quotes what it was given (a subprocess's output, a parser's complaint) does not carry a
// password or a key into the reply, a log line or the CLI. A value too short to tell from the words
// around it (under 4 bytes) is not searched for; those are still named by the argument in the message.
func hideSecretText(decl schema.Action, args map[string]any, msg string) string {
	for _, x := range decl.Args {
		if !x.SecretText {
			continue
		}
		v, _ := args[x.Name].(string)
		if len(v) >= 4 {
			msg = strings.ReplaceAll(msg, v, "(secret)")
		}
	}
	return msg
}

func orDefault(v, def any) any {
	if v == nil || v == "" {
		return def
	}
	return v
}

// ActionEnv gives a subsystem its way back to the engine, on behalf of whoever is asking.
func (e *Engine) ActionEnv(a Actor) *recon.ActionEnv {
	return &recon.ActionEnv{
		User:   a.User,
		Full:   actorIsFull(a),
		Source: a.Source,
		Local:  a.Local,
		Audit: func(event, path, detail string) error {
			en := a.entry(event)
			en.Path, en.Detail, en.Result = path, detail, "success"
			return e.audit.Append(en)
		},
		RunAction: func(ctx context.Context, path, selector, name string, args map[string]any) (map[string]any, error) {
			return e.RunAction(ctx, a, path, selector, name, args)
		},
		Running: func() *schema.Effective {
			_, cfg := e.Running()
			al, err := e.ids.Resolve(e.idsNeeded(cfg))
			if err != nil {
				return e.effective(cfg, nil)
			}
			return e.effective(cfg, al)
		},
		Revision: func() int {
			rev, _ := e.Running()
			return rev
		},
		Candidate: func(id string) (*schema.Effective, error) {
			cfg, err := e.View(a, id)
			if err != nil {
				return nil, err
			}
			// Numbers a commit would give, without keeping them.
			al, err := e.ids.Resolve(e.idsNeeded(cfg))
			if err != nil {
				return nil, err
			}
			return e.effective(cfg, al), nil
		},
		Stage: func(candidate, path string, fields map[string]any) error {
			_, _, err := e.Add(a, candidate, path, fields, Placement{})
			return err
		},
		Unstage: func(candidate, path, id string) error {
			_, err := e.Remove(a, candidate, path, id)
			return err
		},
		StageSet: func(candidate, path, selector string, fields map[string]any) error {
			_, _, err := e.Set(a, candidate, path, selector, fields, false)
			return err
		},
		Reconcile: func(ctx context.Context, cause string) error {
			_, err := e.Reconcile(ctx, cause)
			return err
		},
		MakeBackup: func(w io.Writer, passphrase string, withSecrets bool, datasets []backup.DatasetImage, send func(int, io.Writer) error) (backup.Header, error) {
			return e.MakeBackupTo(a, w, passphrase, withSecrets, datasets, send)
		},
		RestoreDatasets: func(r io.Reader, passphrase string, apply func([]backup.DatasetImage, backup.VolumeSource) (map[string]any, error)) (map[string]any, error) {
			return e.RestoreDatasets(a, r, passphrase, apply)
		},
		RestoreBackup: func(candidate string, r io.Reader, passphrase string, keep bool) (map[string]any, error) {
			return e.RestoreBackup(a, candidate, r, passphrase, keep)
		},
		RestorePersonal: func(r io.Reader, passphrase string) (map[string]any, error) {
			return e.RestorePersonal(a, r, passphrase)
		},
		RestoreSnapshotConfig: func(candidate, snapshot string, tree []byte, ack string) (map[string]any, error) {
			return e.RestoreConfigSnapshot(a, candidate, snapshot, tree, ack)
		},
		CommitsSince: func(rev int) ([]recon.CommitInfo, error) {
			return e.commitsSince(a, rev)
		},
		KeepAuth: func(forVersion, be string, write bool) ([]string, error) {
			return e.KeepAuth(a, forVersion, be, write)
		},
		DropKeepAuth:   func() bool { return e.DropKeepAuth(a) },
		ConfirmWaiting: func() bool { return e.ConfirmStatusNow() != nil },
		SafeModeHeld:   func() bool { return e.SafeModeStatus() != nil },
		NewGrants: func(owner string, objs []*schema.Object) []string {
			return e.newGrants(a, owner, objs)
		},
		MayRead: func(path string) bool { return a.requirePath(PermRead, path) == nil },
		Can:     func(perm string) bool { return a.Can(Perm(perm)) },
	}
}

// passTimes is where a reconcile's time went.
type passTimes struct {
	mu            sync.Mutex
	wait, compile time.Duration
	phases        map[string]time.Duration
	slow          []string
}

func (p *passTimes) add(phase, sub string, d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.phases == nil {
		p.phases = map[string]time.Duration{}
	}
	p.phases[phase] += d
	if d >= 100*time.Millisecond {
		p.slow = append(p.slow, fmt.Sprintf("%s %s %s", phase, sub, d.Round(time.Millisecond)))
	}
}

// report logs a pass that took a second or more, with its parts; a quicker one at debug level.
func (p *passTimes) report(log *slog.Logger, cause string, t0 time.Time) {
	total := time.Since(t0)
	p.mu.Lock()
	defer p.mu.Unlock()
	args := []any{"cause", cause, "took", total.Round(time.Millisecond), "wait", p.wait.Round(time.Millisecond), "compile", p.compile.Round(time.Millisecond)}
	for _, ph := range []string{"actual", "apply", "verify", "alerts"} {
		args = append(args, ph, p.phases[ph].Round(time.Millisecond))
	}
	args = append(args, "slow", strings.Join(p.slow, ", "))
	if total >= time.Second {
		log.Info("reconcile: a slow pass", args...)
		return
	}
	log.Debug("reconcile", args...)
}

// actionError is what a subsystem's refusal says to the caller (A-3474): an argument that is wrong is
// a 400 tied to the argument, a state the caller could change is a 409, what is not running is a 503,
// and anything else is a fault of the box, a 500 that is also logged.
func (e *Engine) actionError(decl schema.Action, args map[string]any, path, name string, err error) error {
	var ae *recon.ArgError
	var se *recon.StateError
	var ue *recon.UnavailableError
	var be *recon.BusyError
	var ce *Error
	switch {
	case errors.As(err, &ce) && ce.Kind != ErrFailure:
		// The engine's own refusal, given back through the action's environment, such as a candidate that is
		// gone: the caller's to put right, and answered as the engine answers it elsewhere (404 for a missing
		// candidate), not as a fault of the box (A-4317).
		return ce
	case errors.As(err, &be):
		return refuse(ErrRateLimited, orCode(be.Code, "E-ACTION-REFUSED"), "busy", path, hideSecretText(decl, args, be.Msg))
	case errors.As(err, &ae):
		pe := refuseField(ErrInvalid, orCode(ae.Code, "E-ACTION-REFUSED"), "argument", path, ae.Arg, hideSecretText(decl, args, ae.Msg))
		return pe
	case errors.As(err, &se):
		return refuse(ErrConflict, orCode(se.Code, "E-ACTION-REFUSED"), "state", path, hideSecretText(decl, args, se.Msg))
	case errors.As(err, &ue):
		return refuse(ErrUnavailable, orCode(ue.Code, "E-ACTION-REFUSED"), "unavailable", path, hideSecretText(decl, args, ue.Msg))
	}
	e.log.Error("action failed", "path", path, "action", name, "error", hideSecretText(decl, args, err.Error()))
	return &Error{Kind: ErrFailure, Problems: []schema.Problem{{Severity: schema.SevError, Code: "E-ACTION-FAILED", Rule: "action", Path: path, Message: hideSecretText(decl, args, err.Error())}}}
}

func orCode(c, def string) string {
	if c == "" {
		return def
	}
	return c
}

// fileResult swaps the file an action answers with for a download ticket (A-3499).
func (e *Engine) fileResult(a Actor, path, name string, out map[string]any) (map[string]any, error) {
	f, ok := out["file"].(*recon.File)
	if !ok || f == nil || f.Open == nil {
		e.log.Error("a file action gave no file", "path", path, "action", name)
		return nil, &Error{Kind: ErrFailure, Problems: []schema.Problem{{Severity: schema.SevError, Code: "E-ACTION-NO-FILE", Rule: "action", Path: path, Message: "the action made no file"}}}
	}
	info, err := e.registerDownload(a, f)
	if err != nil {
		return nil, refuse(ErrRateLimited, "E-FILE-1", "downloads", path, err.Error())
	}
	out2 := map[string]any{"file": info}
	for k, v := range f.Info {
		out2[k] = v
	}
	return out2, nil
}
