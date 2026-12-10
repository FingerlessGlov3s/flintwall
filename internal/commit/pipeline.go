package commit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/store"
)

// Report statuses.
const (
	// StatusOK means every step before apply passed. Only a dry run ends here.
	StatusOK       = "ok"
	StatusNoChange = "no-change" // the candidate changes nothing
	StatusRefused  = "refused"   // a guard or permission stopped it before step 1
	StatusRejected = "rejected"  // a merge, validation, compile, plan or check problem
	StatusNeedsAck = "needs-ack" // warnings, not acknowledged
	StatusApplied  = "applied"
	StatusReverted = "reverted" // apply or verify failed, and the previous revision was restored
	// StatusRevertFailed means restoring also failed: the box is in its failsafe
	// state, with an alarm raised.
	StatusRevertFailed = "revert-failed"
)

// Report is the result of the pipeline. A dry run and a commit fill in the same
// fields from the same code: everything up to and including Check is identical, and
// the fields after that are set only when apply runs.
type Report struct {
	Status string           `json:"status"`
	DryRun bool             `json:"dry-run,omitempty"`
	Latest int              `json:"latest"`
	Rows   []schema.RowDiff `json:"rows"`
	// Withheld counts the rows and conflicts left out because the actor can't read their path (A-2894).
	Withheld  int              `json:"withheld,omitempty"`
	Conflicts []Conflict       `json:"conflicts,omitempty"`
	Problems  []schema.Problem `json:"problems,omitempty"`
	Plan      []recon.Op       `json:"plan"`
	Impact    ImpactSummary    `json:"impact"`
	// Failed names the step that failed, when it isn't a list of problems.
	Failed *StepFailure `json:"failed,omitempty"`

	// Digest is the candidate's digest this report was made from, read under the candidate's lock in the
	// same step as its view, so a client can send it back as ExpectDigest and know the commit applies
	// what it was shown (A-5720). A rollback has none.
	Digest string `json:"digest,omitempty"`

	Rev   int           `json:"rev,omitempty"`
	Drift []recon.Drift `json:"drift,omitempty"`
	// RolledBack lists the commits a session's rollback undoes (D-05).
	RolledBack []int `json:"rolled-back,omitempty"`
	// Auto says the commit was made in auto-commit mode (D-05).
	Auto bool `json:"auto,omitempty"`
}

// StepFailure says which pipeline step stopped things, and why.
type StepFailure struct {
	Step      string `json:"step"`
	Subsystem string `json:"subsystem,omitempty"`
	Error     string `json:"error"`
}

// ImpactSummary adds up the plan's disturbance: what the preview tells the operator.
type ImpactSummary struct {
	Max   schema.Impact         `json:"max"`
	Count map[schema.Impact]int `json:"count"`
}

func summarize(ops []recon.Op) ImpactSummary {
	s := ImpactSummary{Count: map[schema.Impact]int{}}
	for _, op := range ops {
		s.Count[op.Impact]++
		if op.Impact > s.Max {
			s.Max = op.Impact
		}
	}
	return s
}

// Request asks the pipeline to do something.
type Request struct {
	Actor Actor
	// Candidate names what to commit. A rollback leaves it empty and sets RollbackTo.
	Candidate  string
	RollbackTo *int
	// RollbackSession undoes every commit a session made, in one rollback (D-05).
	RollbackSession string
	Message         string
	// Acknowledge lists warning codes the operator accepts.
	Acknowledge []string
	// Confirm reverts this commit unless confirmed within this time, at most MaxConfirm.
	Confirm time.Duration
	// MaxImpact holds the plan to a class: a commit whose plan has a step above it is refused before
	// anything is applied, E-COMMIT-1 (A-4420). Nil is no limit. The check is made on the plan of the
	// merge this call makes, under the commit lock, so a dry run's answer that another session's commit
	// has since overtaken cannot let a disturbing plan through.
	MaxImpact *schema.Impact
	// ExpectDigest and ExpectRevision are what the client looked at: the candidate's digest and the running
	// revision (A-5720, MCP-6). Each is compared inside this call, ExpectRevision once the commit lock is
	// held and ExpectDigest under the candidate's lock in the same step that marks it as being committed, so
	// neither can move between the comparison and the apply: a difference refuses the commit with nothing
	// applied, E-COMMIT-2 (the candidate) or E-COMMIT-3 (the running configuration). Empty and nil compare
	// nothing. A rollback has no candidate, so ExpectDigest given with one is refused.
	ExpectDigest   string
	ExpectRevision *int
	// DryRun stops before step 7. That's the only difference (R-05).
	DryRun bool
	// CurrentPassword is the commit's author's own password, given again by a web session that changes its
	// own user's SSH keys (A-2921). Never stored, logged or audited.
	CurrentPassword string `json:"-"`
	// first is the first config, which is what makes management reachable, so it needs no
	// confirm.
	first bool
}

// prepared is what steps 1 to 6 produce, for steps 7 to 10.
type prepared struct {
	req      Request
	cand     *candidate
	prevRev  int
	previous *schema.Config
	target   *schema.Config
	alloc    *store.Allocation
	desired  recon.States
	plan     recon.Plan
	source   string
	rollback bool
	snap     []byte   // the target's stored form, made once by the size check
	kept     []string // a rollback: whose credentials were left as they are (A-3159)
}

// Commit runs the pipeline for a candidate or a rollback. A dry run and a commit are
// the same call. Commits run one at a time.
func (e *Engine) Commit(ctx context.Context, req Request) (*Report, error) {
	if err := e.acquire(ctx); err != nil {
		return nil, err
	}
	defer e.release()
	e.setPhase("commit")
	defer e.setPhase("idle")

	p, rep := e.prepare(ctx, req)
	if p != nil && p.cand != nil {
		defer func() {
			p.cand.mu.Lock()
			p.cand.committing = false
			p.cand.mu.Unlock()
		}()
	}
	if rep.Status != StatusOK || req.DryRun {
		e.auditAttempt(req, rep)
		e.holdFor(req.Actor, rep)
		return rep, nil
	}
	e.execute(ctx, p, rep)
	e.holdFor(req.Actor, rep)
	return rep, nil
}

// holdFor is holdReport for an actor of this box. An actor whose rules let it read every path, as a user of
// the full group does, or a token whose group and scope both read "/", may read all the plan, drift and a
// failure's reason come from, so nothing is held from it: a commit reverted at its verify step tells such a
// caller why (A-5736, MCP-22), as the same reason is in the revision's history it can read.
func (e *Engine) holdFor(a Actor, rep *Report) {
	if e.readsAll(a) {
		return
	}
	a.holdReport(rep, e.reg.HasObject)
}

// holdReport leaves out of a report what the actor may not read (A-2894): the rows and conflicts of a
// path they can't read, counted in Withheld; such a path's problems keep only their code and severity,
// so a warning can still be acknowledged. The plan, drift and a failure's detail come from the whole
// config, so for an actor path rules limit a plan step keeps its subsystem, kind and impact, drift is
// left out and the failure keeps its step. An actor no path rule limits sees it all.
func (a Actor) holdReport(rep *Report, isObject func(path string) bool) {
	if a.Allow == nil || rep == nil {
		return
	}
	n := 0
	rows := make([]schema.RowDiff, 0, len(rep.Rows))
	for _, r := range rep.Rows {
		if a.CanRead(r.Path) {
			rows = append(rows, r)
		} else {
			n++
		}
	}
	rep.Rows = rows
	var conflicts []Conflict
	for _, cf := range rep.Conflicts {
		if a.CanRead(cf.Path) {
			conflicts = append(conflicts, cf)
		} else {
			n++
		}
	}
	rep.Conflicts = conflicts
	rep.Problems = slices.Clone(rep.Problems)
	for i, p := range rep.Problems {
		// Only a registered object's path can be unreadable. A command's path (/commit, /rollback) holds the
		// text that says what to do next, and it names nothing in the config.
		if p.Path != "" && isObject(p.Path) && !a.CanRead(p.Path) {
			rep.Problems[i] = schema.Problem{Severity: p.Severity, Code: p.Code, Rule: "withheld",
				Message: "on a path this user can't read"}
		}
	}
	rep.Withheld = n
	// The plan, the drift and a failure's text come from the whole box, whatever the rows are: a
	// limited actor is shown them in the held form always, not only when a row was withheld.
	plan := make([]recon.Op, len(rep.Plan))
	for i, op := range rep.Plan {
		plan[i] = recon.Op{Subsystem: op.Subsystem, Kind: op.Kind, Impact: op.Impact, Remove: op.Remove}
	}
	rep.Plan = plan
	rep.Drift = nil
	if rep.Failed != nil {
		// Say only what is known: rows were left out, so the reason may well concern one of them; with none left
		// out the reason is held because it comes from the whole box, not because a path was found unreadable.
		// Where it can be read is said, so the hold is not a dead end (A-5736): holdFor shows the whole report
		// to an actor that reads every path, and the reason is in the revision's outcome and the audit log.
		// The history and the audit log hold the same text back from the same actors (heldReason, A-5717).
		if n > 0 {
			rep.Failed.Error = "withheld: it may concern a path this user can't read" + heldWhere
		} else {
			rep.Failed.Error = heldReason
		}
	}
}

func (e *Engine) auditAttempt(req Request, rep *Report) {
	event := "commit.check"
	if !req.DryRun {
		event = "commit.attempt"
	}
	entry := req.Actor.entry(event)
	switch rep.Status {
	case StatusOK, StatusNoChange:
		entry.Result = "success"
	case StatusRefused:
		entry.Result = "denied"
	default:
		entry.Result = "failed"
	}
	entry.Detail = rep.Status
	if rep.Failed != nil {
		entry.Detail += ": " + rep.Failed.Step
	}
	e.mustAudit(entry)
}

// prepare is steps 1 to 6. It changes nothing, on disk or in the kernel, apart from
// marking a candidate as being committed for the length of this call.
func (e *Engine) prepare(ctx context.Context, req Request) (*prepared, *Report) {
	rev, latest := e.Running()
	rep := &Report{Status: StatusOK, DryRun: req.DryRun, Latest: rev, Rows: []schema.RowDiff{}, Plan: []recon.Op{},
		Impact: summarize(nil)}
	p := &prepared{req: req, prevRev: rev, previous: latest, source: req.Actor.Via}
	if p.source == "" {
		p.source = store.SourceAPI
	}

	perm := PermCommit
	if req.RollbackTo != nil || req.RollbackSession != "" {
		perm = PermRollback
	}
	if err := req.Actor.require(perm, ""); err != nil {
		var ce *Error
		errors.As(err, &ce)
		rep.Status, rep.Problems = StatusRefused, ce.Problems
		return p, rep
	}
	if pr := e.guardRefusal(req.Actor); pr != nil {
		rep.Status, rep.Problems = StatusRefused, []schema.Problem{*pr}
		return p, rep
	}
	if pr := e.holdRefusal(req); pr != nil {
		rep.Status, rep.Problems = StatusRefused, []schema.Problem{*pr}
		return p, rep
	}
	if req.Confirm > MaxConfirm {
		// What a removal holds waits for the commit to be final, and the container manager lets go of one
		// that nothing settles within an hour: a timer is kept well below it, and a longer window is what
		// safe mode is for (A-3968).
		rep.Status = StatusRejected
		rep.Problems = []schema.Problem{{Severity: schema.SevError, Code: "E-CONFIRM-2", Rule: "confirm-limit", Path: "/commit", Field: "confirm",
			Message: "a confirm time can be at most " + schema.FormatDuration(MaxConfirm) + ", not " + schema.FormatDuration(req.Confirm) + ": use a shorter one, or safe mode for a longer window"}}
		return p, rep
	}
	// What the client looked at, compared under the commit lock: every change of the running revision is
	// made holding it, so it cannot move between here and the apply (A-5720).
	if pr := expectProblem(req, rev); pr != nil {
		rep.Status, rep.Problems = StatusRefused, []schema.Problem{*pr}
		if pr.Rule == "expect-digest" {
			rep.Status = StatusRejected
		}
		return p, rep
	}
	if req.RollbackSession != "" {
		// Found under the commit lock, so no commit can land between the check for
		// another session's commits and the rollback itself.
		to, undo, pr := e.sessionRollback(req.RollbackSession)
		if pr != nil {
			rep.Status, rep.Problems = StatusRefused, []schema.Problem{*pr}
			if pr.Code == "E-SESSION" || pr.Code == "E-REV" {
				rep.Status = StatusRejected
			}
			return p, rep
		}
		req.RollbackTo = &to
		if req.Message == "" {
			req.Message = fmt.Sprintf("undo session %s: commits %s", req.RollbackSession, revList(undo))
		}
		p.req = req
		rep.RolledBack = undo
	}

	// Step 1: merge.
	if req.RollbackTo != nil {
		// A rollback is a new commit whose content equals the old revision, with no
		// merge: it means exactly that revision.
		cfg, err := e.configAt(*req.RollbackTo)
		if err != nil {
			var ce *Error
			if errors.As(err, &ce) {
				rep.Status, rep.Problems = StatusRejected, ce.Problems
			} else {
				rep.Status = StatusRejected
				rep.Failed = &StepFailure{Step: "load", Error: err.Error()}
			}
			return p, rep
		}
		cfg, p.kept = keepCredentials(latest, cfg)
		p.target, p.rollback, p.source = cfg, true, store.SourceRollback
	} else {
		c, err := e.candidate(req.Actor, req.Candidate)
		if err != nil {
			var ce *Error
			errors.As(err, &ce)
			rep.Status, rep.Problems = StatusRefused, ce.Problems
			return p, rep
		}
		// A test's hook here runs inside the commit, with its lock held, before the candidate's is taken.
		e.Probe("expect:before")
		c.mu.Lock()
		if c.committing {
			c.mu.Unlock()
			rep.Status = StatusRefused
			rep.Problems = []schema.Problem{{Severity: schema.SevError, Code: "E-CANDIDATE", Rule: "committing",
				Message: "this candidate is being committed"}}
			return p, rep
		}
		// The digest is read, and compared with what the client looked at, under the candidate's lock and
		// in the same step that marks it as being committed: an edit either lands before this, and is
		// refused here, or after it, and is refused as the candidate is being committed (A-5720).
		rep.Digest = c.digest()
		if req.ExpectDigest != "" && req.ExpectDigest != rep.Digest {
			c.mu.Unlock()
			rep.Status = StatusRefused
			rep.Problems = []schema.Problem{candidateChanged(rep.Digest)}
			return p, rep
		}
		merged, conflicts, _, err := e.view(c)
		if err != nil {
			c.mu.Unlock()
			rep.Status = StatusRejected
			rep.Failed = &StepFailure{Step: "merge", Error: err.Error()}
			return p, rep
		}
		c.committing = true
		c.mu.Unlock()
		p.cand, p.target = c, merged
		if len(conflicts) > 0 {
			rep.Conflicts = conflicts
			for _, cf := range conflicts {
				rep.Problems = append(rep.Problems, e.conflictProblem(cf))
			}
			rep.Status = StatusRejected
			rep.Rows = nonNil(schema.Diff(e.reg, latest, merged))
			return p, rep
		}
	}
	rep.Rows = nonNil(schema.Diff(e.reg, latest, p.target))
	if p.target.Equal(latest) {
		rep.Status = StatusNoChange
		return p, rep
	}

	// Step 2: schema, then step 3: cross-object rules and lint.
	problems := schema.ValidateRowsIDs(e.reg, p.target, e.ids.Owned())
	problems = append(problems, schema.ValidateConfigLayer(e.reg, p.target, latest, req.Actor.Source, e.ids.Owned(), e.lintLayer(p.target))...)
	problems = append(problems, e.checkSecrets(p.target)...)
	// A commit must never store what the core could not open again (A-3163).
	snap, sizeProblem := storableSnapshot(p.target)
	if sizeProblem != nil {
		problems = append(problems, *sizeProblem)
	}
	p.snap = snap
	problems = append(problems, e.namedSecretProblems(latest, p.target)...)
	problems = append(problems, e.secretRuleProblems(latest, p.target)...)
	problems = append(problems, e.secretAffected(latest, p.target)...)
	if p.rollback && req.Actor.Via != "system" {
		problems = append(problems, credentialWarning(latest, p.target)...)
	}
	if p.rollback {
		problems = append(problems, keptNotice(p.kept)...)
	}
	if !p.rollback {
		// The write rule again, with the rights the actor has now, whatever staged the rows, and
		// immutability for whoever staged them (A-2891, A-2896). A replicated commit was held to both
		// on the primary.
		problems = append(problems, e.stagedProblems(req.Actor, rep.Rows, latest, p.target,
			stageCheck{path: true, immutable: req.Actor.Source != schemaha.ReplicaSource})...)
	}
	keysOK, keyProblems := e.ownKeysCheck(latest, p.target, req)
	problems = append(problems, keyProblems...)
	problems = append(problems, e.escalationProblems(latest, p.target, req.Actor, keysOK)...)
	problems = append(problems, e.webShellProblems(latest, p.target, req.Actor)...)
	// The settings worth a login or the secrets, a rollback's too: it is not the author's earlier commit that
	// is asked, but whether this actor may put the setting back (A-3990).
	problems = append(problems, e.guardProblems(latest, p.target, req.Actor)...)
	problems = tokenAccountsHint(problems, req.Actor)
	if !p.rollback {
		problems = append(problems, e.rawProblems(latest, p.target, req.Actor)...)
		problems = append(problems, e.triggerProblems(latest, p.target, req.Actor)...)
	}
	problems = append(problems, e.checkClaims(p)...)
	// The lockout check compiles both configs, so it is asked of a config that passed the checks above and
	// not of one they refused: a row with a required field missing is refused by validation, whatever
	// the compiler would make of it (A-4520).
	if !p.rollback && len(schema.Errors(problems)) == 0 {
		problems = append(problems, e.lockoutProblems(latest, p.target, req.Actor)...)
	}
	// An addon checks its own objects, asked only once the core's checks pass, so it never sees a
	// config the core would refuse.
	if len(schema.Errors(problems)) == 0 {
		problems = append(problems, e.addonProblems(ctx, rep.Rows, p.target)...)
	}
	if w := e.trialWarning(req); w != nil {
		problems = append(problems, *w)
	}
	problems = append(problems, e.runtimeWarnings(req, p.target)...)
	problems = append(problems, e.staleAddressWarnings(req, latest, p.target)...)
	if len(schema.Errors(problems)) > 0 {
		rep.Status, rep.Problems = StatusRejected, problems
		return p, rep
	}
	// Warnings the running revision already has are marked, so neither the acknowledgement below nor a
	// client asks about them again (A-26, A-5439).
	markStanding(e, problems, latest, req.Actor.Source)
	rep.Problems = problems
	// A commit that changes how management is reached needs a confirm, so a wrong one reverts
	// by itself (A-121, A-128). A rollback is a way back, and isn't held to it. A dry run says
	// so, and carries on, so /commit check tells in advance. This comes before acknowledging,
	// as a confirm is what the lockout warning asks for: with one, W-FW-38 needs no acknowledge
	// (A-180).
	acks := req.Acknowledge
	if req.Confirm > 0 {
		acks = append(slices.Clone(acks), "W-FW-38")
	}
	// A replicated commit is the primary's, held to the confirm there: nobody on the secondary can
	// confirm it, and refusing it blocked sync for good on every pair, whose two first configs make
	// management zones of their own (A-1706).
	if !p.rollback && !req.first && req.Confirm == 0 && req.Actor.Source != schemaha.ReplicaSource {
		if why := e.managementChanges(latest, p.target, req.Actor, problems); len(why) > 0 {
			if !req.DryRun {
				rep.Status = StatusRefused
				rep.Problems = append(rep.Problems, confirmProblem(why, schema.SevError))
				return p, rep
			}
			rep.Problems = append(rep.Problems, confirmProblem(why, schema.SevNotice))
		}
	}
	if unacknowledged(problems, acks) {
		rep.Status = StatusNeedsAck
		return p, rep
	}

	// Step 4: compile. Numbers are decided first, so compile stays pure.
	var err error
	if p.alloc, err = e.ids.Resolve(e.idsNeeded(p.target)); err != nil {
		rep.Status = StatusRejected
		rep.Failed = &StepFailure{Step: "allocate", Error: err.Error()}
		return p, rep
	}
	// The devices' port map entries that the config's own listeners end say so in the report, with the
	// numbers this commit allocates.
	rep.Problems = append(rep.Problems, e.endedEntryNotices(p.target, p.alloc.IDs)...)
	// A dry run's target is a candidate's, and nothing may be kept from it. A commit's is the config
	// about to run: the subsystems keep what follows it, and a refusal from here to the apply builds
	// the running config again, so what they keep is the running config's (A-4000).
	eff := e.effective(p.target, p.alloc)
	if !req.DryRun {
		eff = e.runningEffective(p.target, p.alloc)
	}
	e.graph.Prepare(ctx, eff)
	if p.desired, err = e.graph.Compile(eff); err != nil {
		rep.Status = StatusRejected
		rep.Failed = &StepFailure{Step: "compile", Error: err.Error()}
		e.keepRunning(ctx, req.DryRun)
		return p, rep
	}

	// Step 5: plan.
	actual, err := e.graph.ReadActual(ctx)
	if err != nil {
		e.keepRunning(ctx, req.DryRun)
		rep.Status = StatusRejected
		rep.Failed = &StepFailure{Step: "plan", Error: err.Error()}
		return p, rep
	}
	p.plan = e.graph.MakePlan(p.desired, actual)
	rep.Plan = nonNilOps(p.plan.Ops())
	rep.Impact = summarize(rep.Plan)
	if req.MaxImpact != nil && rep.Impact.Max > *req.MaxImpact {
		rep.Status = StatusRefused
		rep.Problems = append(rep.Problems, impactProblem(rep.Impact.Max, *req.MaxImpact))
		e.keepRunning(ctx, req.DryRun)
		return p, rep
	}

	// Step 6: daemon checks.
	if err := e.graph.Check(ctx, p.plan); err != nil {
		if !req.Actor.Can(PermDNSRaw) {
			err = recon.Redact(err)
		}
		rep.Status = StatusRejected
		rep.Failed = stepFailure("check", err)
		// A refusal that has a code, such as E-SETTINGS-1, is a problem like any other, so a
		// client shows it on its field.
		if prob, ok := checkProblem(err); ok {
			rep.Problems = append(rep.Problems, prob)
		}
		e.keepRunning(ctx, req.DryRun)
		return p, rep
	}
	return p, rep
}

// impactProblem is E-COMMIT-1: the plan goes above the class the commit was held to (A-4420).
func impactProblem(got, limit schema.Impact) schema.Problem {
	return schema.Problem{Severity: schema.SevError, Code: "E-COMMIT-1", Rule: "max-impact", Path: "/commit", Field: "max-impact",
		Message: "this commit's plan is " + got.String() + ", above the " + limit.String() + " it was held to, so nothing was applied: " +
			"another change may have landed since the preview, so review the change and commit again"}
}

// expectProblem compares the running revision the client looked at with the one there is now, rev, read
// under the commit lock: E-COMMIT-3 when they differ (A-5720). A rollback given a candidate's digest to
// expect is refused, as it has no candidate.
func expectProblem(req Request, rev int) *schema.Problem {
	path := "/commit"
	if req.RollbackTo != nil || req.RollbackSession != "" {
		path = "/rollback"
		if req.ExpectDigest != "" {
			return &schema.Problem{Severity: schema.SevError, Code: "E-COMMIT-2", Rule: "expect-digest", Path: path, Field: "expect-digest",
				Message: "a rollback has no candidate, so there is no digest to expect: leave expect-digest out"}
		}
	}
	if req.ExpectRevision == nil || *req.ExpectRevision == rev {
		return nil
	}
	return &schema.Problem{Severity: schema.SevError, Code: "E-COMMIT-3", Rule: "expect-revision", Path: path, Field: "expect-revision",
		Message: fmt.Sprintf("the running configuration has changed since it was looked at (it is revision %d now, not %d), so nothing was applied: "+
			"review the change against what runs now and try again", rev, *req.ExpectRevision)}
}

// candidateChanged is E-COMMIT-2: the candidate is not the one the client looked at (A-5720). What the
// client sent is not quoted back.
func candidateChanged(got string) schema.Problem {
	return schema.Problem{Severity: schema.SevError, Code: "E-COMMIT-2", Rule: "expect-digest", Path: "/commit", Field: "expect-digest",
		Message: "the candidate has changed since it was looked at (its digest is " + got + " now), so nothing was applied: " +
			"review the change and commit again"}
}

// keepRunning builds the running config again after a commit whose target was built as the config to
// run was refused before its apply, so what the subsystems keep is the running config's once more
// (A-4000). A dry run's build kept nothing, and needs nothing.
func (e *Engine) keepRunning(ctx context.Context, dryRun bool) {
	if dryRun {
		return
	}
	if _, err := e.compileRunning(ctx, false); err != nil {
		e.log.Warn("building the running config again after a refused commit", "error", err)
	}
}

// checkProblem is the coded problem a subsystem's Check refused with, if it gave one.
func checkProblem(err error) (schema.Problem, bool) {
	var prob *schema.Problem
	if errors.As(err, &prob) {
		return *prob, true
	}
	return schema.Problem{}, false
}

func nonNil(rows []schema.RowDiff) []schema.RowDiff {
	if rows == nil {
		return []schema.RowDiff{}
	}
	return rows
}

func nonNilOps(ops []recon.Op) []recon.Op {
	if ops == nil {
		return []recon.Op{}
	}
	return ops
}

func stepFailure(step string, err error) *StepFailure {
	f := &StepFailure{Step: step, Error: err.Error()}
	var se *recon.StepError
	if errors.As(err, &se) {
		f.Step, f.Subsystem, f.Error = se.Step, se.Subsystem, se.Err.Error()
	}
	return f
}

// markStanding marks the warnings the running revision already has. Those were acknowledged by the
// commit that caused them. They stay in the report, marked standing, but asking again on every later
// commit would turn a warning about one thing into a step on everything (A-26), and printing them
// again on every commit buries the new ones (A-5439).
func markStanding(e *Engine, problems []schema.Problem, running *schema.Config, source string) {
	seen := map[string]bool{}
	key := func(p schema.Problem) string { return p.Code + "|" + p.Path + "|" + p.ID + "|" + p.Field }
	for _, p := range schema.ValidateRows(e.reg, running) {
		seen[key(p)] = true
	}
	for _, p := range schema.ValidateConfigLayer(e.reg, running, running, source, nil, e.lintLayer(running)) {
		seen[key(p)] = true
	}
	for i := range problems {
		problems[i].Standing = problems[i].Severity == schema.SevWarning && seen[key(problems[i])]
	}
}

// unacknowledged is whether a warning that is not standing has no acknowledgement.
func unacknowledged(problems []schema.Problem, acks []string) bool {
	for _, pr := range problems {
		if pr.Severity != schema.SevWarning || pr.Standing {
			continue
		}
		found := false
		for _, a := range acks {
			if a == pr.Code {
				found = true
			}
		}
		if !found {
			return true
		}
	}
	return false
}

func (e *Engine) conflictProblem(cf Conflict) schema.Problem {
	var f *schema.Field
	if o := e.reg.Object(cf.Path); o != nil && cf.Field != "" {
		f = o.Field(cf.Field)
	}
	msg := cf.Reason
	if f != nil {
		msg = fmt.Sprintf("%s: base %s, yours %s, theirs %s", cf.Reason, showValue(f, cf.Base), showValue(f, cf.Yours), showValue(f, cf.Theirs))
	}
	return schema.Problem{Severity: schema.SevError, Code: "E-CONFLICT", Path: cf.Path, ID: cf.ID, Field: cf.Field, Rule: "conflict", Message: msg}
}

// checkSecrets refuses a config naming a secret that isn't in the store. That's a
// rollback past pruned history, or a restored file whose secrets weren't included.
func (e *Engine) checkSecrets(c *schema.Config) []schema.Problem {
	var out []schema.Problem
	for _, path := range c.Paths() {
		o := e.reg.Object(path)
		if o == nil {
			continue
		}
		for _, r := range c.Rows(path) {
			for _, name := range r.Names() {
				f := o.Field(name)
				if f != nil && f.Secret() && !schema.ValidSecretName(r.Get(name).Str()) && !e.secrets.Has(r.Get(name).Str()) {
					out = append(out, schema.Problem{Severity: schema.SevError, Code: "E-SECRET", Path: path, ID: r.ID, Field: name,
						Rule: "secret-missing", Message: "this secret isn't in the store, and needs entering again"})
				}
			}
		}
	}
	return out
}

// checkClaims stops a commit changing a field an owner has claimed. A rollback isn't
// held to this: it can't disturb the managed value, which wins whatever config says.
// An overlay claim, which is a trigger's hold, allows the edit and says so.
func (e *Engine) checkClaims(p *prepared) []schema.Problem {
	claims := e.claimsFor(p.target)
	var out []schema.Problem
	if !p.rollback {
		out = setPortsProblems(p.target, claims)
	}
	if !p.rollback {
		out = append(out, e.grantProblems(p, claims)...)
	}
	// A claim this commit makes is the committer's own act, made together with the row or field it
	// covers: the owner's value wins at apply, so the same commit's value for that field is no
	// edit against a claim. Only a claim already standing refuses (F2).
	had := e.claimsFor(p.previous)
	for _, row := range schema.Diff(e.reg, p.previous, p.target) {
		for _, fd := range row.Fields {
			if owner := exclusiveOwner(claims, row.Path, row.ID, fd.Name); owner != "" {
				if !p.rollback && exclusiveOwner(had, row.Path, row.ID, fd.Name) != "" {
					out = append(out, schema.Problem{Severity: schema.SevError, Code: "E-MANAGED", Path: row.Path, ID: row.ID, Field: fd.Name,
						Rule: "managed", Message: "field is managed by " + owner})
				}
				continue
			}
			if owner := overlayOwner(claims, row.Path, row.ID, fd.Name); owner != "" {
				out = append(out, schema.Problem{Severity: schema.SevNotice, Code: "N-HELD", Path: row.Path, ID: row.ID, Field: fd.Name,
					Rule: "held", Message: owner + " holds this field at the moment, so this takes effect once that ends"})
			}
		}
	}
	return out
}

// grantProblems refuses a commit that gives an addon a claim its committer could not make with their own
// hands: a claim that is new in this commit needs the committer's write on the claimed path, so a group held
// to /addon/<name> cannot point an installed addon at a tunnel, a user or anything else its manifest may
// claim (A-1491). A claim that was there already is not asked again.
func (e *Engine) grantProblems(p *prepared, claims []schema.Claim) []schema.Problem {
	if p.req.Actor.Via == "system" || p.req.Actor.Via == "addon" {
		return nil
	}
	had := map[string]bool{}
	for _, c := range e.claimsFor(p.previous) {
		had[claimKey(c)] = true
	}
	var out []schema.Problem
	seen := map[string]bool{}
	for _, c := range claims {
		if _, ok := addonName(c.Owner); !ok || c.SetPorts || had[claimKey(c)] || seen[c.Owner+" "+c.Path] {
			continue
		}
		seen[c.Owner+" "+c.Path] = true
		if err := p.req.Actor.requirePath(PermWrite, c.Path); err != nil {
			why := err.Error()
			if ce, ok := err.(*Error); ok && len(ce.Problems) > 0 {
				why = ce.Problems[0].Message
			}
			out = append(out, schema.Problem{Severity: schema.SevError, Code: "E-PERM", Path: c.Path, ID: c.ID, Rule: "grant",
				Message: "this commit gives " + c.Owner + " a claim on " + c.Path + ", which needs a right you don't have: " + why})
		}
	}
	return out
}

// newGrants is grantProblems for a change of the package rather than of the config (A-3936): the
// claims the running config's rows give owner when its objects are objs, against those they give now. A claim
// that is new needs the caller's write on its path, as at a commit; one line for each row in the way, naming
// the row and the claim the caller lacks the write for.
func (e *Engine) newGrants(a Actor, owner string, objs []*schema.Object) []string {
	if a.Via == "system" {
		return nil
	}
	_, cfg := e.Running()
	had := map[string]bool{}
	for _, c := range e.claimsFor(cfg) {
		had[claimKey(c)] = true
	}
	name := func(path, id string) string {
		if r, ok := cfg.Row(path, id); ok && r.Get("name").Str() != "" {
			return r.Get("name").Str()
		}
		return id
	}
	var out []string
	seen := map[string]bool{}
	for _, o := range objs {
		if o.Grants == nil && o.GrantsIn == nil {
			continue
		}
		for _, r := range cfg.Rows(o.Path) {
			if r.Get("disabled").Bool() {
				continue
			}
			var claims []schema.Claim
			if o.Grants != nil {
				claims = append(claims, o.Grants(r)...)
			}
			if o.GrantsIn != nil {
				claims = append(claims, o.GrantsIn(r, cfg)...)
			}
			for _, c := range addonClaims(cfg, claims) {
				if c.Owner != owner || c.SetPorts || had[claimKey(c)] {
					continue
				}
				if err := a.requirePath(PermWrite, c.Path); err != nil {
					line := fmt.Sprintf("%s %s claims %s", o.Path, name(o.Path, r.ID), c.Path)
					if c.ID != "" {
						line += " " + name(c.Path, c.ID)
					}
					if !seen[line] {
						seen[line] = true
						out = append(out, line)
					}
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

func claimKey(c schema.Claim) string {
	return fmt.Sprintf("%s|%s|%s|%v|%v|%s=%s|%s", c.Owner, c.Path, c.ID, c.Publish, c.Overlay, c.ScopeField, c.ScopeValue, strings.Join(c.Fields, ","))
}

func (e *Engine) idsNeeded(c *schema.Config) map[schema.PoolName][]string {
	return e.idsNeededWith(c, e.managedSnapshot())
}

func (e *Engine) idsNeededWith(c *schema.Config, records []managedRecord) map[schema.PoolName][]string {
	need := map[schema.PoolName][]string{}
	for _, path := range e.reg.Paths() {
		o := e.reg.Object(path)
		for _, pool := range o.Allocate {
			for _, r := range c.Rows(path) {
				need[pool] = append(need[pool], r.ID)
			}
		}
		for pool, field := range o.AllocateBy {
			for _, r := range c.Rows(path) {
				if v := r.Get(field).Str(); v != "" {
					need[pool] = append(need[pool], schema.NamedOwner(v))
				}
			}
		}
	}
	// Things with no row of their own, such as a managed table per interface.
	for pool, owners := range e.graph.IDsNeeded(c) {
		need[pool] = append(need[pool], owners...)
	}
	// Published rows get numbers the same way, as the reconciler treats them alike.
	for _, r := range records {
		if !r.Published {
			continue
		}
		if o := e.reg.Object(r.Path); o != nil {
			for _, pool := range o.Allocate {
				need[pool] = append(need[pool], r.ID)
			}
		}
	}
	return need
}

// effective builds compile's input for a config that is not to run: a dry run, a lockout or
// stale-address check, a view, an action's candidate. No subsystem keeps or acts on anything from it
// (A-3940, A-4000).
func (e *Engine) effective(c *schema.Config, al *store.Allocation) *schema.Effective {
	return e.build(c, al, false)
}

// runningEffective builds compile's input for the config the box runs, or the one being applied now:
// a reconcile pass, boot, a restore and a commit that is not a dry run. Only this build tells the
// subsystems to keep what follows the config (A-4000).
func (e *Engine) runningEffective(c *schema.Config, al *store.Allocation) *schema.Effective {
	return e.build(c, al, true)
}

func (e *Engine) build(c *schema.Config, al *store.Allocation, running bool) *schema.Effective {
	return e.buildWith(c, al, running, e.managedLayer)
}

// buildWith is build with the managed layer made by managed from the config, as resolved, and the
// numbers. A managed write builds with the records it is about to save, not those on record; every
// other part of the build is the same, the dynamic layer above all. A-5426: a managed write built
// without it, so a trigger's hold, or any other managed write, planned the DHCP lease's address,
// the lease's routes and the management certificate away; the kernel lost them and dhcpcd ended the
// lease.
func (e *Engine) buildWith(c *schema.Config, al *store.Allocation, running bool, managed func(*schema.Config, map[schema.PoolName]map[string]uint32) schema.Layer) *schema.Effective {
	// A secret field that names a /system/secret is given that secret's value reference from this same
	// config, so every subsystem reads a stored reference, and a rollback brings the matching value.
	c = e.resolveSecretNames(c)
	eff := &schema.Effective{Registry: e.reg, Config: c, Managed: managed(c, buildIDs(e, al)), Running: running}
	if e.opts.Dynamic != nil {
		var ids map[schema.PoolName]map[string]uint32
		if al != nil {
			ids = al.IDs
		}
		// The dynamic layer is built from the config as the managed layer holds it, so a client held
		// off by HA's active-only list or a trigger gives no lease's address, routes or servers while
		// it is held. Its lease stays on record for when it is let go (A-3612).
		eff.Dynamic = e.opts.Dynamic(eff.HeldConfig(), ids, running)
	}
	if al != nil {
		eff.IDs = al.IDs
	}
	return eff
}

// journal is what recovery needs beyond the record itself. It's on disk during a
// commit's apply. An outcome supersedes it, so a stale one is harmless.
type journal struct {
	Rev      int    `json:"rev"`
	Attempts int    `json:"attempts"`
	Revert   bool   `json:"revert,omitempty"` // the decision to revert has been made
	Reason   string `json:"reason,omitempty"`
}

// execute is steps 7 to 10. Everything before this point can be thrown away. From
// the record on, the commit must end in an outcome, even across a crash.
func (e *Engine) execute(ctx context.Context, p *prepared, rep *Report) {
	// The client going away must not stop an apply halfway. It runs to the end or to
	// the timeout, and a timeout is a failure that reverts.
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.opts.ApplyTimeout)
	defer cancel()
	a := p.req.Actor

	// Step 7: record, then guard. Nothing has changed yet, so failing here is clean.
	fail7 := func(err error) {
		e.keepRunning(actx, false) // the target was built to run, and won't
		rep.Status = StatusRejected
		rep.Failed = &StepFailure{Step: "record", Error: err.Error()}
		e.auditAttempt(p.req, rep)
	}
	start := a.entry("commit.start")
	start.Detail, start.Result = p.req.Message, "success"
	if err := e.audit.Append(start); err != nil {
		fail7(err) // no audit, no change
		return
	}
	e.Probe("record:before")
	if err := e.ids.Commit(p.alloc); err != nil {
		fail7(err)
		return
	}
	rec, err := e.newRecord(p.prevRev, p.previous, p.target, a, p.source, p.req.Message, nil, p.snap)
	if err != nil {
		fail7(err)
		return
	}
	if p.cand != nil {
		rec.Candidate = p.cand.id
		// Every candidate commit a session makes while in auto mode is marked, a /commit
		// typed there too, as it's part of the same run (A-372).
		rec.Auto = e.sessionAuto(a.Session)
		rep.Auto = rec.Auto
	}
	rec.ConfirmMillis = p.req.Confirm.Milliseconds()
	if err := e.appendRecord(rec); err != nil {
		fail7(err)
		return
	}
	rep.Rev = rec.Rev
	e.Probe("record:after")
	hash, err := e.commits.RecordHash(rec.Rev)
	if err == nil {
		rc := a.entry("commit.record")
		rc.Commit, rc.Detail, rc.Result = rec.Rev, "sha256 "+hash, "success"
		err = e.audit.Append(rc)
	}
	if err == nil {
		err = e.stateDir.Save(journalFile, journal{Rev: rec.Rev, Attempts: 1})
	}
	if err == nil && p.req.Confirm > 0 {
		err = e.armConfirm(rec.Rev, p.prevRev, p.req.Confirm, a)
	}
	if err != nil {
		e.fail(actx, rec, p.previous, rep, &StepFailure{Step: "record", Error: err.Error()})
		return
	}
	e.Probe("guard:after")

	// Steps 8 and 9.
	if f, drift := e.applyAndVerify(actx, p.plan, p.desired); f != nil {
		rep.Drift = drift
		e.fail(actx, rec, p.previous, rep, f)
		return
	} else {
		rep.Drift = drift
	}
	if p.req.Confirm > 0 {
		// The operator's time starts now that the change is in effect and they can see
		// the result. Counting from before the apply would give a slow commit no window
		// at all. The guard was already on disk for the apply, so a crash is covered.
		if err := e.armConfirm(rec.Rev, p.prevRev, p.req.Confirm, a); err != nil {
			e.fail(actx, rec, p.previous, rep, &StepFailure{Step: "record", Error: err.Error()})
			return
		}
	}
	if len(rep.Drift) > 0 {
		// Not must-hold, so it stays, but it's never silent.
		entry := a.entry("commit.drift")
		entry.Commit, entry.Result = rec.Rev, "failed"
		entry.Detail = fmt.Sprintf("%d differences after apply, first: %s", len(rep.Drift), rep.Drift[0])
		e.mustAudit(entry)
		// What moved by design during the apply (a check that came up) is said at info, and the next pass follows it;
		// anything else is a warning, and the first such difference is the one named (A-5405).
		first := -1
		for i, d := range rep.Drift {
			if d.Follows == "" {
				first = i
				break
			}
		}
		if first < 0 {
			e.log.Info("after apply, the kernel follows a change of our own", "rev", rec.Rev, "follows", rep.Drift[0].Follows, "first", rep.Drift[0].String())
		} else {
			e.log.Warn("drift after apply", "rev", rec.Rev, "first", rep.Drift[first].String())
		}
	}

	// Step 10.
	if err := e.finish(rec.Rev, p.target, a, p.cand); err != nil {
		e.fail(actx, rec, p.previous, rep, &StepFailure{Step: "finish", Error: err.Error()})
		return
	}
	rep.Status = StatusApplied
	// What the subsystems report as needing an operator follows the commit at once, rather
	// than at the next pass: root-login's alarm is raised by the commit that turns it on and
	// cleared by the one that turns it off (A-414).
	e.updateAlerts(actx, p.desired)
}

// storableSnapshot is the config as it will be stored, or the problem that says the core could not
// read it back: the stored form is over the bound the readers hold (A-3163).
func storableSnapshot(target *schema.Config) ([]byte, *schema.Problem) {
	snap, err := schema.Encode(target.Snapshot())
	if err != nil {
		return nil, &schema.Problem{Severity: schema.SevError, Code: "E-CONFIG-SIZE", Rule: "stored-size",
			Message: "the config can't be written out: " + err.Error()}
	}
	if n := store.StoredSnapshotSize(snap); n > schema.MaxStoredConfigBytes {
		return snap, &schema.Problem{Severity: schema.SevError, Code: "E-CONFIG-SIZE", Rule: "stored-size",
			Message: fmt.Sprintf("the config would be %d bytes stored, over the %d bytes the core reads back: remove rows or entries before committing", n, schema.MaxStoredConfigBytes)}
	}
	return snap, nil
}

// newRecord builds the commit record. snap is the target's stored form when the caller has it.
func (e *Engine) newRecord(parent int, previous, target *schema.Config, a Actor, source, message string, revertTo *int, snap []byte) (*store.Record, error) {
	diff, err := json.Marshal(nonNil(schema.Diff(e.reg, previous, target)))
	if err != nil {
		return nil, err
	}
	if snap == nil {
		if snap, err = schema.Encode(target.Snapshot()); err != nil {
			return nil, err
		}
	}
	return &store.Record{Parent: parent, Time: e.now().UTC(), Author: a.User, Session: a.Session, Via: a.Via,
		Source: source, Message: message, RevertTo: revertTo, Diff: diff, Snapshot: snap}, nil
}

func (e *Engine) armConfirm(rev, previous int, d time.Duration, a Actor) error {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	e.guard.Confirm = &confirmGuard{Rev: rev, Previous: previous, Deadline: e.now().UTC().Add(d), User: a.User, Session: a.Session,
		due: e.dueAfter(d)}
	if err := e.saveGuardLocked(); err != nil {
		e.guard.Confirm = nil
		return err
	}
	e.bus.publish(Event{Kind: "confirm.started", Rev: rev, Time: e.now().UTC(),
		Data: map[string]any{"user": a.User, "confirm-by": e.guard.Confirm.Deadline}})
	return nil
}

func (e *Engine) applyAndVerify(ctx context.Context, plan recon.Plan, desired recon.States) (*StepFailure, []recon.Drift) {
	if err := e.graph.Apply(ctx, plan, e.Probe); err != nil {
		return stepFailure("apply", err), nil
	}
	e.Probe("verify:before")
	drift := e.graph.Verify(ctx, desired)
	e.Probe("verify:after")
	for _, d := range drift {
		if d.MustHold {
			return &StepFailure{Step: "verify", Subsystem: d.Subsystem, Error: d.String()}, drift
		}
	}
	return nil, drift
}

// finish is step 10: mark a revision applied, and make it what readers see. The audit
// entry goes first, so a crash between the two can only repeat the entry, never lose
// it, and it's on record before the commit is reported as a success.
func (e *Engine) finish(rev int, target *schema.Config, a Actor, c *candidate) error {
	entry := a.entry("commit.applied")
	entry.Commit, entry.Result = rev, "success"
	if err := e.audit.Append(entry); err != nil {
		return err
	}
	prevRev, prev := e.Running()
	// What follows the outcome is owed until it is done: a crash between the two is picked up at boot
	// The note is written first, so there is never an outcome without it.
	if err := e.stateDir.Save(postStepsFile, postSteps{Rev: rev, Parent: prevRev, Session: a.Session}); err != nil {
		return err
	}
	e.Probe("outcome:before")
	if err := e.commits.SetOutcome(store.Outcome{Rev: rev, Status: store.Applied, Time: e.now().UTC()}); err != nil {
		return err
	}
	e.Probe("outcome:after")
	e.running.Store(&runningConfig{rev: rev, cfg: target})
	e.afterOutcome(prev, target, a.Session, c)
	if err := e.stateDir.Remove(postStepsFile); err != nil {
		e.log.Error("removing the note of what follows an outcome", "error", err)
	}
	e.afterApplied(rev, target, c)
	e.tokenAlarms()
	e.refreshKeepAuth(rev, target)
	e.bus.publish(Event{Kind: "commit.applied", Rev: rev, Time: e.now().UTC(), Data: map[string]any{"user": a.User}})
	return nil
}

// postStepsFile notes the commit whose steps after its outcome are not yet known to be done.
// MaxConfirm is the longest confirm timer a commit may ask for (A-3968).
const MaxConfirm = 30 * time.Minute

const postStepsFile = "poststeps.json"

type postSteps struct {
	Rev     int    `json:"rev"`
	Parent  int    `json:"parent"`
	Session string `json:"session,omitempty"`
}

// afterOutcome is what an applied commit does to the state kept beside the config: password change
// times, web sessions, shells, the personal rows and second-factor enrolments of users who went or
// were renamed, and the candidates of removed users. Each compares the config before with the one
// after, so each is run once for a commit (boot runs them for a commit that crashed here).
func (e *Engine) afterOutcome(prev, target *schema.Config, session string, c *candidate) {
	e.recordPasswordChanges(prev, target)
	e.endStaleWebSessions(prev, target, session)
	e.endShellsWithoutPermission(target)
	// What goes or moves with a user's row waits for the confirm of a commit that has one: a lapsed
	// confirm brings the row back, and an enrolment dropped or moved meanwhile would not come with it
	// Confirm does these, from the revision the commit replaced. It waits for safe mode to end
	// too, as a revert of safe mode undoes every commit since its checkpoint (A-4073).
	if e.confirmPending() || e.safeModeHeld() {
		return
	}
	e.afterUsersSettled(prev, target, c)
}

// afterUsersSettled is what follows a user's row once the commit that changed it is final: the personal
// rows and second-factor enrolments of users who went or were renamed, and the candidates of removed users.
func (e *Engine) afterUsersSettled(prev, target *schema.Config, c *candidate) {
	e.dropRemovedUsersPersonal(prev, target)
	e.dropUIState(prev, target)
	e.followTOTPToRows(prev, target)
	e.dropOrphanedCandidates(prev, target, c)
}

// afterApplied tidies up what an applied commit left. None of this affects the
// outcome, so failures are logged and retried at the next chance.
func (e *Engine) afterApplied(rev int, target *schema.Config, c *candidate) {
	if err := e.stateDir.Remove(journalFile); err != nil {
		e.log.Error("removing the journal", "error", err)
	}
	if c != nil {
		e.dropCandidate(c)
	}
	e.pruneManaged(target)
	e.leaveFailsafe(context.Background())
	// A commit applies every subsystem whole, or reverts, so none is held closed now (M13-8).
	e.holdAlone(context.Background(), nil)
	e.clearFailedGuards()
	e.settleRemovals(context.Background())
}

// confirmPending is whether a commit waits for its confirm, or for the revert of one that lapsed.
func (e *Engine) confirmPending() bool {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	return e.guard.Confirm != nil
}

// safeModeHeld is whether the safe-mode guard is on, a failed revert of it included: the commits since its
// checkpoint are still waiting to be kept or undone.
func (e *Engine) safeModeHeld() bool {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	return e.guard.Safe != nil
}

// settleRemovals tells the subsystems that keep what a removal destroys that what the running config
// removed is final (A-2952). While a confirm is pending the commit may still be reverted, so nothing is
// told: the containers a commit removes are stopped and kept, and a revert brings them back whole. A
// failure is logged and the next pass or commit tries again; it never fails the commit.
//
// While safe mode is held nothing is told either: a commit made under it has no confirm, but safe mode's
// revert undoes every commit since the checkpoint, and the containers it removed must come back with their
// data. Safe mode ending by being left (SafeModeOff) settles; ending by a revert settles too, but then the
// rows the revert brought back have cancelled their removals, and what is left to settle is what the revert
// itself removed.
func (e *Engine) settleRemovals(ctx context.Context) {
	if e.graph == nil || e.confirmPending() || e.safeModeHeld() {
		return
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.opts.ApplyTimeout)
	defer cancel()
	for name, err := range e.graph.Settle(sctx) {
		e.log.Error("a removal could not be made final", "subsystem", name, "error", err)
	}
}

func (e *Engine) dropCandidate(c *candidate) {
	c.mu.Lock()
	c.gone = true
	c.mu.Unlock()
	if err := e.removeCandidateFile(c.id); err != nil {
		e.log.Error("removing a committed candidate", "candidate", c.id, "error", err)
	}
	c.mu.Lock()
	e.publishCandidate("committed", c, "")
	c.mu.Unlock()
	e.candMu.Lock()
	delete(e.candidates, c.id)
	e.candMu.Unlock()
}

// fail handles a commit that failed after its record was written: restore the
// previous revision, and record how it ended. The decision to revert is written
// first, so a crash during the revert carries on reverting rather than retrying
// the commit that failed.
func (e *Engine) fail(ctx context.Context, rec *store.Record, previous *schema.Config, rep *Report, f *StepFailure) {
	rep.Failed = f
	reason := f.Step + ": " + f.Error
	e.log.Error("commit failed, reverting", "rev", rec.Rev, "reason", reason)
	if err := e.saveRevertJournal(journal{Rev: rec.Rev, Attempts: 1, Revert: true, Reason: reason}); err != nil {
		// The comment above is not true now: a crash during the revert would be resolved from the
		// journal of the commit that was applying. Say so, where an operator will see it.
		e.log.Error("writing the journal", "error", err)
		e.raiseAlarm("commit-log", "the decision to revert revision "+strconv.Itoa(rec.Rev)+" can't be saved ("+err.Error()+"): if the daemon stops during the revert, the next start may retry that commit instead of abandoning it")
	}
	e.setPhase("revert")
	defer e.setPhase("commit")
	e.Probe("journal:after")
	e.dropConfirmFor(rec.Rev)
	err := e.restore(ctx, previous)
	status, repStatus := store.Reverted, StatusReverted
	if err != nil {
		status, repStatus = store.Failed, StatusRevertFailed
		reason += "; restoring failed too: " + err.Error()
	}
	e.endRecord(rec.Rev, status, reason)
	rep.Status = repStatus
}

func (e *Engine) dropConfirmFor(rev int) {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	if e.guard.Confirm != nil && e.guard.Confirm.Rev == rev {
		e.guard.Confirm = nil
		if err := e.saveGuardLocked(); err != nil {
			e.log.Error("clearing the confirm guard", "error", err)
		}
	}
}

// endRecord writes the outcome of a commit that didn't apply.
func (e *Engine) endRecord(rev int, status, reason string) {
	entry := System.entry("commit." + status)
	entry.Commit, entry.Detail, entry.Result = rev, reason, "failed"
	e.mustAudit(entry)
	e.Probe("outcome:before")
	o := store.Outcome{Rev: rev, Status: status, Time: e.now().UTC(), Reason: reason}
	if err := e.commits.SetOutcome(o); err != nil {
		e.log.Error("writing an outcome", "rev", rev, "error", err)
		e.raiseAlarm("commit-log", "the commit log can't be written: "+err.Error()+"; revision "+strconv.Itoa(rev)+" is still in flight, so new commits are refused until the outcome is written, which is retried at each new commit")
		e.pendingOutcome = &o
		return
	}
	e.outcomeWritten(o)
}

// outcomeWritten is what follows an outcome reaching the log: the journal goes, and the event is
// published.
func (e *Engine) outcomeWritten(o store.Outcome) {
	e.Probe("outcome:after")
	if err := e.stateDir.Remove(journalFile); err != nil {
		e.log.Error("removing the journal", "error", err)
	}
	e.bus.publish(Event{Kind: "commit." + o.Status, Rev: o.Rev, Time: e.now().UTC(), Detail: o.Reason})
}

// appendRecord appends a commit record. An outcome that couldn't be written earlier is written
// first, as the log refuses a new commit while one is in flight, and the box would otherwise stay
// closed to commits until a restart. If it still can't be written the append is refused
// as before, and the alarm says why.
func (e *Engine) appendRecord(rec *store.Record) error {
	if o := e.pendingOutcome; o != nil {
		err := e.commits.SetOutcome(*o)
		if err != nil && e.commits.Status(o.Rev) == "" {
			e.log.Error("writing an outcome again", "rev", o.Rev, "error", err)
			return fmt.Errorf("revision %d has no outcome yet, and writing it failed again: %w", o.Rev, err)
		}
		e.pendingOutcome = nil
		e.clearAlarm("commit-log")
		if err == nil {
			e.outcomeWritten(*o)
		}
	}
	return e.commits.Append(rec)
}

// saveRevertJournal writes the decision to revert. A failed write is tried twice more, as the
// usual cause is a moment of trouble on the disk.
func (e *Engine) saveRevertJournal(j journal) (err error) {
	for i := 0; i < 3; i++ {
		if err = e.stateDir.Save(journalFile, j); err == nil {
			return nil
		}
	}
	return err
}

// restore makes the kernel match a config, with rising force: a normal differential
// apply, then a full non-differential one, then each subsystem's failsafe state with
// an alarm. It's what every revert and every boot uses.
//
// Each attempt gets its own time budget, cut off from whatever came before. The most
// likely reason to be here is that an apply just ran out of time, and a revert sharing
// that deadline would fail at once and go straight to failsafe.
func (e *Engine) restore(ctx context.Context, cfg *schema.Config) error {
	attempt := func(f func(context.Context) error) error {
		actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.opts.ApplyTimeout)
		defer cancel()
		return f(actx)
	}
	var alone map[string]error
	if e.bootRep != nil {
		e.bootRep.Attempt(e.graph.Order(), cfg)
	}
	err := attempt(func(c context.Context) (err error) { alone, err = e.applyConfig(c, cfg, false); return err })
	if err == nil {
		e.holdAlone(ctx, alone)
		return nil
	}
	if e.bootRep != nil {
		e.bootRep.Failed("", err, true)
	}
	e.log.Error("restore failed, trying a full apply", "error", err)
	e.mustAudit(store.AuditEntry{Event: "restore.retry-full", User: "system", Via: "system", Result: "failed", Detail: err.Error()})
	if e.bootRep != nil {
		e.bootRep.Attempt(e.graph.Order(), cfg)
	}
	if err = attempt(func(c context.Context) (err error) { alone, err = e.applyConfig(c, cfg, true); return err }); err == nil {
		e.holdAlone(ctx, alone)
		return nil
	}
	if e.bootRep != nil {
		e.bootRep.Failed("", err, true)
	}
	e.enterFailsafe(ctx, "restoring failed: "+err.Error())
	return err
}

// heldClosed is the alarm kind of a subsystem held closed after it failed alone (M13-8), followed by
// its name.
const heldClosed = "held-closed:"

// holdAlone holds closed each subsystem that failed alone at a restore or a reconcile, with an alarm
// saying why, and clears the alarm of each that didn't (M13-8). The rest of the box is restored: a
// container's fault doesn't take the firewall's forwarding with it.
func (e *Engine) holdAlone(ctx context.Context, alone map[string]error) {
	e.holdAloneExcept(ctx, alone, nil)
}

// holdAloneExcept is holdAlone after a reconcile pass that skipped some subsystems: one skipped was
// never tried, so whatever held it closed before is still so, and its alarm stays (A-1471).
func (e *Engine) holdAloneExcept(ctx context.Context, alone map[string]error, skipped map[string]bool) {
	for _, a := range e.Alarms() {
		if name, ok := strings.CutPrefix(a.Kind, heldClosed); ok && alone[name] == nil && !skipped[name] {
			e.clearAlarm(a.Kind)
			e.log.Info("no longer held closed", "subsystem", name)
		}
	}
	names := slices.Sorted(maps.Keys(alone))
	for _, name := range names {
		hctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.opts.ApplyTimeout)
		detail := name + " is held closed, and the rest of the box was restored without it: " + alone[name].Error()
		if herr := e.graph.HoldClosed(hctx, name); herr != nil {
			detail += "; holding it closed failed too: " + herr.Error()
		}
		cancel()
		e.log.Error("a subsystem failed alone", "subsystem", name, "detail", detail)
		if !e.hasAlarmDetail(heldClosed+name, detail) {
			e.clearAlarm(heldClosed + name)
			e.mustAudit(store.AuditEntry{Event: "restore.held-closed", User: "system", Via: "system", Result: "failed", Detail: detail})
		}
		e.raiseAlarm(heldClosed+name, detail)
	}
}

// enterFailsafe loads each subsystem's last-resort state, raises an alarm, and stays.
func (e *Engine) enterFailsafe(ctx context.Context, why string) {
	e.log.Error("loading the failsafe state", "why", why)
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.opts.ApplyTimeout)
	defer cancel()
	detail := "the box is in its failsafe state: " + why
	ferr := e.graph.Failsafe(actx)
	if ferr != nil {
		detail += "; the failsafe also failed: " + ferr.Error()
	}
	if e.bootRep != nil {
		e.bootRep.Failsafe(ferr)
	}
	e.raiseAlarm("failsafe", detail)
}

// leaveFailsafe clears the failsafe alarm, and tells the subsystems whose failsafe state outlives the
// failsafe table (HA's fault of every instance) that the box has left it (A-3948, A-4061).
func (e *Engine) leaveFailsafe(ctx context.Context) {
	e.clearAlarm("failsafe")
	e.graph.LeaveFailsafe(ctx)
}

// InFailsafe reports whether the box is in its failsafe state: the alarm stands, through restarts.
func (e *Engine) InFailsafe() bool { return e.hasAlarm("failsafe") }

// applyConfig is one restore attempt. A subsystem that fails alone and fails, in its apply or with
// drift that must hold, comes back by name rather than failing the attempt (M13-8).
func (e *Engine) applyConfig(ctx context.Context, cfg *schema.Config, full bool) (map[string]error, error) {
	al, err := e.ids.Resolve(e.idsNeeded(cfg))
	if err != nil {
		return nil, err
	}
	if err := e.ids.Commit(al); err != nil {
		return nil, err
	}
	eff := e.runningEffective(cfg, al)
	e.graph.Prepare(ctx, eff)
	desired, err := e.graph.Compile(eff)
	if err != nil {
		return nil, err
	}
	alone := map[string]error{}
	// The boot's reporter hears where an attempt failed (A-845). Only Boot sets it.
	failed := func(sub string, err error, fatal bool) {
		if e.bootRep != nil {
			e.bootRep.Failed(sub, err, fatal)
		}
	}
	if full {
		// Everything, whether or not it looks different. This assumes nothing about
		// what's there, which is the point: the differential attempt just failed.
		out, err := e.graph.ApplyRestore(ctx, e.graph.MakePlan(desired, nil), e.Probe)
		maps.Copy(alone, out)
		if err != nil {
			f := stepFailure("apply", err)
			failed(f.Subsystem, errors.New(f.Error), true)
			return alone, err
		}
	}
	actual, err := e.graph.ReadActual(ctx)
	if err != nil {
		failed("", err, true)
		return alone, err
	}
	out, err := e.graph.ApplyRestore(ctx, e.graph.MakePlan(desired, actual), e.Probe)
	// The differential pass has the last word: one that failed alone in the full pass and applies now
	// isn't held closed.
	alone = out
	if err != nil {
		f := stepFailure("apply", err)
		failed(f.Subsystem, errors.New(f.Error), true)
		return alone, fmt.Errorf("%s %s: %s", f.Step, f.Subsystem, f.Error)
	}
	e.Probe("verify:before")
	drift := e.graph.Verify(ctx, desired)
	e.Probe("verify:after")
	for _, d := range drift {
		if !d.MustHold || alone[d.Subsystem] != nil {
			continue
		}
		if e.graph.FailsAloneNamed(d.Subsystem) {
			alone[d.Subsystem] = fmt.Errorf("verify %s: %s", d.Subsystem, d.String())
			failed(d.Subsystem, alone[d.Subsystem], false)
			continue
		}
		err := fmt.Errorf("verify %s: %s", d.Subsystem, d.String())
		failed(d.Subsystem, err, true)
		return alone, err
	}
	return alone, nil
}

// revertTo makes a new commit whose content is an old revision, and applies it. It
// skips validation, because undoing must not be blocked by a rule that the revision
// being undone changed, and never reverts itself: failing here means failsafe.
// Must hold lock.
func (e *Engine) revertTo(ctx context.Context, rev int, source string, a Actor, reason string) *Report {
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.opts.ApplyTimeout)
	defer cancel()
	e.setPhase("revert")
	defer e.setPhase("idle")
	curRev, latest := e.Running()
	rep := &Report{Status: StatusApplied, Latest: curRev, Rows: []schema.RowDiff{}, Plan: []recon.Op{}, Impact: summarize(nil)}
	cfg, err := e.configAt(rev)
	if err != nil {
		rep.Status = StatusRevertFailed
		rep.Failed = &StepFailure{Step: "load", Error: err.Error()}
		e.enterFailsafe(ctx, fmt.Sprintf("can't load revision %d to revert to: %s", rev, err))
		return rep
	}
	rep.Rows = nonNil(schema.Diff(e.reg, latest, cfg))
	if curRev == rev || cfg.Equal(latest) {
		// Same config, no new commit. Still reconcile, as a crash may have left a
		// partly applied commit in the kernel.
		if err := e.restore(actx, cfg); err != nil {
			rep.Status = StatusRevertFailed
			rep.Failed = &StepFailure{Step: "restore", Error: err.Error()}
		} else {
			rep.Status = StatusNoChange
		}
		return rep
	}
	to := rev
	rec, err := e.newRecord(curRev, latest, cfg, a, source, reason, &to, nil)
	if err == nil {
		err = e.appendRecord(rec)
	}
	if err == nil {
		rep.Rev = rec.Rev
		e.Probe("record:after")
		entry := a.entry("commit.record")
		entry.Commit, entry.Detail, entry.Result = rec.Rev, source+": "+reason, "success"
		e.mustAudit(entry)
		err = e.stateDir.Save(journalFile, journal{Rev: rec.Rev, Attempts: 1, Revert: true, Reason: reason})
	}
	if err != nil {
		// Without a record there can be no recovery point for this revert, but the
		// kernel can still be put right. Running stays what the log says.
		e.log.Error("recording a revert", "error", err)
		e.raiseAlarm("commit-log", "a revert couldn't be recorded: "+err.Error())
		if rerr := e.restore(actx, cfg); rerr != nil {
			rep.Status = StatusRevertFailed
			rep.Failed = &StepFailure{Step: "restore", Error: rerr.Error()}
			return rep
		}
		rep.Status = StatusRevertFailed
		rep.Failed = &StepFailure{Step: "record", Error: err.Error()}
		return rep
	}
	e.finishRevert(actx, rec, cfg, a, rep)
	return rep
}

// finishRevert applies a revert commit and records the result. Boot uses this too,
// when a revert was interrupted.
func (e *Engine) finishRevert(ctx context.Context, rec *store.Record, cfg *schema.Config, a Actor, rep *Report) {
	if err := e.restore(ctx, cfg); err != nil {
		rep.Status = StatusRevertFailed
		rep.Failed = &StepFailure{Step: "restore", Error: err.Error()}
		e.endRecord(rec.Rev, store.Failed, err.Error())
		return
	}
	if err := e.finish(rec.Rev, cfg, a, nil); err != nil {
		rep.Status = StatusRevertFailed
		rep.Failed = &StepFailure{Step: "finish", Error: err.Error()}
		e.raiseAlarm("commit-log", "a revert applied but couldn't be recorded: "+err.Error())
	}
}

// Rollback is a new commit with an old revision's content, through the normal
// pipeline. History is never rewritten. It doesn't touch managed or dynamic state.
func (e *Engine) Rollback(ctx context.Context, a Actor, to int, message string, acknowledge []string, dryRun bool) (*Report, error) {
	return e.Commit(ctx, Request{Actor: a, RollbackTo: &to, Message: message, Acknowledge: acknowledge, DryRun: dryRun})
}

// resolvedConfig is a config and the same with its secret names resolved.
type resolvedConfig struct{ in, out *schema.Config }

func (e *Engine) resolveSecretNames(c *schema.Config) *schema.Config {
	if r := e.resolved.Load(); r != nil && r.in == c {
		return r.out
	}
	out := c.ResolveSecretNames(e.reg)
	e.resolved.Store(&resolvedConfig{in: c, out: out})
	return out
}

// buildIDs is the identity numbers a build reads: the allocation's, or the box's own when none is given.
// lintLayer is the managed layer under c, for the rules that need what an addon holds in the kernel (N5).
func (e *Engine) lintLayer(c *schema.Config) *schema.Layer {
	l := e.managedLayer(c, e.ids.Owned())
	return &l
}

func buildIDs(e *Engine, al *store.Allocation) map[schema.PoolName]map[string]uint32 {
	if al != nil {
		return al.IDs
	}
	return e.ids.Owned()
}
