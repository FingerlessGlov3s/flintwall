package commit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/store"
)

// ApplyReplica commits a shared tree the HA primary sent, laid over this box's own overlay, as
// the secondary's side of config sync (settings/ha.md). The actor is the commit's original author,
// seen through the replicator, so the audit log names who made it and on which box. Warnings were
// acknowledged on the primary, so they're acknowledged here, and the commit goes through E-HA-50 as
// the replicator's. Nothing is applied if it doesn't validate: the error is sync-blocked's reason.
func (e *Engine) ApplyReplica(ctx context.Context, a Actor, shared *schema.Config, message string) (*Report, error) {
	a.Source = schemaha.ReplicaSource
	if a.Via == "" {
		a.Via = "replica"
	}
	if a.Perms == nil {
		a.Perms = map[Perm]bool{PermWrite: true, PermCommit: true}
	}
	// The secondary applies the shared half only: a tree that carries more is refused, not trimmed, so a
	// fault in the primary's split or a skew between releases is said and not applied (S-6).
	if f := schemaha.Foreign(e.reg, shared); len(f) > 0 {
		return nil, fmt.Errorf("the primary's tree carries what isn't shared and was not applied: %s", strings.Join(f, ", "))
	}
	// The running config is read once. The overlay the target is built from, the changes and the
	// candidate's base are all this one, so a commit of node settings that lands while the candidate is
	// made is not undone: it is newer than the base, and the commit merges over it, or fails its base check
	// and is tried again whole (A-3019).
	rev, latest := e.Running()
	_, overlay := schemaha.Split(e.reg, latest)
	target := schemaha.Merge(e.reg, shared, overlay)
	// A tree that changes nothing here makes no candidate and no audit entry: a candidate left open held
	// the box's own commits and, at the per-user bound, stopped replication (A-4090).
	if target.Equal(latest) {
		return &Report{Status: StatusNoChange, Rows: nonNil(schema.Diff(e.reg, latest, target))}, nil
	}
	info, err := e.NewCandidate(a)
	if err != nil {
		return nil, err
	}
	if afterReplicaCandidate != nil {
		afterReplicaCandidate()
	}
	if _, err := e.edit(a, info.ID, func(c *candidate, next *draft) ([]store.AuditEntry, error) {
		next.ReplaceAll(changesBetween(e.reg, latest, target))
		c.base = rev
		en := a.entry("config.replica")
		en.Detail = fmt.Sprintf("into candidate %s, %d changes: %s", c.id, next.Len(), message)
		return []store.AuditEntry{en}, nil
	}); err != nil {
		return nil, err
	}
	dry, err := e.Commit(ctx, Request{Actor: a, Candidate: info.ID, Message: message, DryRun: true})
	if err == nil {
		err = replicaFailed(dry, StatusOK, StatusNeedsAck, StatusNoChange)
	}
	if err != nil {
		e.Discard(a, info.ID)
		return dry, err
	}
	var ack []string
	if dry != nil {
		for _, p := range dry.Problems {
			if p.Severity == schema.SevWarning {
				ack = append(ack, p.Code)
			}
		}
	}
	rep, err := e.Commit(ctx, Request{Actor: a, Candidate: info.ID, Message: message, Acknowledge: ack})
	if err == nil {
		err = replicaFailed(rep, StatusApplied, StatusNoChange)
	}
	// A commit that found nothing to change (the running config moved to the same tree meanwhile) leaves
	// its candidate open as well as one that failed does (A-4090).
	if err != nil || (rep != nil && rep.Status == StatusNoChange) {
		e.Discard(a, info.ID)
	}
	return rep, err
}

// afterReplicaCandidate is a test's way to commit between the replica's candidate being made and its
// commit, where a node commit on the secondary can land.
var afterReplicaCandidate func()

// replicaFailed is an error unless the report's status is one of ok: Commit reports a commit that
// was refused, rejected or reverted in its report, not as an error, and a replica that didn't apply
// has to say so, or the replicator acks it and the secondary stays behind with nothing to say why
// (A-778).
func replicaFailed(rep *Report, ok ...string) error {
	if rep == nil {
		return errors.New("the commit returned no report")
	}
	for _, s := range ok {
		if rep.Status == s {
			return nil
		}
	}
	msg := rep.Status
	switch {
	case rep.Failed != nil:
		msg += ": " + rep.Failed.Step
		if rep.Failed.Subsystem != "" {
			msg += " " + rep.Failed.Subsystem
		}
		msg += ": " + rep.Failed.Error
	case len(rep.Problems) > 0:
		var ps []string
		for _, sev := range []schema.Severity{schema.SevError, schema.SevWarning} {
			for _, p := range rep.Problems {
				if p.Severity == sev {
					ps = append(ps, fmt.Sprintf("%s %s %s: %s", p.Code, p.Path, p.Field, p.Message))
				}
			}
			if len(ps) > 0 {
				break
			}
		}
		if len(ps) > 3 {
			ps = append(ps[:3], fmt.Sprintf("and %d more", len(ps)-3))
		}
		msg += ": " + strings.Join(ps, "; ")
	}
	return errors.New(msg)
}

// SetCommitHold gives the engine something to ask before each commit: a reason it can't go now,
// or empty. update-pair's freeze across an HA pair is one (A-654). A dry run and the HA
// replicator's own commits go through: neither is a change the freeze is for.
func (e *Engine) SetCommitHold(f func() string) {
	e.hold.Store(&f)
}

// SetPeerHealth gives /system/health/settings the peer's alarm summary (A-1506).
func (e *Engine) SetPeerHealth(f func() string) { e.peerHealth.Store(&f) }

// holdRefusal is the hold's reason as a refusal, or nil.
func (e *Engine) holdRefusal(req Request) *schema.Problem {
	if req.DryRun {
		return nil
	}
	// The update flow's hold applies to every commit, the replicator's too: a config that lands
	// between the clone and the reboot is on neither side of the update (E-UPDATE-BUSY).
	if f := e.updateHold.Load(); f != nil && *f != nil {
		if why := (*f)(); why != "" {
			return &schema.Problem{Severity: schema.SevError, Code: "E-UPDATE-BUSY", Rule: "update-hold", Message: why}
		}
	}
	f := e.hold.Load()
	if f == nil || *f == nil || req.Actor.Source == schemaha.ReplicaSource {
		return nil
	}
	if why := (*f)(); why != "" {
		return &schema.Problem{Severity: schema.SevError, Code: "E-HA-51", Rule: "update-freeze", Message: why}
	}
	return nil
}

// SetUpdateHold gives the engine the update flow's hold: a reason commits can't go now, or empty.
// It is asked before each commit that is not a dry run.
func (e *Engine) SetUpdateHold(f func() string) { e.updateHold.Store(&f) }

// SetTrialGuards gives the engine what it asks while an update is on trial: note is the warning a
// commit then carries (W-UPDATE-TRIAL), and reboot the reason /system/reboot is refused without
// force (E-REBOOT-2). Either returns empty when no update is on trial.
func (e *Engine) SetTrialGuards(note, reboot func() string) {
	e.trialNote.Store(&note)
	e.rebootGuard.Store(&reboot)
}

// SetCommitWarnings gives the engine a function of the config a commit would apply that returns the
// warnings the running box knows and the config can't say (W-SETTINGS-1). Replicated commits don't
// carry them: the primary's operator saw its own.
func (e *Engine) SetCommitWarnings(f func(*schema.Config) []schema.Problem) {
	e.commitWarnings.Store(&f)
}

func (e *Engine) runtimeWarnings(req Request, cfg *schema.Config) []schema.Problem {
	f := e.commitWarnings.Load()
	if f == nil || *f == nil || req.Actor.Source == schemaha.ReplicaSource {
		return nil
	}
	return (*f)(cfg)
}

func (e *Engine) trialWarning(req Request) *schema.Problem {
	f := e.trialNote.Load()
	if f == nil || *f == nil || req.Actor.Source == schemaha.ReplicaSource {
		return nil
	}
	if why := (*f)(); why != "" {
		return &schema.Problem{Severity: schema.SevWarning, Code: "W-UPDATE-TRIAL", Rule: "update-trial", Path: "/system/update", Message: why}
	}
	return nil
}

// AllocatedIDs is this box's identity numbers in use, by pool and owner: an HA primary sends them
// with its shared tree.
func (e *Engine) AllocatedIDs() map[schema.PoolName]map[string]uint32 { return e.ids.Owned() }

// AdoptIDs takes an HA primary's identity numbers before its tree is committed here, so connection
// marks, routing marks, tables and zones mean the same on both boxes (store.Allocator.Adopt). It
// takes the engine's lock, as a commit or reconcile pass saves the whole allocator state it resolved
// earlier under that lock: an adoption in between was put back silently. The allocator
// refuses a stale save too, so a path that missed the lock fails rather than losing it.
func (e *Engine) AdoptIDs(ctx context.Context, ids map[schema.PoolName]map[string]uint32) error {
	if len(ids) == 0 {
		return nil
	}
	if err := e.acquire(ctx); err != nil {
		return err
	}
	defer e.release()
	return e.ids.Adopt(ids)
}

// AlarmEvent is one raise, clear or change of severity, as the notifier and the SNMP trap are told of it.
type AlarmEvent struct {
	Event    string // alarm.raised, alarm.cleared or alarm.severity
	Kind     string
	Severity string
	Source   string
	Detail   string
	Raised   bool // false for a clear
	Time     time.Time
}

// OnAlarm sets what is told of each alarm event. It runs under the alarm lock, so it must not block or
// call back into the engine.
func (e *Engine) OnAlarm(f func(AlarmEvent)) { e.alarmHook.Store(&f) }
