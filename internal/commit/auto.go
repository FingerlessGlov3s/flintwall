package commit

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
)

// Commit modes (D-05).
const (
	CommitStaged = "staged"
	CommitAuto   = "auto"
)

func commitModeOf(s *Session) string {
	if s.CommitMode == CommitAuto {
		return CommitAuto
	}
	return CommitStaged
}

// SetCommitMode sets a session's own commit mode, staged or auto (D-05). The client
// drives an auto session's commits, one after each command that changes its candidate,
// through the normal pipeline. The engine marks them, so history groups them and
// RollbackSession undoes them. Only the session itself can set it, so a script, or
// another admin, is never changed by it.
func (e *Engine) SetCommitMode(a Actor, mode string) error {
	if mode != CommitStaged && mode != CommitAuto {
		return refuse(ErrInvalid, "E-TYPE", "type", "/session", "commit-mode must be staged or auto")
	}
	if a.Session == "" {
		return refuse(ErrInvalid, "E-SESSION", "session", "/session", "auto-commit belongs to a session: send one")
	}
	if mode == CommitAuto {
		// Auto-commit with no right to commit would only stage, and say so on every
		// command. Say it once, here (A-373).
		if err := a.require(PermCommit, ""); err != nil {
			return err
		}
	}
	e.guardMu.Lock()
	s := e.sessions[a.Session]
	if s == nil || s.User != a.User {
		e.guardMu.Unlock()
		return refuse(ErrNotFound, "E-SESSION", "session", "/session", "no such session for this user")
	}
	before := commitModeOf(s)
	e.guardMu.Unlock()
	if before == mode {
		return nil
	}
	entry := a.entry("session.commit-mode")
	entry.Old, entry.New, entry.Result = before, mode, "success"
	if err := e.audit.Append(entry); err != nil {
		return err
	}
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	if s := e.sessions[a.Session]; s != nil {
		s.CommitMode = mode
	}
	return nil
}

// sessionAuto reports whether a session is in auto-commit mode.
func (e *Engine) sessionAuto(id string) bool {
	if id == "" {
		return false
	}
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	s := e.sessions[id]
	return s != nil && s.CommitMode == CommitAuto
}

// HistoryOf lists commits newest first, only one session's when session isn't empty.
// limit counts what's listed.
func (e *Engine) HistoryOf(limit int, session string) ([]HistoryEntry, error) {
	if session == "" {
		return e.History(limit)
	}
	out := []HistoryEntry{}
	for _, rev := range e.commits.Revisions() {
		h, err := e.historyEntry(rev, false)
		if err != nil {
			return nil, err
		}
		if h.Session != session {
			continue
		}
		out = append(out, h)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

// RollbackSession is one rollback that undoes every commit a session made (D-05): a new
// commit whose content is what was running before the session's first commit, through the
// normal pipeline. If another session's commit applied in between, it's refused, as that
// would undo someone else's work too (A-371).
func (e *Engine) RollbackSession(ctx context.Context, a Actor, session, message string, acknowledge []string, dryRun bool) (*Report, error) {
	return e.Commit(ctx, Request{Actor: a, RollbackSession: session, Message: message, Acknowledge: acknowledge, DryRun: dryRun})
}

// sessionRollback finds where undoing a session goes: what was running before its first
// applied commit. It lists the session's applied commits, and refuses if any other
// commit applied after that first one, other than a safe-mode or confirm revert that went
// back no further than it, which only undid commits in the run. Commits that never
// applied ran nothing, so they're neither. Holds lock.
func (e *Engine) sessionRollback(session string) (int, []int, *schema.Problem) {
	revs := e.commits.Revisions()
	slices.Reverse(revs)
	first := -1
	parent := 0
	var mine []int
	var foreign []string
	for _, rev := range revs {
		if o, err := e.commits.Outcome(rev); err != nil || o == nil || o.Status != store.Applied {
			continue
		}
		rec, err := e.commits.Record(rev)
		if err != nil {
			return 0, nil, &schema.Problem{Severity: schema.SevError, Code: "E-REV", Rule: "revision", Path: "/rollback", Field: "session",
				Message: fmt.Sprintf("revision %d can't be read: %v", rev, err)}
		}
		switch {
		case rec.Session == session:
			if first < 0 {
				first, parent = rev, rec.Parent
			}
			mine = append(mine, rev)
		case first < 0:
		case rec.RevertTo != nil && *rec.RevertTo >= parent &&
			(rec.Source == store.SourceSafeModeRevert || rec.Source == store.SourceConfirmRevert):
			// It went back to a point inside the run, so it only undid the run's commits.
		default:
			who := rec.Author
			if who == "" {
				who = "someone"
			}
			foreign = append(foreign, fmt.Sprintf("%d by %s", rev, who))
		}
	}
	if first < 0 {
		return 0, nil, &schema.Problem{Severity: schema.SevError, Code: "E-SESSION", Rule: "no-commits", Path: "/rollback", Field: "session",
			Message: "session " + session + " has no applied commits in history"}
	}
	if len(foreign) > 0 {
		return 0, nil, &schema.Problem{Severity: schema.SevError, Code: "E-ROLLBACK-SESSION", Rule: "interleaved", Path: "/rollback", Field: "session",
			Message: fmt.Sprintf("other commits applied after this session's first, %d: %s. Undoing the session would undo them too, so it's refused. /rollback to=%d undoes everything since, knowingly",
				first, strings.Join(foreign, ", "), parent)}
	}
	return parent, mine, nil
}

func revList(revs []int) string {
	parts := make([]string, len(revs))
	for i, r := range revs {
		parts[i] = strconv.Itoa(r)
	}
	return strings.Join(parts, ", ")
}
