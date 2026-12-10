package commit

import (
	"context"
	"fmt"
)

// Quiet says why the box mustn't commit by itself now, or "" when it may: a candidate is open,
// safe mode is held, or a commit waits for its confirm. What the box commits by itself, such as a
// container's update-policy=auto, waits until an operator has finished (containers.md).
func (e *Engine) Quiet() string {
	e.guardMu.Lock()
	safe, confirm := e.guard.Safe != nil, e.guard.Confirm != nil
	e.guardMu.Unlock()
	switch {
	case safe:
		return "safe mode is held"
	case confirm:
		return "a commit waits for its confirm"
	}
	e.candMu.Lock()
	n := len(e.candidates)
	e.candMu.Unlock()
	if n > 0 {
		return fmt.Sprintf("%d candidates are open", n)
	}
	return ""
}

// SystemRow is a row the box writes by itself: added, or with ID, set.
type SystemRow struct {
	Path   string
	ID     string
	Fields map[string]any
}

// SystemCommit commits rows the box writes by itself, as the system with via naming what, through a
// candidate of its own, which is discarded whatever happens. With whenQuiet it's refused unless
// Quiet. Its warnings aren't acknowledged, so one the running config doesn't already have refuses
// it, as it would an operator's.
func (e *Engine) SystemCommit(ctx context.Context, via string, rows []SystemRow, message string, whenQuiet bool) (*Report, error) {
	if whenQuiet {
		if why := e.Quiet(); why != "" {
			return nil, refuse(ErrConflict, "E-QUIET", "quiet", "", "not now: "+why)
		}
	}
	a := Actor{User: "system", Via: via, Perms: AllPerms()}
	info, err := e.NewCandidate(a)
	if err != nil {
		return nil, err
	}
	defer e.Discard(a, info.ID)
	for _, r := range rows {
		if r.ID != "" {
			_, _, err = e.Set(a, info.ID, r.Path, r.ID, r.Fields, false)
		} else {
			_, _, err = e.Add(a, info.ID, r.Path, r.Fields, Placement{})
		}
		if err != nil {
			return nil, err
		}
	}
	rep, err := e.Commit(ctx, Request{Actor: a, Candidate: info.ID, Message: message})
	if err != nil {
		return rep, err
	}
	if rep.Status != StatusApplied {
		return rep, refuse(ErrConflict, "E-SYSTEM-COMMIT", "status", "", fmt.Sprintf("%s: %v", rep.Status, rep.Problems))
	}
	return rep, nil
}
