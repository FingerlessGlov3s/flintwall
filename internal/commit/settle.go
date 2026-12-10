package commit

import (
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
)

// What follows a user's row and what ended managed claims left is done when the commit that changed
// it is final. A confirm, or safe mode, makes that later than the commit, so what is owed is noted
// before the guard is cleared and saved, and removed after the steps: a stop between them leaves the
// note, and boot does the steps (A-4073). The steps are the ones afterOutcome holds back
// while a guard is on.

const settleFile = "settle.json"

const (
	settleConfirm = "confirm" // a confirmed commit: the revision it replaced against the running one
	settleSafe    = "safe"    // safe mode left: each applied commit since the checkpoint against the one before
)

type settleNote struct {
	Kind   string `json:"kind"`
	Parent int    `json:"parent"` // the revision to compare from: the replaced one, or the checkpoint
}

func (e *Engine) noteSettle(n settleNote) error { return e.stateDir.Save(settleFile, n) }

func (e *Engine) dropSettleNote() {
	if err := e.stateDir.Remove(settleFile); err != nil {
		e.log.Error("removing the note of what a confirm or safe mode owes", "error", err)
	}
}

// settleOwed does what a note says is owed, and removes it. With no note it does nothing. While a guard
// is on the steps are not owed yet and the note is kept.
func (e *Engine) settleOwed() {
	var n settleNote
	found, err := e.stateDir.Load(settleFile, &n)
	if err != nil {
		e.log.Error("reading the note of what a confirm or safe mode owes", "error", err)
		return
	}
	if !found || e.confirmPending() || e.safeModeHeld() {
		return
	}
	rev, cfg := e.Running()
	prev, err := e.configAt(n.Parent)
	if err != nil {
		e.log.Error("finishing what a confirmed commit or safe mode left for its users", "parent", n.Parent, "error", err)
		return
	}
	switch n.Kind {
	case settleSafe:
		// Each commit made under safe mode does what it would have done without it, in order: a user
		// removed and added back by two of them is dropped by the first.
		for _, r := range e.commits.Revisions() {
			if r <= n.Parent || r > rev || e.commits.Status(r) != store.Applied {
				continue
			}
			cur, cerr := e.configAt(r)
			if cerr != nil {
				e.log.Error("finishing what safe mode left for its users", "rev", r, "error", cerr)
				return
			}
			e.afterUsersSettled(prev, cur, nil)
			prev = cur
		}
	default:
		e.afterUsersSettled(prev, cfg, nil)
	}
	e.pruneManaged(cfg)
	e.dropSettleNote()
}

// afterRevertSettled is what a revert of a lapsed confirm or of safe mode owes the users: what followed a
// row the revert took away is dropped. A row it brought back keeps what it had, so the step that gives a
// new row no enrolment is not run.
func (e *Engine) afterRevertSettled(before, after *schema.Config) {
	e.dropRemovedUsersPersonal(before, after)
	e.dropUIState(before, after)
	e.dropOrphanedCandidates(before, after, nil)
}
