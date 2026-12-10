package commit

import (
	"errors"

	"flintwall.org/flintwall/internal/schema"
)

// A stored secret's reference is bound to the path and field it was written for (A-1488). Reads, the
// JSON export and the audit trail show references, so a write that took any existing one would let
// someone who can write a single secret field that leaves the box (a feed's url-auth, a backup
// credential) point it at a user's password hash or a tunnel key and have the box send it. A
// reference is taken only if it is already the value of this field on this path in the running
// config, a retained revision, or one of the actor's own candidates. Row copy, re-import of this
// box's own export and undoing an edit all stay inside that set.

const secretBoundMessage = "a stored secret can be reused only by the field it was written for: give the value, or name a /system/secret"

// boundSecretRef reports whether ref may be the value of field on the object at path for this actor.
func (e *Engine) boundSecretRef(a Actor, o *schema.Object, field, ref string, view *schema.Config) bool {
	holds := func(cfg *schema.Config) bool {
		if cfg == nil {
			return false
		}
		for _, r := range cfg.Rows(o.Path) {
			if r.Get(field).Str() == ref {
				return true
			}
		}
		return false
	}
	if holds(view) {
		return true
	}
	if _, running := e.Running(); holds(running) {
		return true
	}
	// The actor's own candidates: an edit staged there is theirs.
	e.candMu.Lock()
	cands := make([]*candidate, 0, len(e.candidates))
	for _, c := range e.candidates {
		cands = append(cands, c)
	}
	e.candMu.Unlock()
	for _, c := range cands {
		// The candidate being edited holds its own lock, and its staged values are in view already;
		// one busy elsewhere is skipped rather than waited for.
		if !c.mu.TryLock() {
			continue
		}
		own := c.owner == a.User
		found := false
		if own {
			for key, ch := range c.changes {
				if key.Path != o.Path {
					continue
				}
				if v, ok := ch.Set[field]; ok && v.Str() == ref {
					found = true
					break
				}
			}
		}
		c.mu.Unlock()
		if found {
			return true
		}
	}
	// Retained revisions, newest first, so an edit undone a moment ago is found at once.
	// Read from what was kept of each revision, so a reference nobody stored does not decode them all.
	revs := e.commits.Revisions()
	for i := len(revs) - 1; i >= 0; i-- {
		if d, err := e.revisionData(revs[i], false); err == nil && d.values[revValueKey(o.Path, field)][ref] {
			return true
		}
	}
	return false
}

// codedError is a secret write's refusal that carries its own E- code, rather than the generic type
// error, so the code is in the problem the client reads.
type codedError struct{ code, rule, msg string }

func (c *codedError) Error() string { return c.msg }

func secretBoundError() error {
	return &codedError{code: "E-SECRET-1", rule: "secret-bound", msg: secretBoundMessage}
}

// fieldProblem is schema.FieldError with the error's own code, if it has one.
func fieldProblem(o *schema.Object, id string, f *schema.Field, in any, err error) schema.Problem {
	p := schema.FieldError(o, id, f, in, err)
	var ce *codedError
	if errors.As(err, &ce) {
		p.Code, p.Rule = ce.code, ce.rule
	}
	return p
}
