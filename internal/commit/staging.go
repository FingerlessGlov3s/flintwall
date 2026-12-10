package commit

import (
	"errors"
	"fmt"
	"slices"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// A change that reaches a candidate in bulk, by an import or a restore, is held to what a direct edit
// asks of the same row, and a commit asks the write rule again (A-2890, A-2891, A-2896). The design is
// docs/design/import-design.md.

// stageCheck says which checks stagedProblems runs.
type stageCheck struct {
	// path asks the group's write rule and refuses a personal path. Only an actor with path rules is
	// asked: the general write permission is the caller's, as for a direct edit.
	path bool
	// immutable refuses a change to an immutable field of a row that was there before.
	immutable bool
	// bind holds a stored secret's reference to the field it was written for (A-1488). Only when
	// staging: at commit the candidate's own view would bind anything it holds.
	bind bool
	// supplied are references whose values this stage stored itself, from values the actor gave.
	supplied map[string]bool
	// view is the candidate as it was before this stage, for the binding.
	view *schema.Config
	// named are the paths the file names. An import that names a path its actor can neither read nor
	// write is refused whatever the file says there: asking only for rows that differ would make the
	// answer a test of whether a guess matches what is running.
	named []string
}

// stagedProblems checks every row the diff from to to changes. rows is schema.Diff(from, to).
func (e *Engine) stagedProblems(a Actor, rows []schema.RowDiff, from, to *schema.Config, sc stageCheck) []schema.Problem {
	var out []schema.Problem
	refused := map[string]bool{} // a path refused once is named once, however many rows it has
	if sc.path && a.Allow != nil {
		for _, path := range slices.Sorted(slices.Values(sc.named)) {
			if refused[path] || a.CanRead(path) || a.CanWrite(path) {
				continue
			}
			refused[path] = true
			out = append(out, errProblems(a.requirePath(PermWrite, path))...)
		}
	}
	for _, d := range rows {
		o := e.reg.Object(d.Path)
		if o == nil {
			continue
		}
		if sc.path && o.Personal {
			// A personal object is no one's config, an administrator's included.
			if !refused[d.Path] {
				refused[d.Path] = true
				out = append(out, errProblems(personalRefused(d.Path))...)
			}
			continue
		}
		if sc.path && a.Allow != nil && !refused[d.Path] {
			if err := e.rowWriteAllowed(a, d, from, to); err != nil {
				refused[d.Path] = true
				for _, p := range errProblems(err) {
					p.ID = d.ID
					out = append(out, p)
				}
				continue
			}
		}
		for _, fd := range d.Fields {
			f := o.Field(fd.Name)
			if f == nil {
				continue
			}
			if sc.immutable && f.Immutable && d.Op == "update" {
				out = append(out, schema.Problem{Severity: schema.SevError, Code: "E-IMMUTABLE", Path: d.Path, ID: d.ID, Field: f.Name,
					Rule: "immutable", Message: "can only be set when the row is added"})
				continue
			}
			if sc.bind && d.Op != "remove" && f.Secret() && a.Via != "system" {
				ref := fd.New.Str()
				if !schema.ValidSecretRef(ref) || sc.supplied[ref] || !e.secrets.Has(ref) {
					// A named secret has its own check at commit; a value given is not borrowed; a
					// reference to nothing borrows nothing, and the commit refuses it (checkSecrets) until
					// its value is entered again.
					continue
				}
				switch {
				case a.Owner != "":
					out = append(out, fieldProblem(o, d.ID, f, nil, errors.New("a managed write gives a secret's value, not a reference to a stored secret")))
				case !e.boundSecretRef(a, o, f.Name, ref, sc.view):
					out = append(out, fieldProblem(o, d.ID, f, nil, secretBoundError()))
				}
			}
		}
	}
	return out
}

// rowWriteAllowed is the write rule a direct edit of this row asks: a token row by its user, before and
// after, as a user's own tokens need no user-admin (SECUSER-3); any other row by its path.
func (e *Engine) rowWriteAllowed(a Actor, d schema.RowDiff, from, to *schema.Config) error {
	if d.Path != system.TokenPath {
		return a.requirePath(PermWrite, d.Path)
	}
	for _, cfg := range []*schema.Config{from, to} {
		if r, ok := cfg.Row(d.Path, d.ID); ok {
			if err := e.tokenWriteAllowed(a, cfg, r.Get("user").Str()); err != nil {
				return err
			}
		}
	}
	return nil
}

func errProblems(err error) []schema.Problem {
	var ce *Error
	if errors.As(err, &ce) {
		return slices.Clone(ce.Problems)
	}
	return []schema.Problem{{Severity: schema.SevError, Code: "E-PERM", Rule: "permission", Message: err.Error()}}
}

// stageError is a refused stage: forbidden if any problem is the write rule's, invalid otherwise.
func stageError(problems []schema.Problem) error {
	kind := ErrInvalid
	if slices.ContainsFunc(problems, func(p schema.Problem) bool { return p.Code == "E-PERM" }) {
		kind = ErrForbidden
	}
	return &Error{Kind: kind, Problems: problems}
}

// keepUnseen keeps running's rows of every path the actor can't read and the document does not name,
// so an import covers only what its actor can see or what the file says (A-2892).
func (e *Engine) keepUnseen(a Actor, cfg, running *schema.Config, named func(path string) bool) *schema.Config {
	if a.Allow == nil {
		return cfg
	}
	var b *schema.Builder
	for _, path := range e.reg.Paths() {
		o := e.reg.Object(path)
		if o.View || named(path) || a.CanRead(path) {
			continue
		}
		rows := running.Rows(path)
		if len(rows) == 0 {
			continue
		}
		if b == nil {
			b = cfg.Edit()
		}
		for _, r := range rows {
			b.Put(path, r)
		}
	}
	if b == nil {
		return cfg
	}
	return b.Done()
}

// dropOrphanedCandidates drops the candidates of each user whose row a commit removed or replaced with
// another row of the same name: a candidate belongs to a name, and a new user of a removed user's name
// must not inherit the old one's (A-2891). except is the candidate being committed, dropped anyway.
func (e *Engine) dropOrphanedCandidates(prev, next *schema.Config, except *candidate) {
	rowOf := func(cfg *schema.Config) map[string]string {
		m := map[string]string{}
		for _, r := range cfg.Rows(system.UserPath) {
			m[r.Get("name").Str()] = r.ID
		}
		return m
	}
	was, now := rowOf(prev), rowOf(next)
	gone := map[string]bool{}
	for name, id := range was {
		if now[name] != id {
			gone[name] = true
		}
	}
	if len(gone) == 0 {
		return
	}
	e.candMu.Lock()
	var drop []*candidate
	for _, c := range e.candidates {
		if c != except && gone[c.owner] {
			drop = append(drop, c)
		}
	}
	e.candMu.Unlock()
	for _, c := range drop {
		c.mu.Lock()
		n, committing := len(c.changes), c.committing
		c.mu.Unlock()
		if committing {
			continue
		}
		e.mustAudit(System.withEntry("candidate.discard", fmt.Sprintf("%s of %s, %d pending: its user's row was removed or replaced", c.id, c.owner, n)))
		e.dropCandidate(c)
	}
}

// withEntry is an audit entry by this actor, a success with a detail.
func (a Actor) withEntry(event, detail string) store.AuditEntry {
	en := a.entry(event)
	en.Result, en.Detail = "success", detail
	return en
}
