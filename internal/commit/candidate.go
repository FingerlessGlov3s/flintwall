package commit

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// candidate is one session's staged edits. It's on disk from the moment it's made,
// so it survives a dropped connection or a daemon restart, and belongs to its owner
// rather than a connection: reattaching is just using it again.
type candidate struct {
	mu      sync.Mutex
	id      string
	owner   string
	base    int
	created time.Time
	touched time.Time
	// touchedAt is touched on the engine's elapsed clock, which expiry is measured on so a
	// stepped wall clock doesn't expire it (A-2931). A candidate read from disk has
	// none until the first expiry pass sets it from its age by the wall clock.
	touchedAt  dueTime
	changes    Changes
	committing bool
	gone       bool // committed, discarded or expired: nothing may save it again
	// via is the channel that started it, so a login can say where a candidate came from.
	via string
	// undo and redo are the steps back and forward over each edit, for /undo and /redo: only the rows
	// an edit changed, not a copy of every change (200 copies of a large candidate held hundreds of
	// megabytes). In memory only: after a restart, a candidate has its changes but no steps back.
	undo, redo []changeStep
	// sum is the digest of changes, kept up to date by each edit (A-2095).
	sum candidateSum
	// j is what is known of the candidate's journal on disk (A-2093).
	j candFile
	// vc is the merged view, kept between edits; nil until read.
	vc *viewCache
}

// CandidateInfo describes a candidate.
type CandidateInfo struct {
	ID      string    `json:"id"`
	Owner   string    `json:"owner"`
	Base    int       `json:"base"`
	Created time.Time `json:"created"`
	Touched time.Time `json:"touched"`
	Pending int       `json:"pending"`
	Via     string    `json:"via,omitempty"`
	Undo    int       `json:"undo"`
	Redo    int       `json:"redo"`
	// Digest changes when the staged changes do, and only then, so a client can tell
	// whether a command changed the candidate, as auto-commit needs (D-05).
	Digest string `json:"digest"`
	// Revealed holds a value a write generated that is shown once, on the reply to that write: a named
	// secret's auto, an API token's secret. It is in no later read, the candidate or the audit log.
	Revealed []Revealed `json:"revealed,omitempty"`
}

// Revealed is one generated value shown once.
type Revealed struct {
	Path  string `json:"path"`
	ID    string `json:"id"`
	Field string `json:"field"`
	Value string `json:"value"`
}

func (c *candidate) info() CandidateInfo {
	return CandidateInfo{ID: c.id, Owner: c.owner, Base: c.base, Created: c.created, Touched: c.touched, Pending: len(c.changes),
		Via: c.via, Undo: len(c.undo), Redo: len(c.redo), Digest: c.digest()}
}

// digest is a hash of the staged changes alone: not the base, which moves up by itself,
// nor the time of the last edit, which an edit that changes nothing also sets. It is the kept
// sum, which each edit updates with the rows it touched, so a read does not cost the
// candidate's size (A-2095).
func (c *candidate) digest() string {
	return hex.EncodeToString(c.sum[:8])
}

type candidateFile struct {
	ID      string       `json:"id"`
	Owner   string       `json:"owner"`
	Base    int          `json:"base"`
	Created time.Time    `json:"created"`
	Touched time.Time    `json:"touched"`
	Changes []changeFile `json:"changes"`
	Via     string       `json:"via,omitempty"`
}

type changeFile struct {
	Path  string                     `json:"path"`
	ID    string                     `json:"id"`
	Op    Op                         `json:"op"`
	Set   map[string]json.RawMessage `json:"set,omitempty"`
	Unset []string                   `json:"unset,omitempty"`
	Pos   string                     `json:"pos,omitempty"`
}

func (c *candidate) file() candidateFile {
	f := candidateFile{ID: c.id, Owner: c.owner, Base: c.base, Created: c.created, Touched: c.touched, Changes: []changeFile{}, Via: c.via}
	for _, key := range c.changes.keys() {
		f.Changes = append(f.Changes, fileOf(key, c.changes[key]))
	}
	return f
}

// loadCandidates reads saved candidates at boot. One that no longer parses, such as
// after a schema change, is set aside with an audit entry: it must not stop the box
// from starting, and it must not vanish silently either. One written by a newer
// Flintwall is left as it is, not read, and said so (A-2093).
func (e *Engine) loadCandidates() error {
	names, err := e.candDir.List()
	if err != nil {
		return err
	}
	journals, wholes := map[string]bool{}, map[string]bool{}
	var ids []string
	for _, n := range names {
		id, ok := strings.CutSuffix(n, journalSuffix)
		if ok {
			journals[id] = true
		} else if id, ok = strings.CutSuffix(n, wholeSuffix); ok {
			wholes[id] = true
		} else {
			continue
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	for _, id := range ids {
		c, err := e.loadCandidate(id, journals[id], wholes[id])
		if errors.Is(err, errNewerCandidate) {
			e.log.Error("candidate not read", "candidate", id, "error", err)
			e.mustAudit(store.AuditEntry{Event: "candidate.unreadable", User: "system", Via: "system", Result: "failed",
				Detail: "candidate " + id + " is kept but not read: " + err.Error()})
			continue
		}
		if err != nil {
			e.log.Error("candidate can't be loaded", "candidate", id, "error", err)
			e.mustAudit(store.AuditEntry{Event: "candidate.unreadable", User: "system", Via: "system", Result: "failed",
				Detail: "candidate " + id + " can't be read, and has been dropped: " + err.Error()})
			if rmErr := e.removeCandidateFile(id); rmErr != nil {
				return rmErr
			}
			continue
		}
		e.candidates[id] = c
	}
	return nil
}

func (e *Engine) decodeCandidate(f candidateFile) (*candidate, error) {
	c := &candidate{id: f.ID, owner: f.Owner, base: f.Base, created: f.Created, touched: f.Touched, changes: Changes{}, via: f.Via}
	for _, cf := range f.Changes {
		key, rc, err := e.decodeChange(cf)
		if err != nil {
			return nil, err
		}
		c.changes[key] = rc
	}
	return c, nil
}

// decodeChange reads one stored change, checking it against the schema.
func (e *Engine) decodeChange(cf changeFile) (schema.RowKey, *RowChange, error) {
	key := schema.RowKey{Path: cf.Path, ID: cf.ID}
	o := e.reg.Object(cf.Path)
	if o == nil {
		return key, nil, fmt.Errorf("%s: no such object type", cf.Path)
	}
	rc := &RowChange{Op: cf.Op, Pos: cf.Pos, Set: map[string]schema.Value{}}
	for name, raw := range cf.Set {
		fd := o.Field(name)
		if fd == nil {
			return key, nil, fmt.Errorf("%s %s: no such field", cf.Path, name)
		}
		in, err := schema.DecodeStrict(raw)
		if err != nil {
			return key, nil, fmt.Errorf("%s %s: %w", cf.Path, name, err)
		}
		v, err := fd.Type.Normalize(in)
		if err != nil {
			return key, nil, fmt.Errorf("%s %s: %w", cf.Path, name, err)
		}
		rc.Set[name] = v
	}
	for _, name := range cf.Unset {
		if o.Field(name) == nil {
			return key, nil, fmt.Errorf("%s %s: no such field", cf.Path, name)
		}
		rc.Set[name] = schema.Value{}
	}
	switch cf.Op {
	case OpAdd, OpUpdate, OpRemove:
	default:
		return key, nil, fmt.Errorf("%s %s: %q is not a change", cf.Path, cf.ID, cf.Op)
	}
	return key, rc, nil
}

// NewCandidate starts a new candidate on the running revision.
func (e *Engine) NewCandidate(a Actor) (CandidateInfo, error) {
	if err := a.require(PermWrite, ""); err != nil {
		return CandidateInfo{}, err
	}
	if err := e.candidateRoom(a.User); err != nil {
		return CandidateInfo{}, err
	}
	rev, _ := e.Running()
	now := e.now().UTC()
	c := &candidate{id: schema.NewID(), owner: a.User, base: rev, created: now, touched: now, changes: Changes{}, via: a.Via,
		touchedAt: e.dueAfter(0)}
	entry := a.entry("candidate.create")
	entry.Detail = c.id
	entry.Result = "success"
	if err := e.audit.Append(entry); err != nil {
		return CandidateInfo{}, err
	}
	if err := e.writeJournal(c); err != nil {
		return CandidateInfo{}, err
	}
	e.candMu.Lock()
	e.candidates[c.id] = c
	e.candMu.Unlock()
	e.publishCandidate("created", c, a.Session)
	return c.info(), nil
}

// publishCandidate puts a change of a candidate on the event socket, for its owner only: its id, how
// many changes it holds, its base, and which session made the change (A-3478).
func (e *Engine) publishCandidate(op string, c *candidate, session string) {
	e.bus.publish(Event{Kind: "candidate." + op, Time: e.now().UTC(), User: c.owner,
		Data: map[string]any{"id": c.id, "pending": len(c.changes), "base": c.base, "session": session}})
}

// Bounds on what one user may hold open. A candidate is kept in memory and on disk until
// candidate-retention runs out, and an open candidate holds the box's own commits back, so neither
// the number nor the size is left to the writer.
// Variables so a test can lower them.
var (
	maxCandidatesPerUser   = 64
	maxChangesPerCandidate = 100_000
)

// candidateRoom refuses a new candidate for a user who holds the most already.
func (e *Engine) candidateRoom(user string) error {
	e.candMu.Lock()
	defer e.candMu.Unlock()
	n := 0
	for _, c := range e.candidates {
		if c.owner == user {
			n++
		}
	}
	if n >= maxCandidatesPerUser {
		return refuse(ErrRateLimited, "E-CANDIDATE-LIMIT", "candidates", "",
			fmt.Sprintf("this user holds %d open candidates, which is the most: discard or commit one first", n))
	}
	return nil
}

// changeCount is the number of rows the draft's candidate would hold changes for.
func (d *draft) changeCount() int {
	n := len(d.from)
	for k, rc := range d.touched {
		_, had := d.from[k]
		switch {
		case rc == nil && had:
			n--
		case rc != nil && !had:
			n++
		}
	}
	return n
}

// Candidates lists the actor's own candidates: what they can reattach to.
func (e *Engine) Candidates(a Actor) []CandidateInfo {
	e.candMu.Lock()
	list := make([]*candidate, 0, len(e.candidates))
	for _, c := range e.candidates {
		list = append(list, c)
	}
	e.candMu.Unlock()
	out := []CandidateInfo{}
	for _, c := range list {
		c.mu.Lock()
		if c.owner == a.User {
			out = append(out, c.info())
		}
		c.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (e *Engine) candidate(a Actor, id string) (*candidate, error) {
	e.candMu.Lock()
	c := e.candidates[id]
	e.candMu.Unlock()
	if c == nil {
		return nil, refuse(ErrNotFound, "E-CANDIDATE", "candidate", "", "no such candidate")
	}
	// Same answer as for one that doesn't exist: a candidate id isn't something
	// another user needs to learn about.
	if c.owner != a.User {
		return nil, refuse(ErrNotFound, "E-CANDIDATE", "candidate", "", "no such candidate")
	}
	return c, nil
}

// CandidateInfoOf returns one candidate's details.
func (e *Engine) CandidateInfoOf(a Actor, id string) (CandidateInfo, error) {
	c, err := e.candidate(a, id)
	if err != nil {
		return CandidateInfo{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.info(), nil
}

// Discard drops a candidate and its edits.
func (e *Engine) Discard(a Actor, id string) error {
	c, err := e.candidate(a, id)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.committing {
		return refuse(ErrConflict, "E-CANDIDATE", "committing", "", "this candidate is being committed")
	}
	entry := a.entry("candidate.discard")
	entry.Detail = fmt.Sprintf("%s, %d pending", c.id, len(c.changes))
	entry.Result = "success"
	if err := e.audit.Append(entry); err != nil {
		return err
	}
	if err := e.removeCandidateFile(c.id); err != nil {
		return err
	}
	c.gone = true
	e.candMu.Lock()
	delete(e.candidates, c.id)
	e.candMu.Unlock()
	e.publishCandidate("discarded", c, a.Session)
	return nil
}

// View returns the candidate's merged config, for reading a candidate's view of
// the world without blocking on anything.
func (e *Engine) View(a Actor, id string) (*schema.Config, error) {
	c, err := e.candidate(a, id)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cfg, _, _, err := e.view(c)
	return cfg, err
}

// Placement says where a row of an ordered collection goes. Before and After are
// row selectors. Neither means the end of the list.
type Placement struct {
	Before string
	After  string
}

// placeKey is the position key for a row placed in an ordered path: between the row named and its
// neighbour, or after the last row, leaving out the row being moved. It reads only the neighbours, from
// the order the config keeps, so it costs a lookup rather than the path's size (A-2801).
func placeKey(o *schema.Object, cfg *schema.Config, at Placement, moving string) (string, error) {
	lo, hi, err := placeBounds(o, cfg, at, moving)
	if err != nil {
		return "", err
	}
	return schema.PosBetween(lo, hi)
}

// placeKeyAmong is placeKey for a path rows may also be published into: a row placed after every
// configured row goes ahead of the published rows that follow, not among them by chance (A-2934).
func (e *Engine) placeKeyAmong(o *schema.Object, cfg *schema.Config, at Placement, moving string) (string, error) {
	lo, hi, err := placeBounds(o, cfg, at, moving)
	if err != nil {
		return "", err
	}
	if hi == "" {
		for _, r := range e.managedSnapshot() {
			if r.Published && r.Path == o.Path && r.Pos > lo && (hi == "" || r.Pos < hi) {
				hi = r.Pos
			}
		}
	}
	return schema.PosBetween(lo, hi)
}

// placeBounds is the positions a placed row goes between: "" is the start or the end.
func placeBounds(o *schema.Object, cfg *schema.Config, at Placement, moving string) (lo, hi string, err error) {
	path := o.Path
	// The neighbours in the path's order with the moving row left out.
	prev := func(r schema.Row) (schema.Row, bool) {
		p, ok := cfg.RowBefore(path, r)
		if ok && p.ID == moving {
			p, ok = cfg.RowBefore(path, p)
		}
		return p, ok
	}
	next := func(r schema.Row) (schema.Row, bool) {
		n, ok := cfg.RowAfter(path, r)
		if ok && n.ID == moving {
			n, ok = cfg.RowAfter(path, n)
		}
		return n, ok
	}
	switch {
	case at.Before != "" && at.After != "":
		return "", "", refuse(ErrInvalid, "E-PLACE", "placement", path, "give before or after, not both")
	case at.Before != "":
		r, ok := schema.FindRow(o, cfg, at.Before)
		if !ok {
			return "", "", refuse(ErrNotFound, "E-PLACE", "placement", path, "no row "+at.Before+" to place before")
		}
		if r.ID != moving { // before itself: between nothing and nothing, as it always was
			hi = r.Pos
			if p, ok := prev(r); ok {
				lo = p.Pos
			}
		}
	case at.After != "":
		r, ok := schema.FindRow(o, cfg, at.After)
		if !ok {
			return "", "", refuse(ErrNotFound, "E-PLACE", "placement", path, "no row "+at.After+" to place after")
		}
		if r.ID == moving {
			// After itself: the front of the other rows, as it always was.
			if f, ok := cfg.FirstRow(path); ok && f.ID == moving {
				f, ok = next(f)
				if ok {
					hi = f.Pos
				}
			} else if ok {
				hi = f.Pos
			}
			break
		}
		lo = r.Pos
		if n, ok := next(r); ok {
			hi = n.Pos
		}
	default:
		if l, ok := cfg.LastRow(path); ok {
			if l.ID == moving {
				l, ok = prev(l)
			}
			if ok {
				lo = l.Pos
			}
		}
	}
	return lo, hi, nil
}

// edit runs an edit with the candidate locked, saves it, and audits it. The audit
// entries come first: if they can't be written, nothing changes (fail closed). The
// edit works on a draft, which copies only the rows it reads, and saving appends
// those rows to the candidate's journal (A-2093).
func (e *Engine) edit(a Actor, id string, f func(c *candidate, next *draft) ([]store.AuditEntry, error)) (CandidateInfo, error) {
	return e.editAs(a, id, "staged", f)
}

// editAs is edit, naming the change for the event socket.
func (e *Engine) editAs(a Actor, id, op string, f func(c *candidate, next *draft) ([]store.AuditEntry, error)) (CandidateInfo, error) {
	if err := a.require(PermWrite, ""); err != nil {
		return CandidateInfo{}, err
	}
	c, err := e.candidate(a, id)
	if err != nil {
		return CandidateInfo{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gone {
		// An edit that was waiting while the candidate finished. Saving it would bring a
		// committed candidate back to life at the next boot.
		return CandidateInfo{}, refuse(ErrNotFound, "E-CANDIDATE", "candidate", "", "no such candidate")
	}
	if c.committing {
		return CandidateInfo{}, refuse(ErrConflict, "E-CANDIDATE", "committing", "", "this candidate is being committed")
	}
	next := newDraft(c.changes)
	prevBase := c.base
	// The session is about to edit what it can see, which is the merged view. Moving
	// its base up to that first means a value it has just looked at and changed isn't
	// later reported as a conflict with itself. Nothing is lost: with no conflicts, this
	// is the same merge, and a later commit still conflicts where it should.
	if rev, latest := e.Running(); rev != c.base {
		if base, err := e.configAt(c.base); err == nil {
			if _, conflicts := Merge(base, latest, c.changes); len(conflicts) == 0 {
				next.rebase(base, latest, "")
				c.base = rev
			}
		}
	}
	entries, err := f(c, next)
	if err != nil {
		c.base = prevBase
		denied := a.entry("candidate.edit")
		denied.Result = "denied"
		denied.Detail = errorRule(err)
		if aerr := e.audit.Append(denied); aerr != nil {
			return CandidateInfo{}, aerr
		}
		return CandidateInfo{}, err
	}
	for _, en := range entries {
		en.Result = "success"
		if err := e.audit.Append(en); err != nil {
			c.base = prevBase
			return CandidateInfo{}, err
		}
	}
	if n := next.changeCount(); n > maxChangesPerCandidate && n > len(c.changes) {
		c.base = prevBase
		return CandidateInfo{}, refuse(ErrInvalid, "E-CANDIDATE-LIMIT", "changes", "",
			fmt.Sprintf("a candidate holds at most %d changed rows: commit or discard some first", maxChangesPerCandidate))
	}
	prevTouched, prevAt := c.touched, c.touchedAt
	c.touched, c.touchedAt = e.now().UTC(), e.dueAfter(0)
	step, err := e.saveDraft(c, next, prevBase)
	if err != nil {
		c.touched, c.touchedAt, c.base = prevTouched, prevAt, prevBase
		return CandidateInfo{}, err
	}
	if len(step.rows) > 0 || step.base != c.base {
		c.undo = append(c.undo, step)
		if len(c.undo) > maxUndo {
			c.undo = c.undo[1:]
		}
		c.redo = nil
	}
	e.publishCandidate(op, c, a.Session)
	return c.info(), nil
}

const maxUndo = 200

// changeStep is the rows an edit changed, as they were before it (a nil row was not there), and
// the base the candidate stood on before it. Applied to the later state it gives the earlier: an
// undo of a rebase goes back to the old base too, so the conflict the rebase resolved is one
// again, rather than the old values standing unflagged on the new base (A-2933).
type changeStep struct {
	rows map[schema.RowKey]*RowChange
	base int
}

func rowChangeEqual(x, y *RowChange) bool {
	if x.Op != y.Op || x.Pos != y.Pos || len(x.Set) != len(y.Set) {
		return false
	}
	for n, v := range x.Set {
		if w, ok := y.Set[n]; !ok || w != v {
			return false
		}
	}
	return true
}

func cloneRowChange(rc *RowChange) *RowChange {
	n := &RowChange{Op: rc.Op, Pos: rc.Pos, Set: make(map[string]schema.Value, len(rc.Set))}
	for f, v := range rc.Set {
		n.Set[f] = v
	}
	return n
}

// Undo takes back the last staged edit, and Redo puts it back (05-cli). Only staged edits:
// after a commit it's a rollback, which is a new commit. A step is saved as an edit of the
// rows it holds, so it costs those rows, and it is in the journal like any edit.
func (e *Engine) Undo(a Actor, id string, redo bool) (CandidateInfo, error) {
	if err := a.require(PermWrite, ""); err != nil {
		return CandidateInfo{}, err
	}
	c, err := e.candidate(a, id)
	if err != nil {
		return CandidateInfo{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gone || c.committing {
		return CandidateInfo{}, refuse(ErrConflict, "E-CANDIDATE", "candidate", "", "this candidate can't be changed now")
	}
	from, to := &c.undo, &c.redo
	word := "undo"
	if redo {
		from, to, word = &c.redo, &c.undo, "redo"
	}
	if len(*from) == 0 {
		return CandidateInfo{}, refuse(ErrConflict, "E-CANDIDATE", "nothing-to-"+word, "", "there's nothing to "+word)
	}
	back := (*from)[len(*from)-1]
	d := newDraft(c.changes)
	for k, rc := range back.rows {
		if rc == nil {
			d.Delete(k)
		} else {
			d.Put(k, cloneRowChange(rc))
		}
	}
	prevBase := c.base
	c.base = back.base
	step, err := e.saveDraft(c, d, prevBase)
	if err != nil {
		c.base = prevBase
		return CandidateInfo{}, err
	}
	*from = (*from)[:len(*from)-1]
	*to = append(*to, step)
	en := a.entry("candidate." + word)
	en.Detail, en.Result = c.id, "success"
	e.mustAudit(en)
	e.publishCandidate(word+"ne", c, a.Session)
	return c.info(), nil
}

// DiscardUnder drops a candidate's changes under a path, or to one row of it.
func (e *Engine) DiscardUnder(a Actor, id, path, selector string) (CandidateInfo, error) {
	rowID := ""
	if selector != "" {
		o := e.reg.Object(path)
		if o == nil {
			return CandidateInfo{}, refuse(ErrNotFound, "E-PATH", "path", path, "no such object type")
		}
		view, err := e.View(a, id)
		if err != nil {
			return CandidateInfo{}, err
		}
		r, ok := schema.FindRow(o, view, selector)
		if !ok {
			// A row removed in the candidate is only in running.
			_, running := e.Running()
			if r, ok = schema.FindRow(o, running, selector); !ok {
				return CandidateInfo{}, refuse(ErrNotFound, "E-ROW", "row", path, "no row "+selector)
			}
		}
		rowID = r.ID
	}
	return e.edit(a, id, func(c *candidate, next *draft) ([]store.AuditEntry, error) {
		n := 0
		for _, k := range next.Keys() {
			if underPath(k.Path, path) && (rowID == "" || k.ID == rowID) {
				next.Delete(k)
				n++
			}
		}
		en := a.entry("candidate.discard")
		en.Path, en.Detail = path, fmt.Sprintf("%d changes under %s %s", n, path, selector)
		return []store.AuditEntry{en}, nil
	})
}

// errorRule names the rule behind an error, for the audit log. Only the rule and
// location, as the message of a type error can quote what was typed.
func errorRule(err error) string {
	var ce *Error
	if errors.As(err, &ce) && len(ce.Problems) > 0 {
		p := ce.Problems[0]
		return strings.TrimSpace(p.Path + " " + p.Field + " " + p.Rule)
	}
	return "error"
}

// requireInBase refuses an edit to a row newer than this candidate's base. That can only
// happen when an unresolved conflict stopped the base moving up, and the merge couldn't
// tell the session's change to such a row from a newer commit's: one would silently
// overwrite the other.
func (e *Engine) requireInBase(c *candidate, path, id string) error {
	if id == schema.SingletonID {
		return nil
	}
	if ch := c.changes[schema.RowKey{Path: path, ID: id}]; ch != nil && ch.Op == OpAdd {
		return nil
	}
	base, err := e.configAt(c.base)
	if err != nil {
		return err
	}
	if _, ok := base.Row(path, id); !ok {
		return refuse(ErrConflict, "E-CONFLICT", "rebase-first", path,
			"this row is newer than the candidate's base, and the candidate has conflicts: rebase it first")
	}
	return nil
}

func (e *Engine) object(path string) (*schema.Object, error) {
	o := e.reg.Object(path)
	if o == nil {
		return nil, refuse(ErrNotFound, "E-UNKNOWN", "unknown-object", path, "no such object type")
	}
	return o, nil
}

func viewRefused(path string) error {
	return refuse(ErrInvalid, "E-READONLY", "read-only", path, "this is a read-only view. Writes go to the type's own path")
}

// normalizeFields checks a request's fields against the schema and converts them to
// stored values. Unknown fields and bad values are all reported together. Secrets
// are swapped for references here, before any other code sees the request.
//
// A nil value means back to the default. A secret left out of a form's save, or
// sent back as the is-set object a read returned, is left alone.
func (e *Engine) normalizeFields(a Actor, o *schema.Object, rowID string, view *schema.Config, current func(string) schema.Value,
	in map[string]any, rv *[]Revealed) (map[string]schema.Value, []store.AuditEntry, []schema.Problem) {
	out := map[string]schema.Value{}
	var problems []schema.Problem
	var entries []store.AuditEntry
	names := make([]string, 0, len(in))
	for n := range in {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		raw := in[name]
		f := o.Field(name)
		if f == nil {
			problems = append(problems, schema.UnknownField(o, name))
			continue
		}
		if raw == nil {
			out[name] = schema.Value{}
			continue
		}
		if f.Secret() {
			v, keep, entry, err := e.secretValue(a, o, f, current(name), raw, view, rowFor(o, rowID, view, in), rv)
			if err != nil {
				problems = append(problems, fieldProblem(o, rowID, f, nil, err))
				continue
			}
			if !keep {
				out[name] = v
				if entry != nil {
					entries = append(entries, *entry)
				}
			}
			continue
		}
		v, err := e.normalizeValue(view, f, raw)
		if err != nil {
			problems = append(problems, schema.FieldError(o, rowID, f, raw, err))
			continue
		}
		out[name] = v
	}
	return out, entries, problems
}

// normalizeValue resolves references, which may be given by name, then checks the
// value's type. Only the id is stored, so a rename needs no cascade.
func (e *Engine) normalizeValue(view *schema.Config, f *schema.Field, raw any) (schema.Value, error) {
	if o, ok := f.Type.(schema.OrType); ok {
		if rt, ok := o.Elem.(schema.RefType); ok {
			if s, isStr := raw.(string); isStr && slices.Contains(o.Words, s) {
				return o.Normalize(s)
			}
			id, err := e.resolveRef(view, rt.Path, raw)
			if err != nil {
				return schema.Value{}, err
			}
			return o.Normalize(id)
		}
	}
	switch t := f.Type.(type) {
	case schema.RefType:
		id, err := e.resolveRef(view, t.Path, raw)
		if err != nil {
			return schema.Value{}, err
		}
		return t.Normalize(id)
	case schema.ListType:
		if rt, ok := t.Elem.(schema.RefType); ok {
			list, ok := raw.([]any)
			if !ok {
				return schema.Value{}, errors.New("must be a list")
			}
			ids := make([]any, len(list))
			for i, item := range list {
				id, err := e.resolveRef(view, rt.Path, item)
				if err != nil {
					return schema.Value{}, fmt.Errorf("element %d: %w", i, err)
				}
				ids[i] = id
			}
			return t.Normalize(ids)
		}
	}
	return f.Type.Normalize(raw)
}

func (e *Engine) resolveRef(view *schema.Config, path string, raw any) (string, error) {
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("must refer to a row of %s", path)
	}
	r, ok := schema.FindRow(e.reg.Object(path), view, s)
	if !ok {
		// Not quoting what was typed: see Type.
		return "", fmt.Errorf("must refer to an existing row of %s", path)
	}
	return r.ID, nil
}

// secretValue handles a write to a secret field. A plain string is a value to
// store. {"secret-ref": ...} points at an existing secret. The is-set object a read
// returned means "unchanged". A value equal to the current one is also unchanged, so
// a form that re-sends what's there creates no diff.
func (e *Engine) secretValue(a Actor, o *schema.Object, f *schema.Field, current schema.Value, raw any, view *schema.Config, row schema.Row, rv *[]Revealed) (v schema.Value, keep bool, entry *store.AuditEntry, err error) {
	switch in := raw.(type) {
	case string:
		t, _ := f.Type.(schema.SecretType)
		if n, named := strings.CutPrefix(in, schema.SecretNamePrefix); named {
			return e.namedSecret(a, o, f, t, n, current, view)
		}
		plain := []byte(in)
		switch {
		case in == "none" && t.AllowNone:
			return schema.Value{}, false, nil, nil
		case in == "auto" && t.Generate != nil:
			gen, err := t.Generate()
			if err != nil {
				return schema.Value{}, false, nil, errors.New("a value couldn't be generated")
			}
			plain = gen
			if t.Reveal && rv != nil {
				// Shown once, on the reply to this write, and nowhere else.
				shown := string(gen)
				if t.RevealAs != nil {
					shown = t.RevealAs(row, gen)
				}
				*rv = append(*rv, Revealed{Path: o.Path, ID: row.ID, Field: f.Name, Value: shown})
			}
		case t.Check != nil:
			if err := t.Check(plain); err != nil {
				return schema.Value{}, false, nil, err
			}
		}
		if err := birdSecretProblem(o.Path, plain); err != nil {
			return schema.Value{}, false, nil, err
		}
		if o.Path == schema.NamedSecretPath && f.Name == "value" && in != "auto" {
			if err := e.secretStoreProblem(view, row, plain); err != nil {
				return schema.Value{}, false, nil, err
			}
		}
		if t.Canon != nil {
			// One value, one spelling, so writing it another way is no change.
			plain = t.Canon(plain)
		}
		if t.CheckConfig != nil {
			if err := t.CheckConfig(view, row, plain); err != nil {
				return schema.Value{}, false, nil, err
			}
		}
		if t.Hash != nil {
			// What's stored is the hash, so the same value again is found by verifying.
			if !current.IsZero() && t.Verify != nil {
				if stored, err := e.secrets.Get(current.Str()); err == nil && t.Verify(stored, plain) {
					return schema.Value{}, true, nil, nil
				}
			}
			if plain, err = t.Hash(plain); err != nil {
				return schema.Value{}, false, nil, errors.New("the value couldn't be hashed")
			}
		} else if !current.IsZero() && e.secrets.Matches(current.Str(), plain) {
			return schema.Value{}, true, nil, nil
		}
		ref, err := e.secrets.Put(plain)
		if err != nil {
			return schema.Value{}, false, nil, errors.New("the secret store can't be written")
		}
		v, err := f.Type.Normalize(ref)
		if err != nil {
			return schema.Value{}, false, nil, err
		}
		en := a.entry("secret.write")
		en.Path, en.Field, en.New = o.Path, f.Name, ref
		return v, false, &en, nil
	case map[string]any:
		if nm, ok := in["secret-name"]; ok {
			if len(in) != 1 {
				return schema.Value{}, false, nil, errors.New("must be a string, or an object with only secret-name")
			}
			t, _ := f.Type.(schema.SecretType)
			n, _ := nm.(string)
			return e.namedSecret(a, o, f, t, n, current, view)
		}
		if ref, ok := in["secret-ref"]; ok {
			if len(in) != 1 {
				return schema.Value{}, false, nil, errors.New("must be a string, or an object with only secret-ref")
			}
			s, _ := ref.(string)
			if a.Owner != "" {
				// A managed writer, such as an addon, writes a secret's value, never a reference: one
				// learned from a read or an export would point its field at a secret it was never
				// given, which AddonSecret would then hand it (A-793). Its own current reference sent
				// back is no change.
				if s != "" && s == current.Str() {
					return schema.Value{}, true, nil, nil
				}
				return schema.Value{}, false, nil, errors.New("a managed write gives a secret's value, not a reference to a stored secret")
			}
			if !schema.ValidSecretRef(s) || !e.secrets.Has(s) {
				return schema.Value{}, false, nil, errors.New("secret-ref doesn't name a stored secret")
			}
			if a.Via != "system" && !e.boundSecretRef(a, o, f.Name, s, view) {
				return schema.Value{}, false, nil, secretBoundError()
			}
			v, err := f.Type.Normalize(s)
			return v, false, nil, err
		}
		if _, ok := in["is-set"]; ok {
			return schema.Value{}, true, nil, nil
		}
	}
	return schema.Value{}, false, nil, errors.New("must be a string, or an object with secret-ref")
}

// rowFor is the row a secret is being written to, with the request's own key applied, so a
// check against the rest of the row, such as a password containing the user's name, sees
// what's being saved.
func rowFor(o *schema.Object, rowID string, view *schema.Config, in map[string]any) schema.Row {
	r, ok := view.Row(o.Path, rowID)
	if !ok {
		r = schema.NewRow(rowID, "")
	}
	if o.Key != "" && in[o.Key] != nil {
		if f := o.Field(o.Key); f != nil {
			if v, err := f.Type.Normalize(in[o.Key]); err == nil {
				r = r.With(o.Key, v)
			}
		}
	}
	// The row's other plain fields too, for what is derived from the row, as a token's shown form is
	// from its public id.
	for name, raw := range in {
		if f := o.Field(name); f != nil && !f.Secret() && name != o.Key && raw != nil {
			if v, err := f.Type.Normalize(raw); err == nil {
				r = r.With(name, v)
			}
		}
	}
	return r
}

// showValue is how a value appears in audit entries and messages: a secret is only
// ever (set) or (unset).
func showValue(f *schema.Field, v schema.Value) string {
	if f != nil && f.Secret() {
		if v.IsZero() {
			return "(unset)"
		}
		return "(set)"
	}
	if v.IsZero() {
		return "(unset)"
	}
	return v.String()
}

// Add stages a new row, and returns its id.
func (e *Engine) Add(a Actor, candID, path string, fields map[string]any, at Placement) (string, CandidateInfo, error) {
	o, err := e.object(path)
	if err != nil {
		return "", CandidateInfo{}, err
	}
	if path == system.TokenPath {
		// A user's own tokens need no user-admin (SECUSER-3); the box fills in the id and dates.
		user, _ := fields["user"].(string)
		if err := e.tokenWriteCheck(a, candID, user); err != nil {
			return "", CandidateInfo{}, err
		}
	} else if err := a.requirePath(PermWrite, path); err != nil {
		return "", CandidateInfo{}, err
	}
	// A field the box makes can't be given, whoever asks: the box fills it in below.
	if err := refuseComputed(o, fields); err != nil {
		return "", CandidateInfo{}, err
	}
	if path == system.TokenPath {
		if fields, err = e.tokenFields(fields, true); err != nil {
			return "", CandidateInfo{}, err
		}
	}
	if o.Personal {
		return "", CandidateInfo{}, personalRefused(path)
	}
	if o.View {
		return "", CandidateInfo{}, viewRefused(path)
	}
	if o.Kind == schema.Singleton {
		return "", CandidateInfo{}, refuse(ErrInvalid, "E-SINGLETON", "singleton", path, "this object has one row: use set")
	}
	id := schema.NewID()
	var revealed []Revealed
	info, err := e.edit(a, candID, func(c *candidate, next *draft) ([]store.AuditEntry, error) {
		revealed = revealed[:0]
		view, _, _, err := e.editView(c)
		if err != nil {
			return nil, err
		}
		vals, entries, problems := e.normalizeFields(a, o, id, view, func(string) schema.Value { return schema.Value{} }, fields, &revealed)
		if len(problems) > 0 {
			return nil, &Error{Kind: ErrInvalid, Problems: problems}
		}
		// A key that's generated when the row is made is in the config from then on, so
		// it survives reboots, backups and rollback like any other.
		for i := range o.Fields {
			f := &o.Fields[i]
			t, ok := f.Type.(schema.SecretType)
			if _, set := fields[f.Name]; !ok || set || !t.AutoOnAdd {
				continue
			}
			if (f.When != nil || len(f.WhenAll) > 0) && !f.Applies(o, func(n string) schema.Value { return vals[n] }) {
				continue
			}
			v, _, entry, err := e.secretValue(a, o, f, schema.Value{}, "auto", view, rowFor(o, id, view, fields), &revealed)
			if err != nil {
				return nil, &Error{Kind: ErrInvalid, Problems: []schema.Problem{schema.FieldError(o, id, f, nil, err)}}
			}
			vals[f.Name] = v
			entries = append(entries, *entry)
		}
		// Sparse: a value equal to the default isn't stored, so a form that sends
		// every field stores only what differs (R-04).
		set := map[string]schema.Value{}
		for name, v := range vals {
			if !v.IsZero() && (v != o.Field(name).DefaultValue() || o.Field(name).KeepDefault) {
				set[name] = v
			}
		}
		pos := ""
		if o.Kind == schema.Ordered {
			if pos, err = e.placeKeyAmong(o, view, at, ""); err != nil {
				return nil, err
			}
		} else if at != (Placement{}) {
			return nil, refuse(ErrInvalid, "E-PLACE", "placement", path, "only ordered collections have positions")
		}
		next.Put(schema.RowKey{Path: path, ID: id}, &RowChange{Op: OpAdd, Set: set, Pos: pos})
		en := a.entry("candidate.add")
		en.Path, en.Detail = path, id
		return append(entries, en), nil
	})
	info.Revealed = revealed
	return id, info, err
}

// Set stages field changes on a row. With replace, fields left out go back to their
// defaults, which is what a whole-form PUT means. It returns whether anything real
// changed, because saving with no real change must produce no diff (R-04).
func (e *Engine) Set(a Actor, candID, path, selector string, fields map[string]any, replace bool) (bool, CandidateInfo, error) {
	o, err := e.object(path)
	if err != nil {
		return false, CandidateInfo{}, err
	}
	if path == system.TokenPath {
		if err := e.tokenWriteCheck(a, candID, e.tokenUserOf(candID, a, selector)); err != nil {
			return false, CandidateInfo{}, err
		}
		if fields, err = e.tokenFields(fields, false); err != nil {
			return false, CandidateInfo{}, err
		}
	} else if err := a.requirePath(PermWrite, path); err != nil {
		return false, CandidateInfo{}, err
	}
	if o.Personal {
		return false, CandidateInfo{}, personalRefused(path)
	}
	if o.View {
		return false, CandidateInfo{}, viewRefused(path)
	}
	changed := false
	var revealed []Revealed
	info, err := e.edit(a, candID, func(c *candidate, next *draft) ([]store.AuditEntry, error) {
		revealed = revealed[:0]
		view, _, _, err := e.editView(c)
		if err != nil {
			return nil, err
		}
		row, ok := schema.FindRow(o, view, selector)
		if !ok {
			return nil, refuse(ErrNotFound, "E-ROW", "row", path, "no row "+selector)
		}
		if err := e.requireInBase(c, path, row.ID); err != nil {
			return nil, err
		}
		key := schema.RowKey{Path: path, ID: row.ID}
		// Text the resolver reads as root is for those who hold dns-raw (A-2060).
		for name, raw := range fields {
			if s, ok := raw.(string); ok && o.Field(name) != nil {
				if v, err := e.normalizeValue(view, o.Field(name), s); err == nil {
					if err := a.requireRaw(path, name, row.Get(name), v); err != nil {
						return nil, err
					}
				}
			}
		}

		fields := fields
		if replace {
			full := make(map[string]any, len(o.Fields))
			for i := range o.Fields {
				f := &o.Fields[i]
				// A secret left out of a whole-form save stays, as reads don't return it, and so does a
				// field that can't change (one the box sets, such as a token's id): leaving it out is not
				// asking for it to go.
				if !f.Secret() && !f.Immutable && !f.Computed {
					full[f.Name] = nil
				}
			}
			for k, v := range fields {
				full[k] = v
			}
			fields = full
		}

		vals, entries, problems := e.normalizeFields(a, o, row.ID, view, row.Get, fields, &revealed)
		if len(problems) > 0 {
			return nil, &Error{Kind: ErrInvalid, Problems: problems}
		}

		claims := e.claimsFor(e.runningConfig())
		// What the row is before this session's change to each field. The session
		// edits what it sees, so a value equal to that is no change, whatever the
		// base revision held.
		before := func(name string) schema.Value {
			if r, ok := e.runningConfig().Row(path, row.ID); ok {
				return r.Get(name)
			}
			if base, err := e.configAt(c.base); err == nil {
				if r, ok := base.Row(path, row.ID); ok {
					return r.Get(name)
				}
			}
			return schema.Value{}
		}

		ch := next.Get(key)
		if ch != nil && ch.Op == OpRemove {
			return nil, refuse(ErrConflict, "E-ROW", "removed", path, "this candidate removes that row")
		}
		adding := ch != nil && ch.Op == OpAdd
		if ch == nil {
			ch = &RowChange{Op: OpUpdate, Set: map[string]schema.Value{}}
		}

		names := make([]string, 0, len(vals))
		for n := range vals {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, name := range names {
			v := vals[name]
			f := o.Field(name)
			if row.Get(name) == v || (v == f.DefaultValue() && !f.KeepDefault && row.Get(name).IsZero()) {
				continue // nothing changes, including a value equal to the default
			}
			if f.Computed {
				// What a form read back is no change, and is let through above; anything else is the box's to say.
				problems = append(problems, computedProblem(path, row.ID, name))
				continue
			}
			if f.Immutable && !adding {
				problems = append(problems, schema.Problem{Severity: schema.SevError, Code: "E-IMMUTABLE", Path: path, ID: row.ID,
					Field: name, Rule: "immutable", Message: "can only be set when the row is added"})
				continue
			}
			if owner := exclusiveOwner(claims, path, row.ID, name); owner != "" {
				problems = append(problems, schema.Problem{Severity: schema.SevError, Code: "E-MANAGED", Path: path, ID: row.ID,
					Field: name, Rule: "managed", Message: "field is managed by " + owner})
				continue
			}
			if adding {
				if v.IsZero() || (v == f.DefaultValue() && !f.KeepDefault) {
					delete(ch.Set, name)
				} else {
					ch.Set[name] = v
				}
			} else {
				prior := before(name)
				if v == prior || (v == f.DefaultValue() && !f.KeepDefault && prior.IsZero()) {
					delete(ch.Set, name) // back where it started
				} else {
					ch.Set[name] = v
				}
			}
			changed = true
			en := a.entry("candidate.set")
			en.Path, en.Field, en.Detail = path, name, row.ID
			en.Old, en.New = showValue(f, row.Get(name)), showValue(f, v)
			entries = append(entries, en)
		}
		if len(problems) > 0 {
			return nil, &Error{Kind: ErrInvalid, Problems: problems}
		}
		if ch.Op == OpUpdate && len(ch.Set) == 0 && ch.Pos == "" {
			next.Delete(key)
		} else {
			next.Put(key, ch)
		}
		return entries, nil
	})
	info.Revealed = revealed
	return changed, info, err
}

// Remove stages removing a row. Removing something still referenced is an error
// listing the referrers.
func (e *Engine) Remove(a Actor, candID, path, selector string) (CandidateInfo, error) {
	o, err := e.object(path)
	if err != nil {
		return CandidateInfo{}, err
	}
	if path == system.TokenPath {
		if err := e.tokenWriteCheck(a, candID, e.tokenUserOf(candID, a, selector)); err != nil {
			return CandidateInfo{}, err
		}
	} else if err := a.requirePath(PermWrite, path); err != nil {
		return CandidateInfo{}, err
	}
	if o.Personal {
		return CandidateInfo{}, personalRefused(path)
	}
	if o.View {
		return CandidateInfo{}, viewRefused(path)
	}
	if o.Kind == schema.Singleton {
		return CandidateInfo{}, refuse(ErrInvalid, "E-SINGLETON", "singleton", path, "this object has one row, and it can't be removed")
	}
	return e.edit(a, candID, func(c *candidate, next *draft) ([]store.AuditEntry, error) {
		view, _, _, err := e.editView(c)
		if err != nil {
			return nil, err
		}
		row, ok := schema.FindRow(o, view, selector)
		if !ok {
			return nil, refuse(ErrNotFound, "E-ROW", "row", path, "no row "+selector)
		}
		if err := e.requireInBase(c, path, row.ID); err != nil {
			return nil, err
		}
		if path == system.SecretPath {
			if err := namedSecretRemoval(e.reg, view, row); err != nil {
				return nil, err
			}
		}
		if path == system.GroupPath {
			if err := groupHasMembers(view, row); err != nil {
				return nil, err
			}
		}
		if refs := schema.Referrers(e.reg, view, path, row.ID); len(refs) > 0 {
			return nil, referencedError(path, row.ID, refs)
		}
		key := schema.RowKey{Path: path, ID: row.ID}
		if ch := next.Get(key); ch != nil && ch.Op == OpAdd {
			next.Delete(key) // added and removed in one candidate: nothing happened
		} else {
			next.Put(key, &RowChange{Op: OpRemove})
		}
		en := a.entry("candidate.remove")
		en.Path, en.Detail = path, row.ID
		return []store.AuditEntry{en}, nil
	})
}

func referencedError(path, id string, refs []schema.Referrer) *Error {
	names := make([]string, len(refs))
	for i, r := range refs {
		names[i] = r.String()
	}
	return refuse(ErrConflict, "E-REFERENCED", "referenced", path, id+" is referenced by "+strings.Join(names, ", "))
}

// Move stages a new position for a row of an ordered collection. Only this row's key
// changes, so another session's insert or move elsewhere merges cleanly.
func (e *Engine) Move(a Actor, candID, path, selector string, at Placement) (CandidateInfo, error) {
	o, err := e.object(path)
	if err != nil {
		return CandidateInfo{}, err
	}
	if err := a.requirePath(PermWrite, path); err != nil {
		return CandidateInfo{}, err
	}
	if o.Kind != schema.Ordered {
		return CandidateInfo{}, refuse(ErrInvalid, "E-PLACE", "placement", path, "only ordered collections have positions")
	}
	return e.edit(a, candID, func(c *candidate, next *draft) ([]store.AuditEntry, error) {
		view, _, _, err := e.editView(c)
		if err != nil {
			return nil, err
		}
		row, ok := schema.FindRow(o, view, selector)
		if !ok {
			return nil, refuse(ErrNotFound, "E-ROW", "row", path, "no row "+selector)
		}
		if err := e.requireInBase(c, path, row.ID); err != nil {
			return nil, err
		}
		pos, err := e.placeKeyAmong(o, view, at, row.ID)
		if err != nil {
			return nil, err
		}
		key := schema.RowKey{Path: path, ID: row.ID}
		ch := next.Get(key)
		if ch == nil {
			ch = &RowChange{Op: OpUpdate, Set: map[string]schema.Value{}}
			next.Put(key, ch)
		}
		ch.Pos = pos
		en := a.entry("candidate.move")
		en.Path, en.Detail = path, row.ID
		return []store.AuditEntry{en}, nil
	})
}

// CandidateDiff is what /diff returns: the rows, and any conflicts.
type CandidateDiff struct {
	Candidate string           `json:"candidate"`
	Base      int              `json:"base"`
	Latest    int              `json:"latest"`
	Pending   int              `json:"pending"`
	Rows      []schema.RowDiff `json:"rows"`
	Conflicts []Conflict       `json:"conflicts,omitempty"`
}

// Diff shows what committing this candidate would change in the running config.
func (e *Engine) Diff(a Actor, id string) (*CandidateDiff, error) {
	c, err := e.candidate(a, id)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	merged, conflicts, rev, err := e.view(c)
	if err != nil {
		return nil, err
	}
	_, latest := e.Running()
	// The candidate's own changes are all shown: one on a path the actor can't read, as a change with
	// its name and values withheld, so the diff never hides what a commit would do (A-2895).
	rows := schema.Diff(e.reg, latest, merged)
	if a.Allow != nil {
		for i, r := range rows {
			if !a.CanRead(r.Path) {
				rows[i] = schema.RowDiff{Path: r.Path, ID: r.ID, Op: r.Op, Withheld: true}
			}
		}
	}
	if rows == nil {
		rows = []schema.RowDiff{}
	}
	return &CandidateDiff{Candidate: c.id, Base: c.base, Latest: rev, Pending: len(rows), Rows: rows, Conflicts: a.readableConflicts(conflicts)}, nil
}

// readableConflicts is the conflicts with the values of a path the actor may not read left out: the
// row and the reason stay, so the conflict is still said.
func (a Actor) readableConflicts(in []Conflict) []Conflict {
	if a.Allow == nil || len(in) == 0 {
		return in
	}
	out := make([]Conflict, len(in))
	for i, cf := range in {
		if !a.CanRead(cf.Path) {
			cf = Conflict{Path: cf.Path, ID: cf.ID, Field: cf.Field, Reason: cf.Reason}
		}
		out[i] = cf
	}
	return out
}

// DiffFrom is what's different between a revision and the candidate, or running with no
// candidate: /diff from=N.
func (e *Engine) DiffFrom(a Actor, id string, rev int) (*CandidateDiff, error) {
	if err := a.require(PermRead, ""); err != nil {
		return nil, err
	}
	old, err := e.configAtChecked(rev)
	if err != nil {
		return nil, err
	}
	cur, latest := e.Running()
	target := latest
	out := &CandidateDiff{Base: rev, Latest: cur}
	if id != "" {
		c, err := e.candidate(a, id)
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		merged, conflicts, _, err := e.view(c)
		c.mu.Unlock()
		if err != nil {
			return nil, err
		}
		target, out.Candidate, out.Conflicts = merged, c.id, a.readableConflicts(conflicts)
	}
	// Held to what the actor may read: a revision's diff is that revision's config (A-794).
	out.Rows = nonNil(a.readableDiff(schema.Diff(e.reg, old, target)))
	out.Pending = len(out.Rows)
	return out, nil
}

// Rebase moves a candidate onto the running revision, which is how conflicts get
// resolved. Without a choice it refuses and lists them. With "ours" the candidate's
// values win, and with "theirs" the newer commit's do.
func (e *Engine) Rebase(a Actor, id, resolve string) (CandidateInfo, error) {
	if resolve != "" && resolve != "ours" && resolve != "theirs" {
		return CandidateInfo{}, refuse(ErrInvalid, "E-REBASE", "resolve", "", "resolve must be ours or theirs")
	}
	return e.editAs(a, id, "rebased", func(c *candidate, next *draft) ([]store.AuditEntry, error) {
		rev, latest := e.Running()
		base, err := e.configAt(c.base)
		if err != nil {
			return nil, err
		}
		_, conflicts := Merge(base, latest, c.changes)
		if len(conflicts) > 0 && resolve == "" {
			out := &Error{Kind: ErrConflict}
			for _, cf := range conflicts {
				if !a.CanRead(cf.Path) {
					// The values are the path's, which this actor may write and not read.
					out.Problems = append(out.Problems, schema.Problem{Severity: schema.SevError, Code: "E-CONFLICT", Path: cf.Path, ID: cf.ID,
						Field: cf.Field, Rule: "conflict", Message: cf.Reason + ": the values are on a path this user can't read"})
					continue
				}
				out.Problems = append(out.Problems, e.conflictProblem(cf))
			}
			return nil, out
		}
		next.rebase(base, latest, resolve)
		en := a.entry("candidate.rebase")
		en.Detail = fmt.Sprintf("%s: from %d to %d, resolve=%s, %d conflicts", c.id, c.base, rev, resolve, len(conflicts))
		c.base = rev
		return []store.AuditEntry{en}, nil
	})
}

// rebaseChanges re-expresses changes against latest, in place. resolve says who wins
// where they conflict: "ours", "theirs", or "" when there's known to be no conflict.
func rebaseChanges(next Changes, base, latest *schema.Config, resolve string) {
	for key, ch := range next {
		lr, inLatest := latest.Row(key.Path, key.ID)
		br, inBase := base.Row(key.Path, key.ID)
		if key.ID == schema.SingletonID {
			if !inBase {
				br, inBase = schema.NewRow(key.ID, ""), true
			}
			if !inLatest {
				lr, inLatest = schema.NewRow(key.ID, ""), true
			}
		}
		switch ch.Op {
		case OpRemove:
			if !inLatest {
				delete(next, key)
			} else if inBase && !lr.Equal(br) && resolve == "theirs" {
				delete(next, key)
			}
		case OpUpdate:
			if !inLatest {
				if resolve == "theirs" {
					delete(next, key)
					continue
				}
				// Theirs removed it and ours still wants it, so ours adds it back.
				set := map[string]schema.Value{}
				for _, n := range br.Names() {
					set[n] = br.Get(n)
				}
				for n, v := range ch.Set {
					if v.IsZero() {
						delete(set, n)
					} else {
						set[n] = v
					}
				}
				pos := ch.Pos
				if pos == "" {
					pos = br.Pos
				}
				next[key] = &RowChange{Op: OpAdd, Set: set, Pos: pos}
				continue
			}
			if !inBase {
				br = lr
			}
			for name, ours := range ch.Set {
				theirs := lr.Get(name)
				if theirs == ours || (theirs != br.Get(name) && resolve == "theirs") {
					delete(ch.Set, name)
				}
			}
			if ch.Pos != "" && (ch.Pos == lr.Pos || (lr.Pos != br.Pos && resolve == "theirs")) {
				ch.Pos = ""
			}
			if len(ch.Set) == 0 && ch.Pos == "" {
				delete(next, key)
			}
		}
	}
}

func (e *Engine) runningConfig() *schema.Config {
	_, c := e.Running()
	return c
}

// expireCandidates drops candidates nobody has touched within the retention time.
func (e *Engine) expireCandidates(now time.Time) {
	e.candMu.Lock()
	list := make([]*candidate, 0, len(e.candidates))
	for _, c := range e.candidates {
		list = append(list, c)
	}
	e.candMu.Unlock()
	// A candidate read from disk has only the wall clock for its age, so it is an age cut like the others: the
	// clock guard is asked, and while it says the clock may be wrong the candidate starts its time again now, by the
	// elapsed clock, and loses nothing (A-4080).
	ageOK := true
	if cr := e.candidateRetention(); cr > 0 {
		due, fromDisk := 0, 0
		for _, c := range list {
			c.mu.Lock()
			if !c.touchedAt.set && !c.committing {
				fromDisk++
				if now.Sub(c.touched) > cr {
					due++
				}
			}
			c.mu.Unlock()
		}
		ageOK = e.clk.AllowFrom("the open candidates", due, fromDisk, 1<<30)
	}
	for _, c := range list {
		c.mu.Lock()
		if !c.touchedAt.set {
			// Read from disk: its age by the wall clock, from now on the elapsed clock. A time
			// in the future (the clock was set back since) is no age at all.
			age := max(now.Sub(c.touched), 0)
			if !ageOK {
				age = 0
			}
			c.touchedAt = e.dueAfter(-age)
		}
		if !c.committing && e.elapsed()-c.touchedAt.at > e.candidateRetention() {
			e.mustAudit(store.AuditEntry{Event: "candidate.expire", User: c.owner, Via: "system", Result: "success",
				Detail: fmt.Sprintf("%s, %d pending", c.id, len(c.changes))})
			if err := e.removeCandidateFile(c.id); err != nil {
				e.log.Error("expiring candidate", "candidate", c.id, "error", err)
			} else {
				c.gone = true
				e.candMu.Lock()
				delete(e.candidates, c.id)
				e.candMu.Unlock()
				e.publishCandidate("discarded", c, "")
			}
		}
		c.mu.Unlock()
	}
}
