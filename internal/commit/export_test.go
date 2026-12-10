package commit

import (
	"context"
	"errors"
	"flintwall.org/flintwall/internal/store"
	"fmt"
	"io/fs"
	"reflect"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// SmuggleManagedRef puts a reference into an owner's managed record as if it had got there by some
// route other than the owner's own write, such as a managed store written before A-793. Only for
// tests: nothing in the engine writes a record this way.
func SmuggleManagedRef(e *Engine, owner, path, id, field, ref string) {
	v, err := e.reg.Object(path).Field(field).Type.Normalize(ref)
	if err != nil {
		panic(err)
	}
	e.managedMu.Lock()
	defer e.managedMu.Unlock()
	for i := range e.managed {
		r := &e.managed[i]
		if r.Owner == owner && r.Path == path && r.ID == id && !r.Published {
			r.Fields[field] = v
			return
		}
	}
	e.managed = append(e.managed, managedRecord{Path: path, ID: id, Owner: owner, OnRelease: schema.ReleaseClear,
		Fields: map[string]schema.Value{field: v}})
}

// StageRawForTest stages an update of a row as a route that asks nothing of it would, such as a
// candidate staged before the commit-time checks of A-2891 and A-2896: only for tests of those checks.
func StageRawForTest(e *Engine, a Actor, candID, path, id string, set map[string]schema.Value) error {
	_, err := e.edit(a, candID, func(c *candidate, next *draft) ([]store.AuditEntry, error) {
		next.Put(schema.RowKey{Path: path, ID: id}, &RowChange{Op: OpUpdate, Set: set})
		return nil, nil
	})
	return err
}

// RaiseAlarmForTest raises an alarm as the engine does for its own faults.
func RaiseAlarmForTest(e *Engine, kind, detail string) { e.raiseAlarm(kind, detail) }

// CheckCodeForTest is checkCode, for a measurement and a lock test: 0 wrong, 1 right, 2 wait.
func CheckCodeForTest(e *Engine, user, code string, now time.Time) (int, string, error) {
	r, how, err := e.checkCode(user, code, now)
	return int(r), how, err
}

// FailAuditForTest makes the audit log's writes fail with err until the returned function is called.
func FailAuditForTest(e *Engine, err error) func() { return e.audit.InjectSyncFailure(err) }

// PruneAuditForTest prunes the audit log with limits of the test's choosing, as the hourly pass does
// with the configured ones.
func PruneAuditForTest(e *Engine, ret time.Duration, max int64) { e.pruneAuditWith(ret, max) }

// SegmentAuditForTest makes the audit log seal its active file at n bytes.
func SegmentAuditForTest(e *Engine, n int64) { e.audit.SetSegmentSize(n) }

// FailAuditReadForTest makes scans of the audit log fail with err until the returned function is called.
func FailAuditReadForTest(e *Engine, err error) func() { return e.audit.InjectReadFailure(err) }

// CheckSecretKeyForTest runs the engine's check of the secret store.
func CheckSecretKeyForTest(e *Engine) { e.checkSecretKey() }

// ForwardOnceForTest sends one batch of audit entries to the forward-action, as the loop does, and
// says whether there may be more.
func ForwardOnceForTest(e *Engine, ctx context.Context) bool {
	e.startForwarding()
	return e.forwardOnce(ctx)
}

// AuditNForTest appends n small entries to the audit log.
func AuditNForTest(e *Engine, n int) {
	for i := 0; i < n; i++ {
		e.mustAudit(store.AuditEntry{Event: "test.entry", User: "t", Result: "success"})
	}
}

// TokenLedgerSizes is the size of the token ledger's per-source tables and its use table.
func TokenLedgerSizes(e *Engine) (failures, locked, audited, use int) {
	l := e.tokens()
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.failures), len(l.locked), len(l.auditedAt), len(l.use)
}

// HoldEngineForTest takes the lock a commit and a reconcile pass hold, until the returned function
// is called.
func HoldEngineForTest(e *Engine) func() {
	if err := e.acquire(context.Background()); err != nil {
		panic(err)
	}
	return e.release
}

// AppendAuditForTest writes an entry to the audit log as the engine's own paths do.
func AppendAuditForTest(e *Engine, en store.AuditEntry) error { return e.audit.Append(en) }

// CandidateConsistentForTest checks a candidate's kept digest and kept view against the ones worked out
// again from all of its changes (A-2095), and says what differs: "" when nothing does.
func CandidateConsistentForTest(e *Engine, id string) string {
	e.candMu.Lock()
	c := e.candidates[id]
	e.candMu.Unlock()
	if c == nil {
		return "no such candidate"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if whole := wholeSum(c.changes); c.sum != whole {
		return fmt.Sprintf("kept digest %s, worked out from all %d changes %s", c.sum, len(c.changes), whole)
	}
	if c.vc == nil {
		return ""
	}
	cfg, conflicts := c.vc.cfg, c.vc.conflictList()
	base, err := e.configAt(c.base)
	if err != nil {
		return err.Error()
	}
	_, latest := e.Running()
	if c.vc.latest != latest || c.vc.base != c.base {
		return "" // stale, and made again at the next read
	}
	want, wantConflicts := Merge(base, latest, c.changes)
	if !cfg.Equal(want) {
		return fmt.Sprintf("kept view differs from the merge of all changes:\n%v\n%v", cfg.Snapshot(), want.Snapshot())
	}
	if !reflect.DeepEqual(conflicts, wantConflicts) {
		return fmt.Sprintf("kept conflicts %v, merge gives %v", conflicts, wantConflicts)
	}
	// What the kept view keeps of its paths, the order and the key index, changed in place with each
	// edit (A-2800, A-2801): the same as the rows give, and the same answers as the fresh merge, which
	// builds its own from scratch.
	if err := cfg.CheckKept(); err != nil {
		return "kept view: " + err.Error()
	}
	for _, p := range want.Paths() {
		o := e.reg.Object(p)
		if o == nil || o.Kind == schema.Singleton {
			continue
		}
		got, wantRows := cfg.Rows(p), want.Rows(p)
		if len(got) != len(wantRows) {
			return fmt.Sprintf("%s: the kept view has %d rows in order, the merge %d", p, len(got), len(wantRows))
		}
		for i := range got {
			if !got[i].Equal(wantRows[i]) {
				return fmt.Sprintf("%s: row %d of the kept view is %s, of the merge %s", p, i, got[i].ID, wantRows[i].ID)
			}
			if o.Key == "" {
				continue
			}
			k := got[i].Get(o.Key).Str()
			x, xok := schema.FindRow(o, cfg, k)
			y, yok := schema.FindRow(o, want, k)
			if xok != yok || x.ID != y.ID {
				return fmt.Sprintf("%s: %s names %s in the kept view, %s in the merge", p, k, x.ID, y.ID)
			}
		}
	}
	return ""
}

// PlaceKeyForTest is placeKey: the position a row placed in an ordered path is given.
func PlaceKeyForTest(o *schema.Object, cfg *schema.Config, before, after, moving string) (string, error) {
	return placeKey(o, cfg, Placement{Before: before, After: after}, moving)
}

// PlaceBoundsForTest is placeBounds: the positions a placed row goes between, as the key has a random
// tail.
func PlaceBoundsForTest(o *schema.Object, cfg *schema.Config, before, after, moving string) (lo, hi string, err error) {
	return placeBounds(o, cfg, Placement{Before: before, After: after}, moving)
}

// KeptViewCheckForTest reads what the kept view keeps without handing the view out (which would make
// the next edit copy it rather than change it in place): CandidateConsistentForTest's checks, and each
// selector of names (by path, such as every name a test has used, so a name that went with a rename or a
// removal is checked too) looked up in the kept view and in a fresh merge. It returns the kept view, only
// to compare with the one of the step before (the same config after an edit: changed in place), or nil
// when there is none or it was handed out; and the key of every row of the paths of names now, from the
// merge.
func KeptViewCheckForTest(e *Engine, id string, names map[string][]string) (msg string, kept any, now map[string][]string) {
	if msg = CandidateConsistentForTest(e, id); msg != "" {
		return msg, nil, nil
	}
	e.candMu.Lock()
	c := e.candidates[id]
	e.candMu.Unlock()
	if c == nil {
		return "no such candidate", nil, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	base, err := e.configAt(c.base)
	if err != nil {
		return err.Error(), nil, nil
	}
	_, latest := e.Running()
	want, _ := Merge(base, latest, c.changes)
	now = map[string][]string{}
	for path := range names {
		o := e.reg.Object(path)
		for _, r := range want.Rows(path) {
			now[path] = append(now[path], r.Get(o.Key).Str())
		}
	}
	if c.vc == nil || c.vc.latest != latest || c.vc.base != c.base {
		return "", nil, now
	}
	for path, sels := range names {
		o := e.reg.Object(path)
		for _, sel := range sels {
			x, xok := schema.FindRow(o, c.vc.cfg, sel)
			y, yok := schema.FindRow(o, want, sel)
			if xok != yok || x.ID != y.ID {
				return fmt.Sprintf("%s %s: the kept view finds %q %v, the merge %q %v", path, sel, x.ID, xok, y.ID, yok), nil, nil
			}
		}
	}
	if c.vc.shared {
		return "", nil, now
	}
	return "", c.vc.cfg, now
}

// ShellChildForTest makes the session a shell would have, under parent, with no process behind it, so a
// test can see which commits end it.
func ShellChildForTest(e *Engine, a Actor, parent string) (string, error) {
	s, err := e.childSession(a, parent, "shell")
	if err != nil {
		return "", err
	}
	return s.ID, nil
}

// SetMaxTokenSourcesForTest changes the cap on the token ledger's per-source tables, and returns what puts it back.
func SetMaxTokenSourcesForTest(n int) func() {
	old := maxTokenSources
	maxTokenSources = n
	return func() { maxTokenSources = old }
}

// UnauthAuditPerMinute is the box-wide budget of audit entries for refused logins and tokens in a minute.
const UnauthAuditPerMinute = unauthAuditPerMinute

// SetHealthHistoryMaxForTest sets how many rows the alarm history holds, and returns the restore.
func SetHealthHistoryMaxForTest(n int) func() {
	old := healthHistoryMax
	healthHistoryMax = n
	return func() { healthHistoryMax = old }
}

// FailJournalWriteAfterRenameForTest makes the next n journal rewrites place the file and then report an
// error, as a directory sync that fails does. It returns the restore.
func FailJournalWriteAfterRenameForTest(n int) func() {
	old := writeAtomicFile
	writeAtomicFile = func(path string, data []byte, perm fs.FileMode) error {
		err := old(path, data, perm)
		if err == nil && n > 0 {
			n--
			return errors.New("directory sync failed")
		}
		return err
	}
	return func() { writeAtomicFile = old }
}

// JournalDirtyForTest says whether a candidate's journal is marked to be rewritten whole at its next save.
func JournalDirtyForTest(e *Engine, id string) bool {
	e.candMu.Lock()
	c := e.candidates[id]
	e.candMu.Unlock()
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.j.dirty
}

// ChildSessionForTest starts a child session as a shell does, with no process behind it.
func ChildSessionForTest(e *Engine, a Actor, parent, via string) (string, error) {
	s, err := e.childSession(a, parent, via)
	if err != nil {
		return "", err
	}
	return s.ID, nil
}

// LeaveEnrolmentForTest writes a confirmed enrolment under a name no user row has, as a crash between
// a commit and the work after it, or a file from before enrolments followed their rows, leaves one.
func LeaveEnrolmentForTest(e *Engine, user string) error {
	ref, err := e.secrets.Put([]byte("01234567890123456789"))
	if err != nil {
		return err
	}
	totpMu.Lock()
	defer totpMu.Unlock()
	m, err := e.loadTOTP()
	if err != nil {
		return err
	}
	m[user] = &totpRecord{Secret: ref, Enrolled: e.now().UTC(), Changed: e.now().UTC()}
	return e.saveTOTP(m)
}

// AfterReplicaCandidateForTest runs f once ApplyReplica has made its candidate, until the returned
// function is called.
func AfterReplicaCandidateForTest(f func()) func() {
	afterReplicaCandidate = f
	return func() { afterReplicaCandidate = nil }
}

// LowerCandidateBounds sets how many candidates a user may hold and how many changed rows one may hold,
// and gives the real ones back at the end of the test.
func LowerCandidateBounds(t interface{ Cleanup(func()) }, perUser, changes int) {
	a, b := maxCandidatesPerUser, maxChangesPerCandidate
	maxCandidatesPerUser, maxChangesPerCandidate = perUser, changes
	t.Cleanup(func() { maxCandidatesPerUser, maxChangesPerCandidate = a, b })
}

// AuditStatusForTest is the audit log's own status.
func AuditStatusForTest(e *Engine) (store.AuditStatus, error) { return e.audit.Status() }
