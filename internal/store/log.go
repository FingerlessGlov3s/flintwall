package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// Sources say where a commit came from.
const (
	SourceAPI            = "api"
	SourceCLI            = "cli"
	SourceRollback       = "rollback"
	SourceSafeModeRevert = "safe-mode-revert"
	SourceConfirmRevert  = "confirm-revert"
	SourceMigration      = "migration"
	SourceFirstConfig    = "first-config"
)

// Record is one commit, written and fsynced before anything changes (step 7). It's
// self-contained, holding a full snapshot, and immutable once written. HA
// replicates by shipping these in order.
type Record struct {
	Rev           int             `json:"rev"`
	Parent        int             `json:"parent"`    // running when this was committed
	PrevHash      string          `json:"prev-hash"` // links the log, see chainHash
	Time          time.Time       `json:"time"`
	Author        string          `json:"author"`
	Session       string          `json:"session,omitempty"`
	Via           string          `json:"via,omitempty"`
	Source        string          `json:"source"`
	Message       string          `json:"message,omitempty"`
	Candidate     string          `json:"candidate,omitempty"`
	Auto          bool            `json:"auto,omitempty"`       // made in auto-commit mode (D-05): history groups these by Session
	ConfirmMillis int64           `json:"confirm-ms,omitempty"` // unconfirmed until /commit confirm
	RevertTo      *int            `json:"revert-to,omitempty"`  // this commit restores that revision
	Diff          json.RawMessage `json:"diff"`
	Snapshot      json.RawMessage `json:"snapshot"`
}

// Outcome statuses.
const (
	Applied     = "applied"     // running is now this revision
	Reverted    = "reverted"    // it failed and the previous revision was restored
	Interrupted = "interrupted" // a crash stopped it, and boot chose not to finish it
	Failed      = "failed"      // it failed and restoring also failed: see alarms
)

// Outcome records how a commit ended. It's a separate file so the record stays
// immutable. A commit with no outcome is in flight, and at most one can be.
type Outcome struct {
	Rev    int       `json:"rev"`
	Status string    `json:"status"`
	Time   time.Time `json:"time"`
	Reason string    `json:"reason,omitempty"`
}

// Log is the commit log.
type Log struct {
	mu      sync.Mutex
	dir     *Dir
	first   int // lowest retained revision, or 0 if none
	head    int
	status  map[int]string
	running int
	reads   atomic.Int64 // records read whole, for a test that a list reads each once
}

type anchor struct {
	Format   int    `json:"format,omitempty"`
	First    int    `json:"first"`
	PrevHash string `json:"prev-hash"`
}

const anchorFile = "anchor.json"

// OpenLog reads the log's index from a directory.
func OpenLog(path string) (*Log, error) {
	d, err := OpenDir(path)
	if err != nil {
		return nil, err
	}
	l := &Log{dir: d, status: map[int]string{}}
	names, err := d.List()
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		rev, kind, ok := parseLogName(n)
		if !ok {
			continue
		}
		switch kind {
		case "commit":
			if rev > l.head {
				l.head = rev
			}
			if l.first == 0 || rev < l.first {
				l.first = rev
			}
			if _, seen := l.status[rev]; !seen {
				l.status[rev] = ""
			}
		case "outcome":
			var o Outcome
			if _, err := d.Load(n, &o); err != nil {
				return nil, err
			}
			l.status[rev] = o.Status
		}
	}
	if err := l.finishPrune(); err != nil {
		return nil, err
	}
	l.running = l.findRunning()
	return l, nil
}

// finishPrune completes a prune a crash cut short. The anchor says where the log now
// starts, so anything below it was already being removed. Without this, leftover files
// would make the chain look broken, and an outcome with no record would look like a
// revision.
func (l *Log) finishPrune() error {
	var a anchor
	ok, err := l.dir.Load(anchorFile, &a)
	if err != nil || !ok {
		return err
	}
	if err := CheckFormat("the commit log's anchor", a.Format, AnchorFormat); err != nil {
		return err
	}
	for rev := range l.status {
		if rev < a.First {
			if err := l.dir.Remove(recordName(rev)); err != nil {
				return err
			}
			if err := l.dir.Remove(outcomeName(rev)); err != nil {
				return err
			}
			delete(l.status, rev)
		}
	}
	if l.first < a.First && l.head >= a.First {
		l.first = a.First
	}
	return nil
}

func parseLogName(n string) (rev int, kind string, ok bool) {
	num, rest, found := strings.Cut(n, ".")
	if !found || (rest != "commit.json" && rest != "outcome.json") {
		return 0, "", false
	}
	rev, err := strconv.Atoi(num)
	if err != nil || rev <= 0 {
		return 0, "", false
	}
	return rev, strings.TrimSuffix(rest, ".json"), true
}

func recordName(rev int) string  { return fmt.Sprintf("%08d.commit.json", rev) }
func outcomeName(rev int) string { return fmt.Sprintf("%08d.outcome.json", rev) }

func (l *Log) findRunning() int {
	for rev := l.head; rev >= l.first && rev > 0; rev-- {
		if l.status[rev] == Applied {
			return rev
		}
	}
	return 0
}

// Head returns the highest revision written, or 0.
func (l *Log) Head() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.head
}

// First returns the lowest retained revision, or 0 if the log is empty.
func (l *Log) First() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.first
}

// Running returns the revision that's currently running: the newest with an
// applied outcome. Zero means the empty config of a fresh box.
func (l *Log) Running() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.running
}

// InFlight returns the commit with no outcome, if there is one.
func (l *Log) InFlight() (int, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.head > 0 && l.status[l.head] == "" {
		return l.head, true
	}
	return 0, false
}

// Status returns a revision's outcome status: "" for in flight.
func (l *Log) Status(rev int) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.status[rev]
}

// Append writes a new commit record. It assigns the revision number and chain
// hash, and refuses while another commit is in flight, because one in-flight
// commit is the only state recovery has to understand.
func (l *Log) Append(rec *Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.head > 0 && l.status[l.head] == "" {
		return fmt.Errorf("commit log: revision %d is still in flight", l.head)
	}
	rec.Rev = l.head + 1
	prev, err := l.nextPrevHash()
	if err != nil {
		return err
	}
	rec.PrevHash = prev
	if err := l.dir.Save(recordName(rec.Rev), rec); err != nil {
		// The file may be in place already, when only the directory sync failed. A record with no
		// outcome is a commit in flight to the next boot, which would apply what the caller was told
		// was rejected: take it away. The revision was never counted, so nothing else names it.
		_ = l.dir.Remove(recordName(rec.Rev))
		return err
	}
	l.head = rec.Rev
	if l.first == 0 {
		l.first = rec.Rev
	}
	l.status[rec.Rev] = ""
	return nil
}

func (l *Log) nextPrevHash() (string, error) {
	if l.head == 0 {
		return l.anchorHash()
	}
	return l.chainHash(l.head)
}

func (l *Log) anchorHash() (string, error) {
	var a anchor
	if _, err := l.dir.Load(anchorFile, &a); err != nil {
		return "", err
	}
	if err := CheckFormat("the commit log's anchor", a.Format, AnchorFormat); err != nil {
		return "", err
	}
	return a.PrevHash, nil
}

// chainHash covers both of a revision's files, so an outcome can't be changed
// after the next commit without breaking the chain, even though it's a separate
// file. The newest outcome has no successor yet to protect it; the audit log, which
// records each outcome, covers that gap.
func (l *Log) chainHash(rev int) (string, error) {
	h := sha256.New()
	rec, err := os.ReadFile(filepath.Join(l.dir.path, recordName(rev)))
	if err != nil {
		return "", err
	}
	h.Write(rec)
	out, err := os.ReadFile(filepath.Join(l.dir.path, outcomeName(rev)))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	h.Write(out)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// RecordHash returns the hash of a commit's record alone, for the audit log.
func (l *Log) RecordHash(rev int) (string, error) {
	rec, err := os.ReadFile(filepath.Join(l.dir.path, recordName(rev)))
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(rec)
	return hex.EncodeToString(s[:]), nil
}

// SetOutcome records how a commit ended.
func (l *Log) SetOutcome(o Outcome) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if o.Rev <= 0 || o.Rev > l.head {
		return fmt.Errorf("commit log: no revision %d", o.Rev)
	}
	if l.status[o.Rev] != "" {
		return fmt.Errorf("commit log: revision %d already has an outcome", o.Rev)
	}
	if err := l.dir.Save(outcomeName(o.Rev), o); err != nil {
		return err
	}
	l.status[o.Rev] = o.Status
	if o.Status == Applied {
		l.running = o.Rev
	}
	return nil
}

// RecordReads is how many records Record has read since the log was opened.
func (l *Log) RecordReads() int64 { return l.reads.Load() }

// Record reads one commit.
func (l *Log) Record(rev int) (*Record, error) {
	l.reads.Add(1)
	var r Record
	ok, err := l.dir.Load(recordName(rev), &r)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("commit log: no revision %d", rev)
	}
	if r.Rev != rev {
		return nil, fmt.Errorf("commit log: file for revision %d holds revision %d", rev, r.Rev)
	}
	return &r, nil
}

// Outcome reads how a commit ended.
func (l *Log) Outcome(rev int) (*Outcome, error) {
	var o Outcome
	ok, err := l.dir.Load(outcomeName(rev), &o)
	if err != nil || !ok {
		return nil, err
	}
	return &o, nil
}

// Break is the first place the chain doesn't hold.
type Break struct {
	Rev    int    `json:"rev"`
	Reason string `json:"reason"`
}

// Verify walks the chain. It reports the first break, or nil. A missing commit in
// the middle shows as a gap, and a changed one as a hash mismatch at its successor.
//
// It reads the files without holding the lock that Head, Status, Append and SetOutcome need, over
// the revisions there when it started: records are never changed, and an outcome is written once.
// Re-reading every retained snapshot under the lock stopped every commit and status read for its
// length. A break it finds is checked again under the lock, as a prune that ran meanwhile
// removes files the first pass expected.
func (l *Log) Verify() *Break {
	b, _ := l.VerifyCtx(context.Background())
	return b
}

// VerifyCtx is Verify that stops, with the context's error, when the context ends.
func (l *Log) VerifyCtx(ctx context.Context) (*Break, error) {
	l.mu.Lock()
	first, head := l.first, l.head
	status := make(map[int]string, len(l.status))
	for k, v := range l.status {
		status[k] = v
	}
	l.mu.Unlock()
	b, err := l.verify(ctx, first, head, status)
	if err != nil || b == nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.verify(ctx, l.first, l.head, l.status)
}

// logScanHook, when set by a test, is called for each revision Verify reads.
var logScanHook func()

func (l *Log) verify(ctx context.Context, first, head int, status map[int]string) (*Break, error) {
	if head == 0 {
		return nil, nil
	}
	want, err := l.anchorHash()
	if err != nil {
		return &Break{Rev: 0, Reason: err.Error()}, nil
	}
	for rev := first; rev <= head; rev++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if logScanHook != nil {
			logScanHook()
		}
		rec, err := l.Record(rev)
		if err != nil {
			return &Break{Rev: rev, Reason: err.Error()}, nil
		}
		if rec.PrevHash != want {
			return &Break{Rev: rev, Reason: "previous-hash mismatch: revision " + strconv.Itoa(rev-1) + " or its outcome was changed"}, nil
		}
		if rev < head && status[rev] == "" {
			return &Break{Rev: rev, Reason: "commit has no outcome, but later commits exist"}, nil
		}
		want, err = l.chainHash(rev)
		if err != nil {
			return &Break{Rev: rev, Reason: err.Error()}, nil
		}
	}
	return nil, nil
}

// Prune removes commits below keepFrom. The chain stays verifiable from an anchor
// holding the hash the new first commit should link to.
func (l *Log) Prune(keepFrom int) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if keepFrom <= l.first || l.first == 0 {
		return nil
	}
	if keepFrom > l.head {
		return fmt.Errorf("commit log: can't prune past the head at %d", l.head)
	}
	h, err := l.chainHash(keepFrom - 1)
	if err != nil {
		return err
	}
	// The anchor goes first: a crash after this leaves extra old files, which the next
	// open removes, rather than a chain that can't be checked.
	if err := l.dir.Save(anchorFile, anchor{Format: AnchorFormat, First: keepFrom, PrevHash: h}); err != nil {
		return err
	}
	for rev := l.first; rev < keepFrom; rev++ {
		if err := l.dir.Remove(recordName(rev)); err != nil {
			return err
		}
		if err := l.dir.Remove(outcomeName(rev)); err != nil {
			return err
		}
		delete(l.status, rev)
	}
	l.first = keepFrom
	return nil
}

// Revisions returns retained revisions, newest first.
func (l *Log) Revisions() []int {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]int, 0, len(l.status))
	for rev := range l.status {
		out = append(out, rev)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(out)))
	return out
}

// DecodeRecordConfig reads a record's snapshot. Schema errors come back as
// problems, as a rollback to something no longer valid is a normal validation error.
func DecodeRecordConfig(reg *schema.Registry, r *Record) (*schema.Config, []schema.Problem, error) {
	return schema.DecodeConfig(reg, r.Snapshot)
}

// LastApplied reads a commit log directory without opening it as a log: it changes nothing, so it
// works on a snapshot's read-only copy. It returns the newest record whose outcome is applied, which
// is the config that was running when the snapshot was taken (a commit still in flight, with no
// outcome, is not it). A directory with none is an error.
func LastApplied(dir string) (*Record, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	best := 0
	for _, en := range ents {
		rev, kind, ok := parseLogName(en.Name())
		if !ok || kind != "outcome" || rev <= best {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, en.Name()))
		if err != nil {
			return nil, err
		}
		var o Outcome
		if err := json.Unmarshal(b, &o); err != nil {
			return nil, fmt.Errorf("%s: %w", en.Name(), err)
		}
		if o.Status == Applied {
			best = rev
		}
	}
	if best == 0 {
		return nil, errors.New("no applied commit in this copy of the log")
	}
	b, err := os.ReadFile(filepath.Join(dir, recordName(best)))
	if err != nil {
		return nil, err
	}
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", recordName(best), err)
	}
	return &r, nil
}

// StoredSnapshotSize is the length of a snapshot as it sits in a record file, which is what the
// readers measure against schema.MaxStoredConfigBytes: the record is indented, and the
// snapshot lies one level down, so each line of it carries two more spaces than it does alone.
func StoredSnapshotSize(snap []byte) int {
	return len(snap) + 2*bytes.Count(snap, []byte{'\n'})
}
