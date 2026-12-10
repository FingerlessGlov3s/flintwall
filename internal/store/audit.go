package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// AuditEntry is one thing that happened. Field names match the catalogue's status
// table for /system/logging/audit. Old and New never hold a secret: secret changes
// show as (set) and (unset).
type AuditEntry struct {
	Format   int       `json:"format,omitempty"` // absent is format 1 (AuditFormat)
	Seq      int64     `json:"seq"`
	Time     time.Time `json:"time"`
	User     string    `json:"user,omitempty"`
	Group    string    `json:"group,omitempty"`
	Via      string    `json:"via,omitempty"`
	Token    string    `json:"token-name,omitempty"`
	Source   string    `json:"source-address,omitempty"`
	Session  string    `json:"session-id,omitempty"`
	Event    string    `json:"event"`
	Path     string    `json:"path,omitempty"`
	Field    string    `json:"field,omitempty"`
	Old      string    `json:"old-value,omitempty"`
	New      string    `json:"new-value,omitempty"`
	Commit   int       `json:"commit-id,omitempty"`
	Result   string    `json:"result,omitempty"` // success, denied, failed
	Detail   string    `json:"detail,omitempty"`
	PrevHash string    `json:"prev-hash"`
	Hash     string    `json:"hash"`
}

// Audit is the append-only audit log, one JSON object per line. Each entry holds
// the previous entry's hash, so a changed or removed line is detectable. That
// shows tampering rather than preventing it, as root could rewrite the whole file:
// off-box forwarding is the protection against that.
type Audit struct {
	mu       sync.Mutex
	f        *os.File
	path     string
	seq      int64
	lastHash string
	now      func() time.Time
	// AgeGate is asked before Prune cuts by age: how many of the sealed segments the age rule would remove,
	// and how many there are. False holds the age cut for this pass. The core sets it to the clock guard
	// Nil applies the one-pass cap alone.
	AgeGate func(expired, total int) bool
	sync    func(*os.File) error
	broken  error
	readErr error // set by a test: reads fail
	// lines counts the file's lines, and index holds the byte offset of line 1, 1+indexStride,
	// 1+2*indexStride and so on, so Read can start near the entries it wants.
	lines int
	index []int64

	// The log is a chain of segments (A-1493): sealed files under audit/, named by the first sequence
	// number they hold, then the active audit.log, whose first entry is activeFirst. The anchor says
	// where the kept log begins: the first kept entry's number and the hash before it, which is what
	// the first kept entry links to after the older segments were pruned.
	dir         string
	sealed      []auditSegment
	activeFirst int64
	anchor      auditAnchor
	segSize     int64
	// onAppend, if set, is told of each entry once it is on disk, for forwarding (A-1494). It must not
	// block, and is called without the append lock held.
	onAppend func(AuditEntry)
}

type auditSegment struct {
	first int64
	path  string
}

// auditAnchor is audit/anchor.json.
type auditAnchor struct {
	Seq      int64  `json:"seq"`
	PrevHash string `json:"prev-hash"`
}

// DefaultSegmentSize is how large the active file grows before it is sealed.
const DefaultSegmentSize = 16 << 20

const auditSegDir = "audit"

func segName(first int64) string { return fmt.Sprintf("%012d.log", first) }

// ErrAuditUnwritable marks an Append that failed because the log can't be written: a full or
// failing disk, a closed file, a log that needs repair. A caller that may go on without the record
// (a root shell, A-1003) tells this from an entry that could not be encoded, which it must not.
var ErrAuditUnwritable = errors.New("audit log not writable")

// unwritable keeps the cause's message and answers errors.Is for ErrAuditUnwritable and the cause.
type unwritable struct{ err error }

func (u unwritable) Error() string   { return u.err.Error() }
func (u unwritable) Unwrap() []error { return []error{u.err, ErrAuditUnwritable} }

// InjectReadFailure makes every scan of the log fail with err until the returned function is called.
// For tests of what the engine says when it can't read the log to check it.
func (a *Audit) InjectReadFailure(err error) (restore func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.readErr = err
	return func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.readErr = nil
	}
}

// InjectSyncFailure makes every sync fail with err until the returned function is called. For tests
// of what the engine does with a log that can't be written and then can.
func (a *Audit) InjectSyncFailure(err error) (restore func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	old := a.sync
	a.sync = func(*os.File) error { return err }
	return func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.sync = old
	}
}

// indexStride is how many lines apart the read index's offsets are.
const indexStride = 1024

// scanHook, when set by a test, is called for each line a scan reads.
var scanHook func()

// OpenAudit opens or creates the log. A crash can leave a partial last line, since
// the append isn't atomic. That's removed, because every entry before it was
// fsynced, and recorded as an event of its own, so a truncation is never silent.
func OpenAudit(dir string, now func() time.Time) (*Audit, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	a := &Audit{path: filepath.Join(dir, "audit.log"), dir: dir, now: now, sync: (*os.File).Sync, segSize: DefaultSegmentSize, anchor: auditAnchor{Seq: 1}}
	if err := a.openSegments(); err != nil {
		return nil, err
	}
	torn, err := a.recover()
	if err != nil {
		return nil, err
	}
	if err := a.settle(); err != nil {
		return nil, err
	}
	a.f, err = os.OpenFile(a.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syncDir(dir); err != nil {
		return nil, err
	}
	if torn != "" {
		if err := a.Append(AuditEntry{Event: "audit.torn-tail", Result: "success",
			Detail: "removed an incomplete last line left by a crash, sha256 " + torn}); err != nil {
			return nil, err
		}
	}
	return a, nil
}

func (a *Audit) recover() (tornHash string, err error) {
	data, err := os.ReadFile(a.path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	end := bytes.LastIndexByte(data, '\n') + 1
	if end < len(data) {
		s := sha256.Sum256(data[end:])
		tornHash = hex.EncodeToString(s[:])
		if err := os.Truncate(a.path, int64(end)); err != nil {
			return "", err
		}
		data = data[:end]
	}
	for off := 0; off < len(data); {
		if a.lines%indexStride == 0 {
			a.index = append(a.index, int64(off))
		}
		a.lines++
		nl := bytes.IndexByte(data[off:], '\n')
		off += nl + 1
	}
	lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n"))
	if last := lines[len(lines)-1]; len(last) > 0 {
		var e AuditEntry
		if err := json.Unmarshal(last, &e); err != nil {
			// A complete line that doesn't parse isn't a crash: it was changed.
			// Keep going, so the box still runs, and Verify reports the break. The
			// next entry links to the last line's bytes, so it can't hide it.
			s := sha256.Sum256(last)
			a.lastHash = hex.EncodeToString(s[:])
			a.seq = int64(len(lines))
			return tornHash, nil
		}
		if err := CheckFormat("the audit log's last entry", e.Format, AuditFormat); err != nil {
			return "", err
		}
		a.seq = e.Seq
		a.lastHash = e.Hash
	}
	return tornHash, nil
}

func entryHash(e AuditEntry) (string, error) {
	e.Hash = ""
	b, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

// Append writes an entry and syncs it before returning, so an operation can report
// success only once it's on record. If this fails, the caller must fail closed.
func (a *Audit) Append(e AuditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.broken != nil {
		return unwritable{a.broken}
	}
	if err := a.rotateIfFull(); err != nil {
		return unwritable{err}
	}
	e.Seq = a.seq + 1
	if e.Time.IsZero() {
		e.Time = a.now().UTC()
	}
	e.PrevHash = a.lastHash
	h, err := entryHash(e)
	if err != nil {
		return err
	}
	e.Hash = h
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	fi, err := a.f.Stat()
	if err != nil {
		return unwritable{err}
	}
	_, err = a.f.Write(append(line, '\n'))
	if err == nil {
		err = a.sync(a.f)
	}
	if err != nil {
		// The caller fails closed, so this entry didn't happen, and must not stay in the
		// file: part of a line, or a whole one the next entry would repeat the number
		// of, would break the chain for good over one disk error. If it can't be taken
		// out, nothing more can be written until the file is reopened and repaired.
		if terr := os.Truncate(a.path, fi.Size()); terr != nil {
			a.broken = fmt.Errorf("audit log needs repair: %w", terr)
		}
		return unwritable{err}
	}
	a.seq = e.Seq
	a.lastHash = h
	if a.lines%indexStride == 0 {
		a.index = append(a.index, fi.Size())
	}
	a.lines++
	if a.onAppend != nil {
		a.onAppend(e) // only signals: it must not wait, or call back into the log
	}
	return nil
}

// snapshot is the file's size now, under the lock, for a scan that then runs without it: the log
// only grows, and a failed append is cut back to where it started, so the bytes below the size don't
// change. A scan holding the lock stopped every commit for its length. from is the offset
// of the line the index has for the entry after `after`, and its line number.
func (a *Audit) snapshot(after int64) (size, from int64, line int64, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.readErr != nil {
		return 0, 0, 0, a.readErr
	}
	fi, err := a.f.Stat()
	if err != nil {
		return 0, 0, 0, err
	}
	// The index counts lines of the active file, and an entry's number is its line's plus the entries
	// before the file began.
	if rel := after - (a.activeFirst - 1); rel > 0 {
		if k := rel / indexStride; k < int64(len(a.index)) {
			from, line = a.index[k], k*indexStride+1
		}
	}
	return fi.Size(), from, line, nil
}

// Close closes the file.
func (a *Audit) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.f.Close()
}

// AuditBreak is the first place the chain doesn't hold.
type AuditBreak struct {
	Seq    int64  `json:"seq"`
	Line   int    `json:"line"`
	Reason string `json:"reason"`
}

// Verify walks the whole log, and reports the first break, or nil. It reads the log as it was when
// it started, without holding the lock an append needs.
func (a *Audit) Verify() (*AuditBreak, error) {
	return a.VerifyEach(nil)
}

// files lists the segments in order with the sizes the walk may read: the sealed ones whole, the active
// one up to size, taken under the lock so a scan that follows sees a fixed log.
func (a *Audit) files() (segs []auditSegment, size int64, anchor auditAnchor, activeFirst int64, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.readErr != nil {
		return nil, 0, auditAnchor{}, 0, a.readErr
	}
	fi, err := a.f.Stat()
	if err != nil {
		return nil, 0, auditAnchor{}, 0, err
	}
	segs = append(segs, a.sealed...)
	return segs, fi.Size(), a.anchor, a.activeFirst, nil
}

// VerifyEach is Verify, calling each for every entry that parses, after a break too, so one pass both
// checks the chain and reads the entries (CheckIntegrity's tail check). The walk starts at the anchor:
// the first kept entry must link to the hash the anchor holds, and an audit.prune entry must agree with
// the anchor, so a cut that is not on the record is a break.
func (a *Audit) VerifyEach(each func(AuditEntry)) (*AuditBreak, error) {
	return a.VerifyEachCtx(context.Background(), each)
}

// VerifyEachCtx is VerifyEach that stops, with the context's error, when the context ends: the daemon's walk
// is cut short at shutdown, so a walk never runs against a log that is closing.
func (a *Audit) VerifyEachCtx(ctx context.Context, each func(AuditEntry)) (*AuditBreak, error) {
	segs, size, anchor, activeFirst, err := a.files()
	if err != nil {
		return nil, err
	}
	prev, seq := anchor.PrevHash, anchor.Seq-1
	var brk *AuditBreak
	var pruneAgrees bool
	line := 0
	walk := func(path string, limit int64, first int64) error {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		var r io.Reader = f
		if limit >= 0 {
			r = io.LimitReader(f, limit)
		}
		br := bufio.NewReader(r)
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			b, err := br.ReadBytes('\n')
			if scanHook != nil {
				scanHook()
			}
			line++
			if errors.Is(err, io.EOF) {
				if len(b) != 0 && brk == nil {
					brk = &AuditBreak{Seq: seq + 1, Line: line, Reason: "incomplete last line"}
				}
				return nil
			}
			if err != nil {
				return err
			}
			var e AuditEntry
			if err := json.Unmarshal(b, &e); err != nil {
				if brk == nil {
					brk = &AuditBreak{Seq: seq + 1, Line: line, Reason: "line doesn't parse"}
				}
				if each == nil {
					return errStopWalk
				}
				continue
			}
			if err := CheckFormat(fmt.Sprintf("the audit log's entry %d", e.Seq), e.Format, AuditFormat); err != nil {
				return err
			}
			if each != nil {
				each(e)
			}
			if e.Event == "audit.prune" && anchor.Seq > 1 {
				var from, to int64
				if _, err := fmt.Sscanf(e.Old, "%d-%d", &from, &to); err == nil && to+1 == anchor.Seq && e.New == anchor.PrevHash {
					pruneAgrees = true
				}
			}
			if brk != nil {
				if each == nil {
					return errStopWalk
				}
				continue
			}
			if e.Seq != seq+1 {
				brk = &AuditBreak{Seq: e.Seq, Line: line, Reason: fmt.Sprintf("sequence jumps from %d to %d", seq, e.Seq)}
				continue
			}
			if e.PrevHash != prev {
				brk = &AuditBreak{Seq: e.Seq, Line: line, Reason: "previous-hash mismatch: an earlier entry was changed or removed"}
				continue
			}
			want, err := entryHash(e)
			if err != nil {
				return err
			}
			if e.Hash != want {
				brk = &AuditBreak{Seq: e.Seq, Line: line, Reason: "entry doesn't match its hash"}
				continue
			}
			prev = e.Hash
			seq = e.Seq
		}
	}
	for _, sg := range segs {
		if err := walk(sg.path, -1, sg.first); err != nil {
			if errors.Is(err, errStopWalk) {
				return brk, nil
			}
			return nil, err
		}
	}
	if err := walk(a.path, size, activeFirst); err != nil {
		if errors.Is(err, errStopWalk) {
			return brk, nil
		}
		return nil, err
	}
	if brk == nil && anchor.Seq > 1 && !pruneAgrees {
		brk = &AuditBreak{Seq: anchor.Seq, Line: 1, Reason: "the log begins at entry " + fmt.Sprint(anchor.Seq) + " with no audit.prune entry that records the cut"}
	}
	return brk, nil
}

var errStopWalk = errors.New("stop")

// AuditFilter narrows what Read returns. Zero fields match everything.
type AuditFilter struct {
	After  int64
	Limit  int
	User   string
	Event  string
	Path   string // a prefix
	Result string
	Via    string
	From   time.Time
	To     time.Time
	Field  string // the entry's field, when set
	// Newest, when above zero, keeps only the last Newest matches (still oldest first), so a reader that
	// wants the recent end holds that many entries, not every match of the log. Limit is ignored then.
	Newest int
	// Keep, when set, is asked of every entry the other fields let through, so that a limit counts what
	// the reader is shown.
	Keep func(AuditEntry) bool `json:"-"`
}

func (f AuditFilter) match(e AuditEntry) bool {
	if f.Keep != nil && !f.Keep(e) {
		return false
	}
	switch {
	case f.User != "" && e.User != f.User:
		return false
	case f.Event != "" && e.Event != f.Event && !strings.HasPrefix(e.Event, f.Event+"."):
		return false
	case f.Path != "" && !strings.HasPrefix(e.Path, f.Path):
		return false
	case f.Result != "" && e.Result != f.Result:
		return false
	case f.Via != "" && e.Via != f.Via:
		return false
	case !f.From.IsZero() && e.Time.Before(f.From):
		return false
	case !f.To.IsZero() && !e.Time.Before(f.To):
		return false
	case f.Field != "" && e.Field != f.Field:
		return false
	}
	return true
}

// Read returns entries with Seq above after, up to limit, oldest first. It reads the log as it was
// when it started, without the append lock. The sealed segments are read from the one that holds the
// entry after `after`; the active file starts near it by the index, where an entry's number is its
// line's plus the entries before the file began.
func (a *Audit) Read(after int64, limit int) ([]AuditEntry, error) {
	return a.ReadFiltered(AuditFilter{After: after, Limit: limit})
}

// ReadEach hands every entry the filter lets through to each, oldest first, up to Limit or until each says stop, and holds none: a
// reader that writes each out as it goes keeps no copy of the log. Newest is not used.
func (a *Audit) ReadEach(f AuditFilter, each func(AuditEntry) bool) error {
	f.Newest = 0
	_, err := a.readFiltered(f, each)
	return err
}

// ReadFiltered is Read with a filter. Limit counts matches.
func (a *Audit) ReadFiltered(f AuditFilter) ([]AuditEntry, error) {
	return a.readFiltered(f, nil)
}

func (a *Audit) readFiltered(f AuditFilter, each func(AuditEntry) bool) ([]AuditEntry, error) {
	segs, _, _, _, err := a.files()
	if err != nil {
		return nil, err
	}
	var out []AuditEntry
	ringNext, n := 0, 0
	ordered := func() []AuditEntry {
		if f.Newest > 0 && ringNext > f.Newest {
			s := ringNext % f.Newest
			out = append(out[s:len(out):len(out)], out[:s]...)
		}
		return out
	}
	take := func(e AuditEntry) bool {
		if e.Seq > f.After && f.match(e) {
			if f.Newest > 0 { // a ring: the oldest is overwritten, nothing is moved
				if len(out) < f.Newest {
					out = append(out, e)
				} else {
					out[ringNext%f.Newest] = e
				}
				ringNext++
				return false
			}
			n++
			if each != nil {
				return each(e) || f.Limit > 0 && n >= f.Limit
			}
			out = append(out, e)
			return f.Limit > 0 && n >= f.Limit
		}
		return false
	}
	for i, sg := range segs {
		// A segment holds entries from its first to the next segment's first minus one; the last sealed
		// one ends where the active file begins.
		if i+1 < len(segs) && segs[i+1].first-1 <= f.After {
			continue
		}
		done, err := scanFile(sg.path, -1, 0, take)
		if err != nil {
			return nil, err
		}
		if done {
			return ordered(), nil
		}
	}
	size, from, line, err := a.snapshot(f.After)
	if err != nil {
		return nil, err
	}
	base := a.activeBase()
	ok, done, err := a.readActive(size, from, line, base, take)
	if err == nil && !ok {
		// The entry at the index's line isn't that line's number: the log isn't the unbroken
		// one the index assumes, so read it all, as a reader still wants what's there.
		_, _, err = a.readActive(size, 0, 0, base, take)
	}
	_ = done
	return ordered(), err
}

func (a *Audit) activeBase() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.activeFirst - 1
}

// scanFile feeds every entry of a file to take, up to limit bytes (all when negative). It stops when
// take says so. Lines that don't parse are skipped: Verify reports them.
func scanFile(path string, limit int64, from int64, take func(AuditEntry) bool) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	if _, err := f.Seek(from, io.SeekStart); err != nil {
		return false, err
	}
	var r io.Reader = f
	if limit >= 0 {
		r = io.LimitReader(f, limit-from)
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		if scanHook != nil {
			scanHook()
		}
		var e AuditEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			continue
		}
		if err := CheckFormat(fmt.Sprintf("the audit log's entry %d", e.Seq), e.Format, AuditFormat); err != nil {
			return false, err
		}
		if take(e) {
			return true, nil
		}
	}
	return false, sc.Err()
}

// readActive reads the active file from offset from. With line set, the first entry read must be that
// line's number (plus base), or ok is false.
func (a *Audit) readActive(size, from, line, base int64, take func(AuditEntry) bool) (ok, done bool, err error) {
	f, err := os.Open(a.path)
	if err != nil {
		return false, false, err
	}
	defer f.Close()
	if _, err := f.Seek(from, io.SeekStart); err != nil {
		return false, false, err
	}
	sc := bufio.NewScanner(io.LimitReader(f, size-from))
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	first := true
	for sc.Scan() {
		if scanHook != nil {
			scanHook()
		}
		var e AuditEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			if first && line > 0 {
				return false, false, nil
			}
			first = false
			continue // Verify reports these. A reader still wants the rest
		}
		if first && line > 0 && e.Seq != base+line {
			return false, false, nil
		}
		first = false
		if err := CheckFormat(fmt.Sprintf("the audit log's entry %d", e.Seq), e.Format, AuditFormat); err != nil {
			return false, false, err
		}
		if take(e) {
			return true, true, nil
		}
	}
	return true, false, sc.Err()
}
