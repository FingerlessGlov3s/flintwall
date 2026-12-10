package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/clockguard"
)

// SetSegmentSize changes how large the active file grows before it is sealed. For tests, and for a box
// that wants smaller pieces to prune.
func (a *Audit) SetSegmentSize(n int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if n > 0 {
		a.segSize = n
	}
}

// SetOnAppend sets the function told of each entry once it is on disk (A-1494). It runs with the
// append lock held, so it must only signal.
func (a *Audit) SetOnAppend(f func(AuditEntry)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.onAppend = f
}

// openSegments reads the anchor and lists the sealed segments, oldest first.
func (a *Audit) openSegments() error {
	sd := filepath.Join(a.dir, auditSegDir)
	if err := os.MkdirAll(sd, 0o700); err != nil {
		return err
	}
	if data, err := os.ReadFile(filepath.Join(sd, "anchor.json")); err == nil {
		var an auditAnchor
		if err := json.Unmarshal(data, &an); err != nil || an.Seq < 1 {
			return fmt.Errorf("audit anchor %s: %v", filepath.Join(sd, "anchor.json"), errOr(err, "not a valid anchor"))
		}
		a.anchor = an
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ents, err := os.ReadDir(sd)
	if err != nil {
		return err
	}
	for _, e := range ents {
		n, ok := strings.CutSuffix(e.Name(), ".log")
		if !ok {
			continue
		}
		first, err := strconv.ParseInt(n, 10, 64)
		if err != nil || first < 1 {
			continue
		}
		a.sealed = append(a.sealed, auditSegment{first: first, path: filepath.Join(sd, e.Name())})
	}
	sort.Slice(a.sealed, func(i, j int) bool { return a.sealed[i].first < a.sealed[j].first })
	// A prune that was interrupted after the anchor moved: the segments wholly below it go now.
	for len(a.sealed) > 1 && a.sealed[1].first <= a.anchor.Seq {
		if err := os.Remove(a.sealed[0].path); err != nil {
			return err
		}
		a.sealed = a.sealed[1:]
	}
	return nil
}

func errOr(err error, s string) error {
	if err != nil {
		return err
	}
	return errors.New(s)
}

// settle works out where the active file begins and what the next entry links to, after recover.
func (a *Audit) settle() error {
	if a.lines > 0 {
		first, err := firstEntryOf(a.path)
		if err == nil {
			a.activeFirst = first.Seq
		} else {
			a.activeFirst = a.seq - int64(a.lines) + 1
		}
	} else if n := len(a.sealed); n > 0 {
		last, err := lastEntryOf(a.sealed[n-1].path)
		if err != nil {
			return fmt.Errorf("audit segment %s: %w", a.sealed[n-1].path, err)
		}
		a.seq, a.lastHash, a.activeFirst = last.Seq, last.Hash, last.Seq+1
	} else {
		a.seq, a.lastHash, a.activeFirst = a.anchor.Seq-1, a.anchor.PrevHash, a.anchor.Seq
	}
	// The last sealed segment, if the anchor has passed all of it.
	if n := len(a.sealed); n > 0 && a.activeFirst <= a.anchor.Seq {
		if err := os.Remove(a.sealed[n-1].path); err != nil {
			return err
		}
		a.sealed = a.sealed[:n-1]
	}
	return nil
}

func firstEntryOf(path string) (AuditEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return AuditEntry{}, err
	}
	defer f.Close()
	line, err := bufio.NewReaderSize(f, 1<<20).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return AuditEntry{}, errOr(err, "empty")
	}
	var e AuditEntry
	if err := json.Unmarshal(line, &e); err != nil {
		return AuditEntry{}, err
	}
	return e, nil
}

// lastEntryOf reads the last complete line of a sealed segment.
func lastEntryOf(path string) (AuditEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return AuditEntry{}, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return AuditEntry{}, err
	}
	// Read back from the end in blocks until a whole line is in hand.
	const block = 64 * 1024
	end := fi.Size()
	var buf []byte
	for off := end; off > 0; {
		n := int64(block)
		if off < n {
			n = off
		}
		off -= n
		chunk := make([]byte, n)
		if _, err := f.ReadAt(chunk, off); err != nil && !errors.Is(err, io.EOF) {
			return AuditEntry{}, err
		}
		buf = append(chunk, buf...)
		trimmed := strings.TrimRight(string(buf), "\n")
		if i := strings.LastIndexByte(trimmed, '\n'); i >= 0 || off == 0 {
			var e AuditEntry
			if err := json.Unmarshal([]byte(trimmed[i+1:]), &e); err != nil {
				return AuditEntry{}, err
			}
			return e, nil
		}
	}
	return AuditEntry{}, errors.New("empty segment")
}

// rotateIfFull seals the active file when it has reached the segment size. The caller holds mu.
func (a *Audit) rotateIfFull() error {
	if a.lines == 0 {
		return nil
	}
	fi, err := a.f.Stat()
	if err != nil {
		return err
	}
	if fi.Size() < a.segSize {
		return nil
	}
	if err := a.sync(a.f); err != nil {
		return err
	}
	sealed := filepath.Join(a.dir, auditSegDir, segName(a.activeFirst))
	if err := a.f.Close(); err != nil {
		return err
	}
	if err := os.Rename(a.path, sealed); err != nil {
		// Put the file back to appending, if it can be.
		if f, oerr := os.OpenFile(a.path, os.O_WRONLY|os.O_APPEND, 0o600); oerr == nil {
			a.f = f
		} else {
			a.broken = fmt.Errorf("audit log needs repair: %w", oerr)
		}
		return err
	}
	f, err := os.OpenFile(a.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		a.broken = fmt.Errorf("audit log needs repair: %w", err)
		return err
	}
	a.f = f
	// The segment list and the counters follow the rename before the sync is asked for: a sync that
	// fails after it must not leave the sealed segment out of every read and let the next seal rename
	// over it. The error is still returned, so the caller knows the seal is not durable.
	a.sealed = append(a.sealed, auditSegment{first: a.activeFirst, path: sealed})
	a.activeFirst = a.seq + 1
	a.lines, a.index = 0, nil
	return syncDir(a.dir)
}

// PruneResult says what a prune removed.
type PruneResult struct {
	Segments int
	FromSeq  int64
	ToSeq    int64
	Reason   string // retention or max-size
	// AgeRefused is set when retention alone would have removed more than half of the sealed segments, and
	// the age rule was not applied.
	AgeRefused bool
	// Early is set when the size limit forced entries out that retention would have kept.
	Early bool
}

// Prune removes whole sealed segments, oldest first: those whose last entry is older than retention,
// then, if the log is still larger than maxSize, more until it is not. The active file is never
// removed. The cut is recorded first, as an audit.prune entry holding the range and the last hash
// removed; then the anchor is written atomically; then the files go. An interrupted prune finishes from
// the anchor at open. Verify starts at the anchor and wants the record (A-1493).
func (a *Audit) Prune(retention time.Duration, maxSize int64) (PruneResult, error) {
	a.mu.Lock()
	segs := append([]auditSegment(nil), a.sealed...)
	activeFirst := a.activeFirst
	fi, err := a.f.Stat()
	a.mu.Unlock()
	if err != nil {
		return PruneResult{}, err
	}
	if len(segs) == 0 {
		return PruneResult{}, nil
	}
	type meta struct {
		seg        auditSegment
		last       AuditEntry
		size       int64
		pastExpiry bool
	}
	metas := make([]meta, len(segs))
	total := fi.Size()
	for i, sg := range segs {
		last, err := lastEntryOf(sg.path)
		if err != nil {
			return PruneResult{}, fmt.Errorf("audit segment %s: %w", sg.path, err)
		}
		st, err := os.Stat(sg.path)
		if err != nil {
			return PruneResult{}, err
		}
		metas[i] = meta{seg: sg, last: last, size: st.Size()}
		if retention > 0 && a.now().Sub(last.Time) > retention {
			metas[i].pastExpiry = true
		}
		total += st.Size()
	}
	// A pass that would take more than half of what the log holds, by age alone, says more about the
	// clock than about the log: a clock set a year ahead puts every segment past its retention at once
	// Such a pass removes nothing by age, and says so.
	expired := 0
	for _, m := range metas {
		if m.pastExpiry {
			expired++
		}
	}
	ageOK := true
	if a.AgeGate != nil {
		ageOK = a.AgeGate(expired, len(metas))
	} else if expired > 0 {
		ageOK = !clockguard.TooMuch(expired, len(metas))
	}
	k, early := 0, false
	for k < len(metas) && ageOK && metas[k].pastExpiry {
		total -= metas[k].size
		k++
	}
	for k < len(metas) && maxSize > 0 && total > maxSize {
		total -= metas[k].size
		early = early || !metas[k].pastExpiry
		k++
	}
	if k == 0 {
		return PruneResult{AgeRefused: !ageOK}, nil
	}
	_ = activeFirst
	first := metas[0].seg.first
	last := metas[k-1].last
	res := PruneResult{Segments: k, FromSeq: first, ToSeq: last.Seq, Reason: "retention", Early: early, AgeRefused: !ageOK}
	if early {
		res.Reason = "max-size"
	}
	if err := a.Append(AuditEntry{Event: "audit.prune", User: "system", Via: "system", Result: "success",
		Old: fmt.Sprintf("%d-%d", first, last.Seq), New: last.Hash,
		Detail: fmt.Sprintf("removed entries %d to %d (%d segments), reason %s", first, last.Seq, k, res.Reason)}); err != nil {
		return PruneResult{}, err
	}
	an := auditAnchor{Seq: last.Seq + 1, PrevHash: last.Hash}
	data, _ := json.Marshal(an)
	if err := WriteAtomic(filepath.Join(a.dir, auditSegDir, "anchor.json"), data, 0o600); err != nil {
		return PruneResult{}, err
	}
	a.mu.Lock()
	a.anchor = an
	a.sealed = append([]auditSegment(nil), a.sealed[k:]...)
	a.mu.Unlock()
	for _, m := range metas[:k] {
		if err := os.Remove(m.seg.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return res, err
		}
	}
	return res, syncDir(filepath.Join(a.dir, auditSegDir))
}

// AuditStatus is the log's summary.
type AuditStatus struct {
	Entries  int64
	FirstSeq int64
	LastSeq  int64
	Size     int64
	Oldest   time.Time
}

// Status summarises the kept log.
func (a *Audit) Status() (AuditStatus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := AuditStatus{FirstSeq: a.anchor.Seq, LastSeq: a.seq}
	if a.seq >= a.anchor.Seq {
		st.Entries = a.seq - a.anchor.Seq + 1
	}
	fi, err := a.f.Stat()
	if err != nil {
		return st, err
	}
	st.Size = fi.Size()
	first := a.path
	for i, sg := range a.sealed {
		if i == 0 {
			first = sg.path
		}
		if s, err := os.Stat(sg.path); err == nil {
			st.Size += s.Size()
		}
	}
	if e, err := firstEntryOf(first); err == nil {
		st.Oldest = e.Time
	}
	return st, nil
}
