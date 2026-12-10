package dhcpd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
)

// The lease table's state file is a base and a journal. The base is the whole table, written
// now and then; the journal is one line for each lease, or history row, that changed since, appended
// and synced at each flush. A start reads the base and replays the journal after it, so a renewal
// costs a few hundred bytes and not the table. The table is compacted into a new base when the journal
// has grown past the base or journalMin, whichever is larger. Each line carries a sequence number
// and the base the last one it holds, so a journal left behind by a crash between a new base and
// the removal of the old journal is not replayed over it.

const journalMin = 2 << 20

// journalRec is one line of the journal: a lease as it is now, a lease gone, or a history row as it
// is now (found again by its family, address and start).
type journalRec struct {
	Seq   uint64      `json:"q"`
	Lease *Lease      `json:"l,omitempty"`
	Del   string      `json:"d,omitempty"`
	Hist  *HistoryRow `json:"h,omitempty"`
}

type histID struct {
	family  int
	address string
	start   int64
}

func idOf(h HistoryRow) histID { return histID{h.Family, h.Address, h.Start.UnixNano()} }

// persistPlan is what one flush writes.
type persistPlan struct {
	full bool
	snap []Lease
	hist []HistoryRow
	seq  uint64
	recs []journalRec
	// keys and hist ids the plan took from the dirty sets, to put back if the write fails.
	keys []string
	ids  []histID
}

func (t *leaseTable) journalFile() string { return t.file + ".journal" }

func (t *leaseTable) markLease(key string) {
	if t.file == "" {
		return
	}
	if t.dirtyL == nil {
		t.dirtyL = map[string]struct{}{}
	}
	t.dirtyL[key] = struct{}{}
}

func (t *leaseTable) markHist(h HistoryRow) {
	if t.file == "" {
		return
	}
	if t.dirtyH == nil {
		t.dirtyH = map[histID]struct{}{}
	}
	t.dirtyH[idOf(h)] = struct{}{}
}

func (t *leaseTable) compactLimit() int64 { return max(journalMin, t.baseSize) }

// takePlanLocked decides what to write and takes it from the dirty sets. The caller holds t.mu.
func (t *leaseTable) takePlanLocked() persistPlan {
	if !t.baseOK || t.journalBytes > t.compactLimit() {
		p := persistPlan{full: true, snap: t.snapshotLocked(), hist: append([]HistoryRow(nil), t.history...), seq: t.seq}
		t.dirtyL, t.dirtyH = nil, nil
		return p
	}
	var p persistPlan
	for k := range t.dirtyL {
		p.keys = append(p.keys, k)
		t.seq++
		if l, ok := t.leases[k]; ok {
			l := l
			p.recs = append(p.recs, journalRec{Seq: t.seq, Lease: &l})
		} else {
			p.recs = append(p.recs, journalRec{Seq: t.seq, Del: k})
		}
	}
	if len(t.dirtyH) > 0 {
		want := t.dirtyH
		for i := len(t.history) - 1; i >= 0 && len(want) > 0; i-- {
			id := idOf(t.history[i])
			if _, ok := want[id]; ok {
				delete(want, id)
				p.ids = append(p.ids, id)
				t.seq++
				h := t.history[i]
				p.recs = append(p.recs, journalRec{Seq: t.seq, Hist: &h})
			}
		}
		// What is left was trimmed away before it was written.
	}
	t.dirtyL, t.dirtyH = nil, nil
	return p
}

// restore puts a failed plan's changes back, so the next flush writes them.
func (t *leaseTable) restoreLocked(p persistPlan) {
	if p.full {
		t.baseOK = false
		return
	}
	for _, k := range p.keys {
		t.markLease(k)
	}
	for _, id := range p.ids {
		if t.dirtyH == nil {
			t.dirtyH = map[histID]struct{}{}
		}
		t.dirtyH[id] = struct{}{}
	}
}

// persist writes a plan: a new base and no journal, or lines appended to the journal.
func (t *leaseTable) persist(p persistPlan) error { return t.persistWith(p, false) }

// persistHeld is persist for a caller that holds the table's lock.
func (t *leaseTable) persistHeld(p persistPlan) error { return t.persistWith(p, true) }

func (t *leaseTable) persistWith(p persistPlan, held bool) error {
	lock, unlock := t.mu.Lock, t.mu.Unlock
	if held {
		lock, unlock = func() {}, func() {}
	}
	if p.full {
		n, err := writeState(t.file, savedTable{Leases: p.snap, History: p.hist, Seq: p.seq})
		if err != nil {
			return err
		}
		os.Remove(t.journalFile())
		lock()
		t.baseOK, t.baseSize, t.journalBytes = true, n, 0
		unlock()
		return nil
	}
	if len(p.recs) == 0 {
		return nil
	}
	var buf bytes.Buffer
	for _, r := range p.recs {
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	f, err := os.OpenFile(t.journalFile(), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(buf.Bytes())
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	lock()
	t.journalBytes += int64(buf.Len())
	unlock()
	return nil
}

// loadState reads the base and replays the journal after it. A journal that ends in a line cut short
// by a crash is read as far as it goes, and the table is written whole at the next flush.
func (t *leaseTable) loadState() {
	b, err := os.ReadFile(t.file)
	if err != nil {
		return
	}
	var s savedTable
	if json.Unmarshal(b, &s) != nil {
		return
	}
	for _, l := range s.Leases {
		t.leases[l.Key()] = l
	}
	t.history = s.History
	t.seq, t.baseOK, t.baseSize = s.Seq, true, int64(len(b))
	f, err := os.Open(t.journalFile())
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	var read int64
	for sc.Scan() {
		line := sc.Bytes()
		var r journalRec
		if json.Unmarshal(line, &r) != nil {
			t.baseOK = false // cut short: make a new base at the next write
			break
		}
		read += int64(len(line)) + 1
		if r.Seq <= s.Seq {
			continue
		}
		t.seq = max(t.seq, r.Seq)
		switch {
		case r.Lease != nil:
			t.leases[r.Lease.Key()] = *r.Lease
		case r.Del != "":
			delete(t.leases, r.Del)
		case r.Hist != nil:
			t.replayHist(*r.Hist)
		}
	}
	t.journalBytes = read
	if sc.Err() != nil {
		t.baseOK = false
	}
}

// replayHist puts a history row back as it was journalled: replacing the row with the same family,
// address and start, or added at the end, with the table's limit applied.
func (t *leaseTable) replayHist(h HistoryRow) {
	id := idOf(h)
	for i := len(t.history) - 1; i >= 0; i-- {
		if idOf(t.history[i]) == id {
			t.history[i] = h
			return
		}
	}
	t.history = append(t.history, h)
	if t.maxHist > 0 && len(t.history) > t.maxHist {
		t.history = t.history[len(t.history)-t.maxHist:]
	}
}
