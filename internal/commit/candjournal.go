package commit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
)

// A candidate is kept on disk as a journal (A-2093): one line per record, each a JSON object
// {"check": ..., "record": ...}. The first record is the whole candidate ("start", which carries the
// format number); each edit after it appends the rows it changed ("edit"), so an edit writes what it
// touched, not the whole candidate. The file is rewritten as one start record from time to time
// (compacted), atomically, so it stays within about twice the candidate's own size.
//
// check is the first 8 bytes of the SHA-256 of the record's bytes, in hex. Each record carries sum, the
// candidate's digest after it (candidateSum), so a replay that does not arrive where the writer was is
// found. An append is one write and an fsync; only the last record can be torn by a power cut, and one
// that is (no newline, a check that fails, bytes that are not a record) is dropped with any bad lines
// after it. A bad record with a good one after it is damage, not a torn write, and the candidate is
// not read (A-2094).

const (
	journalSuffix = ".jsonl"
	wholeSuffix   = ".json" // format 1, from before the journal: read once and rewritten as a journal

	kindStart = "start"
	kindEdit  = "edit"

	// compactFloor is the least a journal grows past its start record before it is compacted. Above it,
	// the journal is compacted once what was appended is as big as the start record, so the rewrite's cost
	// is spread over at least as many bytes of edits as it writes (A-2096).
	compactFloor = 64 << 10
)

type journalLine struct {
	Check  string          `json:"check"`
	Record json.RawMessage `json:"record"`
}

type journalRecord struct {
	Kind    string       `json:"kind"`
	Format  int          `json:"format,omitempty"`
	Schema  int          `json:"schema,omitempty"` // the schema version the changes are in (format 3, A-4072)
	ID      string       `json:"id,omitempty"`
	Owner   string       `json:"owner,omitempty"`
	Created *time.Time   `json:"created,omitempty"`
	Via     string       `json:"via,omitempty"`
	Base    int          `json:"base"`
	Touched time.Time    `json:"touched"`
	Changes []changeFile `json:"changes,omitempty"`
	Rows    []journalRow `json:"rows,omitempty"`
	Sum     string       `json:"sum"`
}

// journalRow is one row an edit changed: the row's change as it now is, or gone when the candidate no
// longer changes the row.
type journalRow struct {
	Path  string                     `json:"path"`
	ID    string                     `json:"id"`
	Gone  bool                       `json:"gone,omitempty"`
	Op    Op                         `json:"op,omitempty"`
	Set   map[string]json.RawMessage `json:"set,omitempty"`
	Unset []string                   `json:"unset,omitempty"`
	Pos   string                     `json:"pos,omitempty"`
}

func (r journalRow) file() changeFile {
	return changeFile{Path: r.Path, ID: r.ID, Op: r.Op, Set: r.Set, Unset: r.Unset, Pos: r.Pos}
}

// candidateSum is the candidate's digest (A-2095): the XOR of the SHA-256 of each changed row's stored
// form, so it depends on the changes alone, whatever order they were made in, and an edit updates it
// with the rows it touched. Info's digest is its first 8 bytes.
type candidateSum [sha256.Size]byte

func (s *candidateSum) xor(h [sha256.Size]byte) {
	for i := range s {
		s[i] ^= h[i]
	}
}

func (s candidateSum) String() string { return hex.EncodeToString(s[:]) }

// rowHash is the hash of one row's stored form, as the start record holds it.
func rowHash(cf changeFile) [sha256.Size]byte {
	data, err := json.Marshal(cf)
	if err != nil {
		// A changeFile is strings, and raw JSON a value printed: it always marshals.
		panic(err)
	}
	return sha256.Sum256(data)
}

// fileOf is one change in its stored form.
func fileOf(key schema.RowKey, ch *RowChange) changeFile {
	cf := changeFile{Path: key.Path, ID: key.ID, Op: ch.Op, Pos: ch.Pos}
	names := make([]string, 0, len(ch.Set))
	for n := range ch.Set {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if v := ch.Set[n]; v.IsZero() {
			cf.Unset = append(cf.Unset, n)
		} else {
			if cf.Set == nil {
				cf.Set = map[string]json.RawMessage{}
			}
			cf.Set[n] = json.RawMessage(v.String())
		}
	}
	return cf
}

// wholeSum is the digest of a set of changes worked out from all of them: what the running sum must
// always equal.
func wholeSum(changes Changes) candidateSum {
	var s candidateSum
	for k, ch := range changes {
		s.xor(rowHash(fileOf(k, ch)))
	}
	return s
}

func checkOf(record []byte) string {
	h := sha256.Sum256(record)
	return hex.EncodeToString(h[:8])
}

// encodeLine is a record as a line of the journal.
func encodeLine(rec journalRecord) ([]byte, error) {
	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	line, err := json.Marshal(journalLine{Check: checkOf(raw), Record: raw})
	if err != nil {
		return nil, err
	}
	return append(line, '\n'), nil
}

// startRecord is the whole candidate as a journal's first record.
func (c *candidate) startRecord() journalRecord {
	f := c.file()
	created := f.Created
	return journalRecord{Kind: kindStart, Format: store.CandidateFormat, Schema: schema.Version, ID: f.ID, Owner: f.Owner, Created: &created, Via: f.Via,
		Base: f.Base, Touched: f.Touched, Changes: f.Changes, Sum: c.sum.String()}
}

// candFile is what the engine knows of a candidate's journal on disk.
type candFile struct {
	size  int64 // the file's length, up to the end of the last good record
	start int64 // the start record's length
	// dirty says the file may hold more than its good records (an append failed part-way and could not be
	// cut back): the next save rewrites it whole rather than append after what is there.
	dirty bool
}

func (e *Engine) journalPath(id string) string {
	return filepath.Join(e.candDir.Path(), id+journalSuffix)
}

// compactBytes is how far a journal may grow past its start record before it is rewritten.
func (e *Engine) compactBytes(start int64) int64 {
	switch n := e.opts.CandidateCompactBytes; {
	case n < 0:
		return 0 // every edit rewrites the file: for tests of the rewrite
	case n > 0:
		return max(int64(n), start)
	}
	return max(compactFloor, start)
}

func (e *Engine) probeCandidate(point string) {
	if e.opts.Probe != nil {
		e.opts.Probe("candidate:" + point)
	}
}

// writeAtomicFile is store.WriteAtomic; tests replace it to fail after the rename.
var writeAtomicFile = store.WriteAtomic

// writeJournal rewrites a candidate's file as one start record, atomically: a crash leaves the old
// file or the new, never a mix (A-2096).
func (e *Engine) writeJournal(c *candidate) error {
	line, err := encodeLine(c.startRecord())
	if err != nil {
		return err
	}
	e.probeCandidate("compact:before")
	if err := writeAtomicFile(e.journalPath(c.id), line, 0o600); err != nil {
		// The rename may have happened before the error (a directory sync that failed), so the file may
		// be ahead of memory: the next save rewrites it from memory.
		c.j.dirty = true
		return err
	}
	e.probeCandidate("compact:after")
	c.j = candFile{size: int64(len(line)), start: int64(len(line))}
	return nil
}

// appendJournal adds one record. A failure cuts the file back to its last good record, or failing that
// marks it to be rewritten whole at the next save, so a record that was not reported written is never
// followed by one that was.
func (e *Engine) appendJournal(c *candidate, line []byte) (err error) {
	f, err := os.OpenFile(e.journalPath(c.id), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		c.j.dirty = true
		return err
	}
	defer func() {
		if err != nil {
			if terr := f.Truncate(c.j.size); terr != nil || f.Sync() != nil {
				c.j.dirty = true
			}
		}
		if cerr := f.Close(); err == nil && cerr != nil {
			err = cerr
			c.j.dirty = true
		}
	}()
	e.probeCandidate("append:before")
	if _, err = f.Write(line); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	e.probeCandidate("append:after")
	c.j.size += int64(len(line))
	return nil
}

// errNewerCandidate marks a journal written by a newer Flintwall, which is kept and not read.
var errNewerCandidate = errors.New("written by a newer Flintwall")

// readJournal reads a candidate's journal: the candidate as its last good record leaves it, and
// whether the file needs rewriting (a torn last record was dropped, or it has edits since its start).
func (e *Engine) readJournal(name string) (c *candidate, rewrite bool, err error) {
	data, err := os.ReadFile(filepath.Join(e.candDir.Path(), name))
	if err != nil {
		return nil, false, err
	}
	var (
		good    int64 // the length of the good records
		torn    bool  // a bad line has been seen: anything after it must be bad too
		records int
		from    int          // the schema version the changes are in
		stamped int          // the schema version the start record says, 0 for a format 2 journal
		sum     candidateSum // the sum of the rows as the file holds them
		rows    = map[schema.RowKey][sha256.Size]byte{}
	)
	rest := data
	for len(rest) > 0 {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			torn = true // no newline: the last append did not finish
			break
		}
		line := rest[:i]
		rest = rest[i+1:]
		rec, whole, err := decodeLine(line)
		if !whole {
			torn = true
			continue
		}
		if torn {
			return nil, false, errors.New("a damaged record has good records after it, so this is not a torn last write")
		}
		records++
		if err != nil {
			// Whole, as its check holds, but not a record this build reads: a newer one's, or damage.
			var head struct {
				Format int `json:"format"`
			}
			if records == 1 && json.Unmarshal(jsonRecord(line), &head) == nil {
				if ferr := store.CheckFormat(name, head.Format, store.CandidateFormat); ferr != nil {
					return nil, false, fmt.Errorf("%w: %w", errNewerCandidate, ferr)
				}
			}
			return nil, false, fmt.Errorf("record %d: %w", records, err)
		}
		if records == 1 {
			if rec.Kind != kindStart {
				return nil, false, errors.New("the first record is not the candidate's start")
			}
			if err := store.CheckFormat(name, rec.Format, store.CandidateFormat); err != nil {
				return nil, false, fmt.Errorf("%w: %w", errNewerCandidate, err)
			}
			if rec.Format < 2 {
				return nil, false, fmt.Errorf("a journal's start record must be format 2 or later, not %d", rec.Format)
			}
			// What the changes are written in (A-4072): the record says, from format 3. A format 2 journal does
			// not, and is read as this schema's words when they decode, else as each older schema's in turn.
			from, stamped = rec.Schema, rec.Schema
			if from > schema.Version {
				return nil, false, fmt.Errorf("%w: its changes are schema version %d, this build's is %d", errNewerCandidate, from, schema.Version)
			}
			migrated := rec.Changes
			if from == 0 {
				// A candidate made in a session has no changes in its start and all of them in edit records, so the
				// words are read from the start's changes and every edit's rows together (A-4190): read from the start
				// alone, an empty list decodes as this schema's and the edits' old names are refused.
				all := append(append([]changeFile{}, rec.Changes...), editRowsAfter(rest)...)
				if from, _, err = e.stagedVersion(all); err != nil {
					return nil, false, err
				}
				if from < schema.Version {
					if migrated, err = migrateStaged(rec.Changes, from, e.locateRow); err != nil {
						return nil, false, err
					}
				}
			} else if from < schema.Version {
				if migrated, err = migrateStaged(rec.Changes, from, e.locateRow); err != nil {
					return nil, false, err
				}
			}
			created := time.Time{}
			if rec.Created != nil {
				created = *rec.Created
			}
			if c, err = e.decodeCandidate(candidateFile{ID: rec.ID, Owner: rec.Owner, Base: rec.Base, Created: created,
				Touched: rec.Touched, Changes: migrated, Via: rec.Via}); err != nil {
				return nil, false, err
			}
			for _, cf := range rec.Changes {
				h := rowHash(cf)
				rows[schema.RowKey{Path: cf.Path, ID: cf.ID}] = h
				sum.xor(h)
			}
		} else {
			if rec.Kind != kindEdit {
				return nil, false, fmt.Errorf("record %d is %q, not an edit", records, rec.Kind)
			}
			for _, r := range rec.Rows {
				key := schema.RowKey{Path: r.Path, ID: r.ID}
				if h, ok := rows[key]; ok {
					sum.xor(h)
					delete(rows, key)
				}
				// A row a migration moved or split is on its new keys (A-5220): an edit replaces, or takes back, all
				// of them.
				for _, k := range schema.StagedKeys(key.Path, key.ID, from) {
					delete(c.changes, k)
				}
				if r.Gone {
					continue
				}
				cfs := []changeFile{r.file()}
				if from < schema.Version {
					if cfs, err = migrateStaged(cfs, from, e.locateRow); err != nil {
						return nil, false, err
					}
				}
				for _, cf := range cfs {
					k, rc, err := e.decodeChange(cf)
					if err != nil {
						return nil, false, err
					}
					c.changes[k] = rc
				}
				h := rowHash(r.file())
				rows[key] = h
				sum.xor(h)
			}
			c.base, c.touched = rec.Base, rec.Touched
		}
		if sum.String() != rec.Sum {
			return nil, false, fmt.Errorf("record %d does not arrive at the digest it was written with", records)
		}
		good += int64(i + 1)
	}
	if records == 0 {
		return nil, false, errors.New("no start record")
	}
	c.sum = wholeSum(c.changes)
	c.j = candFile{size: good, start: good}
	// A torn tail must go before anything is appended after it. Edits since the start are folded in, and a
	// value the schema now spells another way is written as it now is.
	rewrite = torn || records > 1 || c.sum != sum || from != schema.Version || stamped != schema.Version
	return c, rewrite, nil
}

// editRowsAfter is the rows of the edit records in the journal's remaining lines, as written (a removed row leaves
// nothing to read): what a journal that does not say its schema is read from, with the start's changes. Lines that are
// not whole records are left to the loop that reads them.
func editRowsAfter(rest []byte) []changeFile {
	var out []changeFile
	for len(rest) > 0 {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			break
		}
		rec, whole, err := decodeLine(rest[:i])
		rest = rest[i+1:]
		if !whole || err != nil || rec.Kind != kindEdit {
			continue
		}
		for _, r := range rec.Rows {
			if !r.Gone {
				out = append(out, r.file())
			}
		}
	}
	return out
}

// decodeLine reads one line of a journal. whole says the line is a record as it was written (its check
// holds); err, that this build does not understand it. Unknown keys are refused, as everywhere.
func decodeLine(line []byte) (rec journalRecord, whole bool, err error) {
	var jl journalLine
	if json.Unmarshal(line, &jl) != nil || len(jl.Record) == 0 || jl.Check != checkOf(jl.Record) {
		return journalRecord{}, false, nil
	}
	dec := json.NewDecoder(bytes.NewReader(jl.Record))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return journalRecord{}, true, err
	}
	return rec, true, nil
}

// jsonRecord is the record of a line whose check held.
func jsonRecord(line []byte) []byte {
	var jl journalLine
	_ = json.Unmarshal(line, &jl)
	return jl.Record
}

// loadCandidate reads one candidate at boot, from its journal or from a whole file of before the
// journal, which is rewritten as a journal and removed.
func (e *Engine) loadCandidate(id string, haveJournal, haveWhole bool) (*candidate, error) {
	if haveJournal {
		c, rewrite, err := e.readJournal(id + journalSuffix)
		if err != nil {
			return nil, err
		}
		if c.id != id {
			return nil, fmt.Errorf("the journal is for candidate %s", c.id)
		}
		if rewrite {
			if err := e.writeJournal(c); err != nil {
				return nil, err
			}
		}
		if haveWhole {
			// The journal was written from it before a crash: it is the newer.
			if err := e.candDir.Remove(id + wholeSuffix); err != nil {
				return nil, err
			}
		}
		return c, nil
	}
	var f candidateFile
	if _, err := e.candDir.Load(id+wholeSuffix, &f); err != nil {
		return nil, err
	}
	var err error
	if _, f.Changes, err = e.stagedVersion(f.Changes); err != nil {
		return nil, err
	}
	c, err := e.decodeCandidate(f)
	if err != nil {
		return nil, err
	}
	c.sum = wholeSum(c.changes)
	if err := e.writeJournal(c); err != nil {
		return nil, err
	}
	if err := e.candDir.Remove(id + wholeSuffix); err != nil {
		return nil, err
	}
	e.log.Info("candidate rewritten as a journal", "candidate", id)
	return c, nil
}

// removeCandidateFile removes a candidate's file, and a whole one of before the journal if one is left.
func (e *Engine) removeCandidateFile(id string) error {
	if err := e.candDir.Remove(id + journalSuffix); err != nil {
		return err
	}
	return e.candDir.Remove(id + wholeSuffix)
}
