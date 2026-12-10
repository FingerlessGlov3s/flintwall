// Package metrics is the on-box history of D-10: each interface's traffic at falling resolution, 1 minute for 48
// hours and 5 minutes for 30 days (10-observability.md, Metrics), on the metrics dataset (A-4320).
//
// It is fed the rates netdev's one-second sampler already makes (the 5 minutes of rate-history in an interface's
// status), so nothing reads the kernel a second time. Each series is one file of fixed size, two rings of buckets
// indexed by wall-clock time, and only the buckets that changed are written, in a batch every few minutes, to keep
// SSD wear low. Losing the minutes since the last batch on a power failure is accepted (10-observability.md).
package metrics

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Tier is one resolution and how many buckets of it are kept.
type Tier struct {
	Res   time.Duration
	Slots int
}

// Tiers are D-10's: 1 minute for 48 hours, 5 minutes for 30 days.
var Tiers = []Tier{{time.Minute, 48 * 60}, {5 * time.Minute, 30 * 24 * 12}}

// FlushEvery is how often the changed buckets are written.
const FlushEvery = 5 * time.Minute

const (
	magic      = "FWT1"
	headerSize = 16 // magic, tier count, then res seconds and slots of each tier as uint32 (two tiers)
	bucketSize = 24
)

// bucket is one interval of one series: the interval's number (unix time / res), how many seconds were seen, and
// the average and peak of each direction in bit/s. An interval number that is not the one a slot should hold now
// is a slot not written since, and is a gap.
type bucket struct {
	epoch        uint32
	seconds      uint16
	rxAvg, txAvg float32
	rxMax, txMax float32
}

func (b bucket) put(p []byte) {
	binary.LittleEndian.PutUint32(p[0:], b.epoch)
	binary.LittleEndian.PutUint16(p[4:], b.seconds)
	binary.LittleEndian.PutUint16(p[6:], 0)
	binary.LittleEndian.PutUint32(p[8:], math.Float32bits(b.rxAvg))
	binary.LittleEndian.PutUint32(p[12:], math.Float32bits(b.txAvg))
	binary.LittleEndian.PutUint32(p[16:], math.Float32bits(b.rxMax))
	binary.LittleEndian.PutUint32(p[20:], math.Float32bits(b.txMax))
}

func getBucket(p []byte) bucket {
	return bucket{
		epoch:   binary.LittleEndian.Uint32(p[0:]),
		seconds: binary.LittleEndian.Uint16(p[4:]),
		rxAvg:   math.Float32frombits(binary.LittleEndian.Uint32(p[8:])),
		txAvg:   math.Float32frombits(binary.LittleEndian.Uint32(p[12:])),
		rxMax:   math.Float32frombits(binary.LittleEndian.Uint32(p[16:])),
		txMax:   math.Float32frombits(binary.LittleEndian.Uint32(p[20:])),
	}
}

// acc is the interval being filled.
type acc struct {
	epoch        uint32
	n            int
	rxSum, txSum float64
	rxMax, txMax float64
}

func (a acc) bucket() bucket {
	if a.n == 0 {
		return bucket{}
	}
	return bucket{epoch: a.epoch, seconds: uint16(min(a.n, math.MaxUint16)), rxAvg: float32(a.rxSum / float64(a.n)), txAvg: float32(a.txSum / float64(a.n)),
		rxMax: float32(a.rxMax), txMax: float32(a.txMax)}
}

type series struct {
	slots [][]bucket // by tier
	open  []acc      // by tier
	dirty []map[int]bool
}

func newSeries() *series {
	s := &series{slots: make([][]bucket, len(Tiers)), open: make([]acc, len(Tiers)), dirty: make([]map[int]bool, len(Tiers))}
	for i, t := range Tiers {
		s.slots[i] = make([]bucket, t.Slots)
		s.dirty[i] = map[int]bool{}
	}
	return s
}

// Store is the traffic history of every interface, by its kernel name.
type Store struct {
	mu     sync.Mutex
	dir    string
	series map[string]*series
	now    func() time.Time
	// note says what is wrong with keeping the history, empty when nothing is: it is shown with every answer.
	note string
}

// Open loads what dir holds. An empty dir keeps the history in memory only, and says so. A file that can't be read
// is moved aside as .bad and named in the note, never read as data and never silently dropped.
func Open(dir string, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	s := &Store{dir: dir, series: map[string]*series{}, now: now}
	if dir == "" {
		s.note = "the history is kept in memory only: no metrics directory was given, so a restart of the core loses it"
		return s
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		s.note = "the history is kept in memory only: " + err.Error()
		s.dir = ""
		return s
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		s.note = "the history is kept in memory only: " + err.Error()
		s.dir = ""
		return s
	}
	var bad []string
	for _, e := range ents {
		n := e.Name()
		if !strings.HasPrefix(n, "traffic-") || !strings.HasSuffix(n, ".bin") {
			continue
		}
		raw, err := hex.DecodeString(strings.TrimSuffix(strings.TrimPrefix(n, "traffic-"), ".bin"))
		if err != nil || len(raw) == 0 {
			bad = append(bad, n)
			continue
		}
		sr, err := load(filepath.Join(dir, n))
		if err != nil {
			_ = os.Rename(filepath.Join(dir, n), filepath.Join(dir, n+".bad"))
			bad = append(bad, n)
			continue
		}
		// An interface with nothing in the last 30 days is gone: its file goes too, so names that come and go
		// (a container's host end) do not fill the dataset.
		if !sr.recent(now()) {
			_ = os.Remove(filepath.Join(dir, n))
			continue
		}
		s.series[string(raw)] = sr
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		s.note = fmt.Sprintf("%d history files could not be read and were set aside: %s", len(bad), strings.Join(bad, ", "))
	}
	return s
}

func fileName(name string) string { return "traffic-" + hex.EncodeToString([]byte(name)) + ".bin" }

func header() []byte {
	h := make([]byte, headerSize)
	copy(h, magic)
	binary.LittleEndian.PutUint16(h[4:], uint16(len(Tiers)))
	off := 6
	for _, t := range Tiers {
		// res in seconds as uint16 and slots as uint16 fit both tiers; checked by the tests.
		binary.LittleEndian.PutUint16(h[off:], uint16(t.Res/time.Second))
		binary.LittleEndian.PutUint16(h[off+2:], uint16(t.Slots))
		off += 4
	}
	return h
}

func fileSize() int64 {
	n := int64(headerSize)
	for _, t := range Tiers {
		n += int64(t.Slots) * bucketSize
	}
	return n
}

func tierOffset(tier int) int64 {
	off := int64(headerSize)
	for i := 0; i < tier; i++ {
		off += int64(Tiers[i].Slots) * bucketSize
	}
	return off
}

func load(path string) (*series, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != fileSize() || string(b[:headerSize]) != string(header()) {
		return nil, errors.New("not a history file of this layout")
	}
	s := newSeries()
	for i, t := range Tiers {
		off := tierOffset(i)
		for j := 0; j < t.Slots; j++ {
			s.slots[i][j] = getBucket(b[off+int64(j)*bucketSize:])
		}
	}
	return s, nil
}

// recent says the series has an interval in the span some tier keeps.
func (sr *series) recent(now time.Time) bool {
	for i, t := range Tiers {
		res := int64(t.Res / time.Second)
		oldest := now.Unix()/res - int64(t.Slots) + 1
		for _, b := range sr.slots[i] {
			if b.seconds > 0 && int64(b.epoch) >= oldest {
				return true
			}
		}
	}
	return false
}

// Add records one second's rates of one interface, in bit/s.
func (s *Store) Add(name string, at time.Time, rxBps, txBps uint64) {
	if name == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sr := s.series[name]
	if sr == nil {
		sr = newSeries()
		s.series[name] = sr
	}
	rx, tx := float64(rxBps), float64(txBps)
	for i, t := range Tiers {
		e := uint32(at.Unix() / int64(t.Res/time.Second))
		a := &sr.open[i]
		if a.n > 0 && a.epoch != e {
			sr.close(i)
		}
		if a.n == 0 {
			*a = acc{epoch: e}
		}
		a.n++
		a.rxSum += rx
		a.txSum += tx
		a.rxMax = math.Max(a.rxMax, rx)
		a.txMax = math.Max(a.txMax, tx)
	}
}

// close puts the open interval of a tier in its slot.
func (sr *series) close(tier int) {
	a := sr.open[tier]
	if a.n == 0 {
		return
	}
	j := int(a.epoch % uint32(Tiers[tier].Slots))
	b := a.bucket()
	// The same interval written before (the core stopped part way through it and started again) is joined, weighted
	// by the seconds each saw, not replaced.
	if old := sr.slots[tier][j]; old.epoch == b.epoch && old.seconds > 0 {
		n1, n2 := float64(old.seconds), float64(b.seconds)
		b.rxAvg = float32((float64(old.rxAvg)*n1 + float64(b.rxAvg)*n2) / (n1 + n2))
		b.txAvg = float32((float64(old.txAvg)*n1 + float64(b.txAvg)*n2) / (n1 + n2))
		b.rxMax, b.txMax = max(old.rxMax, b.rxMax), max(old.txMax, b.txMax)
		b.seconds = uint16(min(int(old.seconds)+int(b.seconds), math.MaxUint16))
	}
	sr.slots[tier][j] = b
	sr.dirty[tier][j] = true
	sr.open[tier] = acc{}
}

// Range is a span the interface offers, and the tier that answers it.
type Range struct {
	Name string
	Span time.Duration
	Tier int
}

// Ranges are the Traffic tab's, past the 5 minutes the status's own rate-history holds (06-webui.md).
var Ranges = []Range{{"1h", time.Hour, 0}, {"24h", 24 * time.Hour, 0}, {"7d", 7 * 24 * time.Hour, 1}, {"30d", 30 * 24 * time.Hour, 1}}

// RangeNamed finds a range by its name.
func RangeNamed(n string) (Range, bool) {
	for _, r := range Ranges {
		if r.Name == n {
			return r, true
		}
	}
	return Range{}, false
}

// Columns is a range of one series, one entry per interval from the oldest to the one now being filled, which is
// partial. An interval with nothing recorded is nil in every column: a gap is shown as one, never as zero.
type Columns struct {
	Resolution int        `json:"resolution"`
	Time       []int64    `json:"time"`
	Rx         []*float64 `json:"rx"`
	Tx         []*float64 `json:"tx"`
	RxMax      []*float64 `json:"rx-max"`
	TxMax      []*float64 `json:"tx-max"`
	Seconds    []int      `json:"seconds"`
	Known      bool       `json:"known"`
}

func fp(v float32) *float64 { f := float64(v); return &f }

// Query gives a range of an interface's history.
func (s *Store) Query(name string, r Range) Columns {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := Tiers[r.Tier]
	res := int64(t.Res / time.Second)
	nowE := s.now().Unix() / res
	n := int64(r.Span / t.Res)
	out := Columns{Resolution: int(res)}
	sr := s.series[name]
	out.Known = sr != nil
	for e := nowE - n + 1; e <= nowE; e++ {
		out.Time = append(out.Time, e*res)
		var b bucket
		if sr != nil {
			if a := sr.open[r.Tier]; a.n > 0 && int64(a.epoch) == e {
				b = a.bucket()
			} else if x := sr.slots[r.Tier][int(uint32(e)%uint32(t.Slots))]; int64(x.epoch) == e && x.seconds > 0 {
				b = x
			}
		}
		if b.seconds == 0 {
			out.Rx, out.Tx, out.RxMax, out.TxMax, out.Seconds = append(out.Rx, nil), append(out.Tx, nil), append(out.RxMax, nil), append(out.TxMax, nil), append(out.Seconds, 0)
			continue
		}
		out.Rx, out.Tx, out.RxMax, out.TxMax = append(out.Rx, fp(b.rxAvg)), append(out.Tx, fp(b.txAvg)), append(out.RxMax, fp(b.rxMax)), append(out.TxMax, fp(b.txMax))
		out.Seconds = append(out.Seconds, int(b.seconds))
	}
	return out
}

// Names are the interfaces with a history.
func (s *Store) Names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.series))
	for n := range s.series {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Note says what is wrong with keeping the history, or "".
func (s *Store) Note() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.note
}

// Kept says where the history is kept: "disk", or "memory" when there is no directory to keep it in.
func (s *Store) Kept() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir == "" {
		return "memory"
	}
	return "disk"
}

// Flush writes every bucket that changed since the last flush. An interval still open is closed only when it
// ends, so a flush writes finished intervals. A write that fails is said in the note, and tried again next time.
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir == "" {
		return nil
	}
	var errs []string
	for name, sr := range s.series {
		if err := s.flushOne(name, sr); err != nil {
			errs = append(errs, name+": "+err.Error())
		}
	}
	if len(errs) > 0 {
		sort.Strings(errs)
		s.note = "the history could not be written: " + strings.Join(errs, "; ")
		return errors.New(s.note)
	}
	if strings.HasPrefix(s.note, "the history could not be written") {
		s.note = ""
	}
	return nil
}

func (s *Store) flushOne(name string, sr *series) error {
	changed := false
	for i := range Tiers {
		if len(sr.dirty[i]) > 0 {
			changed = true
		}
	}
	if !changed {
		return nil
	}
	path := filepath.Join(s.dir, fileName(name))
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() != fileSize() {
		// A new file, or one of another size: written whole, from what is in memory.
		buf := make([]byte, fileSize())
		copy(buf, header())
		for i, t := range Tiers {
			off := tierOffset(i)
			for j := 0; j < t.Slots; j++ {
				sr.slots[i][j].put(buf[off+int64(j)*bucketSize:])
			}
		}
		if _, err := f.WriteAt(buf, 0); err != nil {
			return err
		}
		if err := f.Truncate(fileSize()); err != nil {
			return err
		}
	} else {
		p := make([]byte, bucketSize)
		for i := range Tiers {
			off := tierOffset(i)
			for j := range sr.dirty[i] {
				sr.slots[i][j].put(p)
				if _, err := f.WriteAt(p, off+int64(j)*bucketSize); err != nil {
					return err
				}
			}
		}
	}
	for i := range Tiers {
		sr.dirty[i] = map[int]bool{}
	}
	return nil
}

// Run flushes every FlushEvery until ctx ends, and once more then.
func (s *Store) Run(ctx context.Context) {
	tick := time.NewTicker(FlushEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			s.closeOpen()
			_ = s.Flush()
			return
		case <-tick.C:
			_ = s.Flush()
		}
	}
}

// closeOpen puts every open interval in its slot, partial as it is, for the last flush before the core stops.
func (s *Store) closeOpen() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sr := range s.series {
		for i := range Tiers {
			sr.close(i)
		}
	}
}
