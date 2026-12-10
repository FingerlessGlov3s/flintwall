package netdev

import (
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

// historyLen is 5 minutes at one sample per second.
const historyLen = 300

// Sample is one second of one interface's traffic.
type Sample struct {
	At             time.Time
	RxBps, TxBps   uint64
	RxPps, TxPps   uint64
	RxErr, TxErr   uint64
	RxDrop, TxDrop uint64
}

// ring is a fixed-size history.
type ring struct {
	buf  [historyLen]Sample
	next int
	n    int
	last Counters
	at   time.Time
	seen bool
}

func (r *ring) push(s Sample) {
	r.buf[r.next] = s
	r.next = (r.next + 1) % historyLen
	if r.n < historyLen {
		r.n++
	}
}

func (r *ring) latest() (Sample, bool) {
	if r.n == 0 {
		return Sample{}, false
	}
	return r.buf[(r.next+historyLen-1)%historyLen], true
}

// all returns samples oldest first.
func (r *ring) all() []Sample {
	out := make([]Sample, 0, r.n)
	start := (r.next + historyLen - r.n) % historyLen
	for i := 0; i < r.n; i++ {
		out = append(out, r.buf[(start+i)%historyLen])
	}
	return out
}

// sampler keeps every interface's and peer's recent rates, in memory, whether or not
// anyone's looking, so a graph already has 5 minutes behind it when opened.
type sampler struct {
	k     *Kernel
	mu    sync.Mutex
	links map[string]*ring
	peers map[string]*ring
}

func newSampler(k *Kernel) *sampler {
	return &sampler{k: k, links: map[string]*ring{}, peers: map[string]*ring{}}
}

// delta turns a counter pair into a per-second rate. A counter that went backwards is a new
// interface, a PPP reconnect or a reset, and gives no sample at all, rather than a huge one.
func delta(cur, old uint64, dt float64) (uint64, bool) {
	if cur < old {
		return 0, false
	}
	return uint64(float64(cur-old) / dt), true
}

// add records one reading for one ring.
func (r *ring) add(now time.Time, c Counters) bool {
	if !r.seen {
		r.seen, r.last, r.at = true, c, now
		return false
	}
	dt := now.Sub(r.at).Seconds()
	prev := r.last
	r.last, r.at = c, now
	if dt <= 0 {
		return false
	}
	rx, ok1 := delta(c.RxBytes, prev.RxBytes, dt)
	tx, ok2 := delta(c.TxBytes, prev.TxBytes, dt)
	rp, ok3 := delta(c.RxPackets, prev.RxPackets, dt)
	tp, ok4 := delta(c.TxPackets, prev.TxPackets, dt)
	re, ok5 := delta(c.RxErrors, prev.RxErrors, dt)
	te, ok6 := delta(c.TxErrors, prev.TxErrors, dt)
	rd, ok7 := delta(c.RxDropped, prev.RxDropped, dt)
	td, ok8 := delta(c.TxDropped, prev.TxDropped, dt)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 {
		return false
	}
	r.push(Sample{At: now, RxBps: rx * 8, TxBps: tx * 8, RxPps: rp, TxPps: tp, RxErr: re, TxErr: te, RxDrop: rd, TxDrop: td})
	return true
}

// observe takes one reading of every interface, and forgets what's gone, so a name that
// returns starts again and can't produce a false rate.
func (s *sampler) observe(now time.Time, links map[string]LinkInfo, peers map[string]Counters) {
	s.observeAt(now, links, now, peers)
}

// observeAt is observe with each reading stamped with the moment it was taken. The link counters
// and the WireGuard counters are read at different times, and a rate is a difference divided by
// the time between two readings, so a reading stamped later than it was taken (on a busy machine
// by tens of milliseconds) is a rate that is off by that much of a second.
func (s *sampler) observeAt(now time.Time, links map[string]LinkInfo, peersAt time.Time, peers map[string]Counters) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for n, l := range links {
		r := s.links[n]
		if r == nil {
			r = &ring{}
			s.links[n] = r
		}
		if r.add(now, l.Stats) && s.k != nil && s.k.History != nil {
			// Each second's rate goes on to the on-box history too, which keeps it for 30 days (D-10, A-4320).
			smp, _ := r.latest()
			s.k.History(n, smp.At, smp.RxBps, smp.TxBps)
		}
	}
	for n := range s.links {
		if _, ok := links[n]; !ok {
			delete(s.links, n)
		}
	}
	for n, c := range peers {
		r := s.peers[n]
		if r == nil {
			r = &ring{}
			s.peers[n] = r
		}
		r.add(peersAt, c)
	}
	for n := range s.peers {
		if _, ok := peers[n]; !ok {
			delete(s.peers, n)
		}
	}
}

// rates gives what status shows for one ring.
func rateStatus(r *ring) map[string]any {
	out := map[string]any{"rx-rate": uint64(0), "tx-rate": uint64(0), "rx-packet-rate": uint64(0), "tx-packet-rate": uint64(0),
		"rx-error-rate": uint64(0), "tx-error-rate": uint64(0), "rx-drop-rate": uint64(0), "tx-drop-rate": uint64(0),
		"peak-rx-rate": uint64(0), "peak-tx-rate": uint64(0), "rate-history": []map[string]uint64{}}
	if r == nil {
		return out
	}
	if l, ok := r.latest(); ok {
		out["rx-rate"], out["tx-rate"] = l.RxBps, l.TxBps
		out["rx-packet-rate"], out["tx-packet-rate"] = l.RxPps, l.TxPps
		out["rx-error-rate"], out["tx-error-rate"] = l.RxErr, l.TxErr
		out["rx-drop-rate"], out["tx-drop-rate"] = l.RxDrop, l.TxDrop
	}
	var peakR, peakT uint64
	hist := make([]map[string]uint64, 0, r.n)
	for _, s := range r.all() {
		peakR, peakT = max(peakR, s.RxBps), max(peakT, s.TxBps)
		hist = append(hist, map[string]uint64{"rx": s.RxBps, "tx": s.TxBps})
	}
	out["peak-rx-rate"], out["peak-tx-rate"], out["rate-history"] = peakR, peakT, hist
	return out
}

// listingHistoryRows is the most rows of one listing that carry their 5 minute rate history: it is 300
// samples a row, which a table of every interface does not use, and the row's own status has it (A-4113).
const listingHistoryRows = 8

// leaveOutRateHistory takes rate-history off a listing of more than listingHistoryRows rows.
func leaveOutRateHistory(rows []recon.RowStatus) {
	if len(rows) <= listingHistoryRows {
		return
	}
	for _, r := range rows {
		delete(r.Status, "rate-history")
	}
}
