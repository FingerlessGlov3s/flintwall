package netdev

import (
	"testing"
	"time"
)

// A-4320: each rate the sampler makes goes to the history, by the kernel's name, with the bits per second the status
// shows; the first reading of a link (no rate yet) and a counter that went back (a reset) send nothing.
func TestSamplerFeedsTheHistory(t *testing.T) {
	type got struct {
		name   string
		rx, tx uint64
	}
	var sent []got
	k := &Kernel{History: func(n string, _ time.Time, rx, tx uint64) { sent = append(sent, got{n, rx, tx}) }}
	s := newSampler(k)
	at := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	read := func(rx, tx uint64) map[string]LinkInfo {
		return map[string]LinkInfo{"wan0": {Stats: Counters{RxBytes: rx, TxBytes: tx}}}
	}
	s.observe(at, read(1000, 2000), nil)
	if len(sent) != 0 {
		t.Fatalf("the first reading sent %v", sent)
	}
	s.observe(at.Add(time.Second), read(1125, 2250), nil)
	if len(sent) != 1 || sent[0] != (got{"wan0", 1000, 2000}) {
		t.Fatalf("sent %v, want wan0 at 1000 and 2000 bit/s", sent)
	}
	s.observe(at.Add(2*time.Second), read(10, 10), nil) // a reset
	if len(sent) != 1 {
		t.Fatalf("a reset sent %v", sent[1:])
	}
	// The status's own rate is the same number (the control that the hook gives what the graph shows now).
	if st := rateStatus(s.links["wan0"]); st["rx-rate"] != uint64(1000) {
		t.Fatalf("status rx-rate %v", st["rx-rate"])
	}
}
