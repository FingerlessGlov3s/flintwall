package tool

import (
	"context"
	"math"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A repeating traceroute keeps running statistics, not every sample, so a run with no end
// does not grow. The numbers must still be right: the control is the same statistics worked out from
// the samples with an independent formula.
func TestTraceRepeatKeepsNoSamples(t *testing.T) {
	target := netip.MustParseAddr("2001:db8::9")
	probe := func(_ context.Context, _ traceSpec, ttl, n int) probeResult {
		rtt := time.Duration(1+n%7) * time.Millisecond
		if ttl == 5 {
			return probeResult{Addr: target, RTT: rtt, Status: "reached", Reached: true}
		}
		return probeResult{Addr: netip.MustParseAddr("2001:db8::1"), RTT: rtt, Status: "ok"}
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got := traceRepeat(context.Background(), traceSpec{Target: target, FirstHop: 1, MaxHops: 5, Queries: 1, Simul: 8}, probe, 40000, 0)
	runtime.GC()
	runtime.ReadMemStats(&after)
	if len(got) != 5 || got[0]["sent"] != 40000 {
		t.Fatalf("%v", got)
	}
	// 200,000 samples held would be 1.6 MB.
	if grew := int64(after.HeapAlloc) - int64(before.HeapAlloc); grew > 400<<10 {
		t.Errorf("the heap grew by %d bytes over 200,000 samples", grew)
	}

	// The statistics, against a plain list worked out here.
	var st hopStats
	var all []float64
	for i := 0; i < 1000; i++ {
		d := time.Duration(1+(i*37)%113) * 100 * time.Microsecond
		st.sent++
		st.add(d)
		all = append(all, float64(d)/float64(time.Millisecond))
	}
	st.addr, st.status, st.last = target, "ok", time.Millisecond
	var sum, lo, hi float64 = 0, math.Inf(1), math.Inf(-1)
	for _, v := range all {
		sum += v
		lo, hi = math.Min(lo, v), math.Max(hi, v)
	}
	mean := sum / float64(len(all))
	var sq float64
	for _, v := range all {
		sq += (v - mean) * (v - mean)
	}
	l := statsLine(1, &st)
	if l["avg"] != round3(mean) || l["best"] != lo || l["worst"] != hi || l["std-dev"] != round3(math.Sqrt(sq/float64(len(all)))) || l["loss"] != "0.0" {
		t.Errorf("%v want avg %v best %v worst %v", l, round3(mean), lo, hi)
	}
}

// A ping's output is kept to its last lines, and the result says how many were not kept; a
// short run is kept whole, as the control. IPv4 and IPv6 lines alike.
func TestTailBufferKeepsTheEnd(t *testing.T) {
	b := &tailBuffer{max: 1000}
	for i := 0; i < 500; i++ {
		fam := "64 bytes from 192.0.2.1: icmp_seq=" + strings.Repeat("1", 1)
		if i%2 == 1 {
			fam = "64 bytes from 2001:db8::1: icmp_seq=" + strings.Repeat("2", 1)
		}
		b.Write([]byte(fam + " ttl=64 time=0.5 ms\n"))
	}
	b.Write([]byte("--- statistics ---\n"))
	// Held in memory as it goes, not only at the end: never more than twice the cap.
	if len(b.b) > 2*b.max {
		t.Errorf("%d bytes held for a cap of %d", len(b.b), b.max)
	}
	s := b.String()
	if len(s) > 1000 || !strings.HasSuffix(s, "--- statistics ---\n") || !strings.HasPrefix(s, "64 bytes") {
		t.Errorf("%d bytes, ends %q, starts %q", len(s), s[max(0, len(s)-30):], s[:20])
	}
	if b.Dropped() < 400 || b.Dropped()+strings.Count(s, "\n") != 501 {
		t.Errorf("dropped %d, kept %d", b.Dropped(), strings.Count(s, "\n"))
	}
	short := &tailBuffer{max: 1000}
	short.Write([]byte("a\nb\n"))
	if short.String() != "a\nb\n" || short.Dropped() != 0 {
		t.Errorf("a short output was cut: %q %d", short.String(), short.Dropped())
	}
}
