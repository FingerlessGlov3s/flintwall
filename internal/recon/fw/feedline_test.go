package fw

import (
	"bytes"
	"runtime"
	"testing"
)

// A feed body with no newline (one line of 64 MiB of words, the bound of a body once
// unpacked, and one single 64 MiB word) is one bad line and costs no more memory than a few MiB, where
// splitting the line whole cost 768 MiB. Controls: an honest line of each family with a note beside it
// still parses to its address, and a line at the length bound still counts.
func TestAFeedLineWithNoEndIsNotSplitWhole(t *testing.T) {
	alloc := func(f func()) uint64 {
		var a, b runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&a)
		f()
		runtime.ReadMemStats(&b)
		return b.TotalAlloc - a.TotalAlloc
	}
	for name, body := range map[string][]byte{
		"words":     bytes.Repeat([]byte("a "), maxFeedBytes/2),
		"tabs":      bytes.Repeat([]byte("1\t"), maxFeedBytes/2),
		"one word":  bytes.Repeat([]byte("a"), maxFeedBytes),
		"addresses": bytes.Repeat([]byte("192.0.2.1 "), maxFeedBytes/10),
	} {
		var lines []string
		var bad int
		if got := alloc(func() { lines, bad = parseFeedLimit(body, 200000) }); got > 4<<20 {
			t.Errorf("%s: one line of %d MiB allocated %d MiB", name, len(body)>>20, got>>20)
		}
		if len(lines) != 0 || bad != 1 {
			t.Errorf("%s: %d entries and %d bad lines, want one bad line", name, len(lines), bad)
		}
	}
	lines, bad := parseFeedLimit([]byte("198.51.100.7 # note\n  2001:db8:7::/48\tsecond word\n"), 10)
	if len(lines) != 2 || lines[0] != "198.51.100.7" || lines[1] != "2001:db8:7::/48" || bad != 0 {
		t.Errorf("honest lines: %q, %d bad", lines, bad)
	}
	at := "203.0.113.9 " + string(bytes.Repeat([]byte("x"), feedLineMax-len("203.0.113.9 ")))
	if lines, bad := parseFeedLimit([]byte(at+"\n"+at+"x\n"), 10); len(lines) != 1 || lines[0] != "203.0.113.9" || bad != 1 {
		t.Errorf("at the bound and one past: %q, %d bad", lines, bad)
	}
}
