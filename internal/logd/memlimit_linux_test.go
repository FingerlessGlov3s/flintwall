//go:build linux

package logd_test

import (
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/system"
)

// Status says how long the worker has run, by its own clock, and the memory limit it runs under: the
// default is the schema's own figure for the box (system.WorkerMemoryLimit, which W-LOG-7 compares
// with), not a copy of its formula here, and -worker-memory changes it. The controls: the
// uptime grows, and the two limits differ.
func TestP6StatusUptimeAndMemoryLimit(t *testing.T) {
	_, sock, _, _ := confinedLogd(t)
	st := status(t, sock)
	total := system.BoxMemory()
	if total == 0 {
		t.Fatal("the box's memory can't be read")
	}
	if want := system.WorkerMemoryLimit(total); st.WorkerMemoryLimit != want {
		t.Errorf("the default limit is %d, the schema's figure %d", st.WorkerMemoryLimit, want)
	}
	time.Sleep(300 * time.Millisecond)
	if st2 := status(t, sock); st2.UptimeMS < st.UptimeMS+250 || st2.UptimeMS > 60_000 {
		t.Errorf("uptime %d then %d", st.UptimeMS, st2.UptimeMS)
	}
	_, sock2, _, _ := confinedLogd(t, "-worker-memory=1610612736")
	if got := status(t, sock2).WorkerMemoryLimit; got != 1610612736 {
		t.Errorf("with -worker-memory: %d", got)
	}
}
