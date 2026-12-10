//go:build linux

package platform

import (
	"context"
	"os"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The real kernel's counters (A-4723): a burner pinned to one processor moves that processor and the total,
// and an idle box does not. Nothing here depends on the address family. It needs a box with at least 2
// processors that is otherwise quiet, so it runs only with FLINTWALL_CPUUSAGE_REAL=1 (the lab sets it).
func TestCPUUsageRealKernel(t *testing.T) {
	if os.Getenv("FLINTWALL_CPUUSAGE_REAL") != "1" {
		t.Skip("runs on a quiet lab VM with FLINTWALL_CPUUSAGE_REAL=1")
	}
	s := New(Options{Sys: t.TempDir()})
	cores := func() ([]float64, float64) {
		st := s.resource(context.Background())
		raw, _ := st["cpu-core-usage"].([]any)
		out := make([]float64, len(raw))
		for i, v := range raw {
			out[i] = v.(float64)
		}
		tot, _ := st["cpu-usage"].(float64)
		return out, tot
	}
	n := runtime.NumCPU()
	if n < 2 {
		t.Skip("needs 2 processors")
	}
	cores() // the first read covers the time since boot: the next one starts here
	time.Sleep(3100 * time.Millisecond)
	idle, idleTot := cores()
	t.Logf("idle: total %.1f, cores %v", idleTot, idle)
	if idleTot > 10 {
		t.Fatalf("the VM is not quiet (total %.1f %%): the burner's numbers would mean nothing", idleTot)
	}
	// Burn on processor 1 for 3.1 s.
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		var set unix.CPUSet
		set.Set(1)
		if err := unix.SchedSetaffinity(0, &set); err != nil {
			t.Errorf("pin: %v", err)
		}
		end := time.Now().Add(3100 * time.Millisecond)
		x := 0
		for time.Now().Before(end) {
			x++
		}
		_ = x
		close(done)
	}()
	<-done
	burn, burnTot := cores()
	t.Logf("burn on 1: total %.1f, cores %v", burnTot, burn)
	if burn[1] < 80 {
		t.Errorf("the pinned core reads %.1f %%, want about 100", burn[1])
	}
	if burn[0] > 30 {
		t.Errorf("an unpinned core reads %.1f %%", burn[0])
	}
	want := 100 / float64(n)
	if burnTot < want*0.7 || burnTot > want*1.4 {
		t.Errorf("the total reads %.1f %%, want about %.1f (one of %d)", burnTot, want, n)
	}
	// Control: after the burner, idle again.
	time.Sleep(3100 * time.Millisecond)
	_, after := cores()
	if after > 10 {
		t.Errorf("after the burner the total is still %.1f %%", after)
	}
}
