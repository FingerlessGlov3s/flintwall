package platform

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/statuscheck"
	"flintwall.org/flintwall/internal/schema/system"
)

// statText makes a /proc/stat with the whole-box line and one line per processor, each given as
// {user, nice, system, idle, iowait, irq, softirq, steal}.
func statText(total [8]uint64, cores ...[8]uint64) string {
	line := func(n string, v [8]uint64) string {
		return fmt.Sprintf("%s %d %d %d %d %d %d %d %d 0 0\n", n, v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7])
	}
	s := line("cpu ", total)
	for i, c := range cores {
		s += line(fmt.Sprintf("cpu%d", i), c)
	}
	return s + "intr 0\n"
}

func writeStat(t *testing.T, proc, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(proc, "stat"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// usageSub is a subsystem whose clock the test moves.
func usageSub(t *testing.T) (*Subsystem, string, *time.Time) {
	proc := fakeProc(t)
	now := time.Unix(1_000_000, 0)
	s := New(Options{Proc: proc, Sys: t.TempDir()})
	s.now = func() time.Time { return now }
	return s, proc, &now
}

func TestCPUUsageExact(t *testing.T) {
	s, proc, now := usageSub(t)
	// Baseline: core 0 and core 1 have each had 1000 ticks, all idle.
	writeStat(t, proc, statText([8]uint64{0, 0, 0, 2000}, [8]uint64{0, 0, 0, 1000}, [8]uint64{0, 0, 0, 1000}))
	s.resource(context.Background())
	*now = now.Add(5 * time.Second)
	// Over the next 500 ticks per core: core 0 spends 125 busy (user 100, system 25) and 375 idle; core 1
	// is 500 idle, 0 busy, but 50 of those are iowait, which is not busy. Whole box: 125 busy of 1000 = 12.5.
	writeStat(t, proc, statText([8]uint64{100, 0, 25, 2825, 50},
		[8]uint64{100, 0, 25, 1000 + 375}, [8]uint64{0, 0, 0, 1000 + 450, 50}))
	st := s.resource(context.Background())
	if st["cpu-usage"] != 12.5 {
		t.Errorf("cpu-usage %v, want 12.5", st["cpu-usage"])
	}
	cores := st["cpu-core-usage"].([]any)
	if len(cores) != 2 || cores[0] != 25.0 || cores[1] != 0.0 {
		t.Errorf("cores %v, want [25 0]", cores)
	}
	if seen := statuscheck.Check(t, &system.Resource, st); len(seen) < 10 {
		t.Errorf("only %v were checked", seen)
	}
	// Control: fully busy reads 100, and steal counts as busy time the guest lost, not idle.
	*now = now.Add(2 * time.Second)
	writeStat(t, proc, statText([8]uint64{200, 0, 25, 3025, 50, 0, 0, 100}, [8]uint64{200, 0, 25, 1375, 0, 0, 0, 100}, [8]uint64{0, 0, 0, 1650, 50}))
	st = s.resource(context.Background())
	if got := st["cpu-core-usage"].([]any); got[0] != 100.0 || got[1] != 0.0 {
		t.Errorf("busy core %v, want [100 0]", got)
	}
	if st["cpu-usage"] != 50.0 {
		t.Errorf("total %v, want 50", st["cpu-usage"])
	}
}

func TestCPUUsageIdleIsNearZero(t *testing.T) {
	s, proc, now := usageSub(t)
	writeStat(t, proc, statText([8]uint64{10, 0, 10, 2000}, [8]uint64{5, 0, 5, 1000}, [8]uint64{5, 0, 5, 1000}))
	s.resource(context.Background())
	*now = now.Add(10 * time.Second)
	writeStat(t, proc, statText([8]uint64{10, 0, 10, 2000 + 1000}, [8]uint64{5, 0, 5, 1500}, [8]uint64{5, 0, 5, 1500}))
	st := s.resource(context.Background())
	if st["cpu-usage"] != 0.0 {
		t.Errorf("idle gives %v, want 0", st["cpu-usage"])
	}
}

func TestCPUUsageBackwardsCounter(t *testing.T) {
	s, proc, now := usageSub(t)
	writeStat(t, proc, statText([8]uint64{5000, 0, 5000, 90000}, [8]uint64{2500, 0, 2500, 45000}, [8]uint64{2500, 0, 2500, 45000}))
	s.resource(context.Background())
	*now = now.Add(5 * time.Second)
	// A reboot between reads: every counter is smaller, and a third processor has appeared.
	writeStat(t, proc, statText([8]uint64{30, 0, 10, 160}, [8]uint64{15, 0, 5, 80}, [8]uint64{15, 0, 5, 80}, [8]uint64{0, 0, 0, 0}))
	st := s.resource(context.Background())
	check := func(name string, v float64) {
		if v < 0 || v > 100 {
			t.Errorf("%s is %v, outside 0 to 100", name, v)
		}
	}
	check("total", st["cpu-usage"].(float64))
	for i, c := range st["cpu-core-usage"].([]any) {
		check(fmt.Sprint("core", i), c.(float64))
	}
	if st["cpu-usage"] != 20.0 {
		t.Errorf("after a reset the figure is the share since then: %v, want 20", st["cpu-usage"])
	}
	if n := len(st["cpu-core-usage"].([]any)); n != 3 {
		t.Errorf("%d cores, want 3", n)
	}
}

func TestCPUUsageMinimumInterval(t *testing.T) {
	s, proc, now := usageSub(t)
	writeStat(t, proc, statText([8]uint64{0, 0, 0, 1000}, [8]uint64{0, 0, 0, 1000}))
	s.resource(context.Background())
	*now = now.Add(2 * time.Second)
	writeStat(t, proc, statText([8]uint64{100, 0, 0, 1100}, [8]uint64{100, 0, 0, 1100}))
	first := s.resource(context.Background())
	if first["cpu-usage"] != 50.0 {
		t.Fatalf("first %v, want 50", first["cpu-usage"])
	}
	// Half a second later the counters say 100 % busy, but the read is too soon: the cached figure stands.
	*now = now.Add(500 * time.Millisecond)
	writeStat(t, proc, statText([8]uint64{200, 0, 0, 1100}, [8]uint64{200, 0, 0, 1100}))
	again := s.resource(context.Background())
	if again["cpu-usage"] != 50.0 {
		t.Errorf("a read within the minimum interval gave %v, want the cached 50", again["cpu-usage"])
	}
	// Control: once the interval has passed, the new counters are used, over the span since the last sample.
	*now = now.Add(600 * time.Millisecond)
	later := s.resource(context.Background())
	if later["cpu-usage"] != 100.0 {
		t.Errorf("after the interval %v, want 100", later["cpu-usage"])
	}
}

func TestCPUUsageFirstReadAndMissingStat(t *testing.T) {
	s, proc, _ := usageSub(t)
	writeStat(t, proc, statText([8]uint64{300, 0, 100, 600}, [8]uint64{300, 0, 100, 600}))
	if st := s.resource(context.Background()); st["cpu-usage"] != 40.0 {
		t.Errorf("first read covers since boot: %v, want 40", st["cpu-usage"])
	}
	// Nothing readable: the field is left out, not made up as 0.
	s2, proc2, _ := usageSub(t)
	writeStat(t, proc2, "garbage\n")
	st := s2.resource(context.Background())
	if _, ok := st["cpu-usage"]; ok {
		t.Errorf("unreadable /proc/stat still gave %v", st["cpu-usage"])
	}
}

// One counter alone can go backwards (the idle one) while the sum still rises: the busy share would pass
// 100 %, and is held there.
func TestCPUUsageNeverPasses100(t *testing.T) {
	s, proc, now := usageSub(t)
	writeStat(t, proc, statText([8]uint64{0, 0, 0, 1000}, [8]uint64{0, 0, 0, 1000}))
	s.resource(context.Background())
	*now = now.Add(5 * time.Second)
	writeStat(t, proc, statText([8]uint64{2000, 0, 0, 100}, [8]uint64{2000, 0, 0, 100}))
	st := s.resource(context.Background())
	if st["cpu-usage"] != 100.0 {
		t.Errorf("got %v, want 100", st["cpu-usage"])
	}
}
