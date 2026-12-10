//go:build hwcpu

package platform

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/system"
)

// /system/cpu against the machine's real /sys. Built only with -tags hwcpu, and run by hand on the
// reference box and on a virtual machine (T-CPU-4). The expected values are read straight from the kernel's files by
// this test, not from the code under test. IPv6 does not apply: nothing here touches the network.
//
// It changes the running clock policy and puts back what it found, on every core, however it ends.

const realCPU = "/sys/devices/system/cpu"

func hwGet(t *testing.T, n int, file string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(realCPU, "cpu"+strconv.Itoa(n), "cpufreq", file))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func hwSnapshot(t *testing.T, cores int) map[string]string {
	t.Helper()
	out := map[string]string{}
	for n := 0; n < cores; n++ {
		for _, f := range []string{"scaling_governor", "scaling_min_freq", "scaling_max_freq", "energy_performance_preference"} {
			if b, err := os.ReadFile(filepath.Join(realCPU, "cpu"+strconv.Itoa(n), "cpufreq", f)); err == nil {
				out[strconv.Itoa(n)+"/"+f] = strings.TrimSpace(string(b))
			}
		}
	}
	return out
}

// hwVM is a machine with no cpufreq: the virtual machine case.
func hwVM(t *testing.T, s *Subsystem) {
	ctx := context.Background()
	e := cpuConfig(t, map[string]string{"governor": "performance", "min-frequency": "800MHz"})
	st, err := s.Status(ctx, e.Rows(system.CPUPath)[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("status: supported=%v driver=%q turbo=%v idle=%v/%v", st["supported"], st["driver"], st["turbo"], st["idle-driver"], st["idle-governor"])
	if sup, _ := st["supported"].(string); !strings.HasPrefix(sup, "CPU frequency control is not available") {
		t.Errorf("supported = %q on a machine with no cpufreq", sup)
	}
	w := s.CommitWarnings(e.Config)
	t.Logf("warnings: %v", w)
	if len(w) != 2 || w[0].Code != "W-CPU-1" {
		t.Errorf("warnings %v, want two W-CPU-1", w)
	}
	if ops, err := pass(t, s, e); err != nil || len(ops) != 0 {
		t.Errorf("a pass on a machine with no cpufreq: ops %v err %v", ops, err)
	}
	if n, _ := filepath.Glob(filepath.Join(realCPU, "cpu*", "cpufreq")); len(n) != 0 {
		t.Errorf("cpufreq appeared: %v", n)
	}
	idle, _ := os.ReadFile(filepath.Join(realCPU, "cpuidle", "current_driver"))
	if st["idle-driver"] != strings.TrimSpace(string(idle)) {
		t.Errorf("idle-driver %v, the kernel says %q", st["idle-driver"], idle)
	}
}

func TestHWCPU(t *testing.T) {
	ctx := context.Background()
	s := New(Options{WriteFile: func(path string, data []byte) error {
		err := os.WriteFile(path, data, 0o644)
		got, _ := os.ReadFile(path)
		t.Logf("WRITE %s <- %q err=%v; reads back %q", strings.TrimPrefix(path, realCPU+"/"), strings.TrimSpace(string(data)), err, strings.TrimSpace(string(got)))
		return err
	}})
	if _, err := os.Stat(filepath.Join(realCPU, "cpu0", "cpufreq")); err != nil {
		hwVM(t, s)
		return
	}

	cores, _ := filepath.Glob(filepath.Join(realCPU, "cpu[0-9]*", "cpufreq"))
	nc := len(cores)
	orig := hwSnapshot(t, nc)
	hwMin, _ := strconv.ParseInt(hwGet(t, 0, "cpuinfo_min_freq"), 10, 64)
	hwMax, _ := strconv.ParseInt(hwGet(t, 0, "cpuinfo_max_freq"), 10, 64)
	t.Logf("%d cores, driver %s, %d to %d kHz, original %v", nc, hwGet(t, 0, "scaling_driver"), hwMin, hwMax, orig)
	t.Cleanup(func() {
		put := func(n int, f, v string) {
			if err := os.WriteFile(filepath.Join(realCPU, "cpu"+strconv.Itoa(n), "cpufreq", f), []byte(v), 0o644); err != nil {
				t.Logf("restore: cpu%d %s=%s: %v", n, f, v, err)
			}
		}
		for n := 0; n < nc; n++ {
			i := strconv.Itoa(n)
			put(n, "scaling_governor", orig[i+"/scaling_governor"])
			put(n, "scaling_min_freq", strconv.FormatInt(hwMin, 10))
			put(n, "scaling_max_freq", orig[i+"/scaling_max_freq"])
			put(n, "scaling_min_freq", orig[i+"/scaling_min_freq"])
			if v, ok := orig[i+"/energy_performance_preference"]; ok {
				put(n, "energy_performance_preference", v)
			}
		}
		for i := 0; i < 500; i++ { // the kernel shows a write a few ms late (CPUFREQ-1)
			if now := hwSnapshot(t, nc); len(now) == len(orig) && equalFiles(now, orig) {
				break
			}
			time.Sleep(time.Millisecond)
		}
		now := hwSnapshot(t, nc)
		for k, v := range orig {
			if now[k] != v {
				t.Errorf("restore: %s is %s, was %s", k, now[k], v)
			}
		}
	})

	all := func(file, want, what string) {
		t.Helper()
		for n := 0; n < nc; n++ {
			if got := hwGet(t, n, file); got != want {
				t.Errorf("%s: cpu%d %s holds %s, want %s", what, n, file, got, want)
			}
		}
	}
	mhz := func(khz int64) string { return strconv.FormatInt(khz/1000, 10) + "MHz" }

	// 1. The positive control: a valid policy applies to every core and the kernel holds it.
	pin := map[string]string{"governor": "performance", "min-frequency": mhz(hwMax), "max-frequency": mhz(hwMax), "energy-preference": "performance"}
	if _, err := pass(t, s, cpuConfig(t, pin)); err != nil {
		t.Fatalf("valid policy refused: %v", err)
	}
	all("scaling_governor", "performance", "valid policy")
	all("scaling_min_freq", strconv.FormatInt(hwMax, 10), "valid policy")
	all("scaling_max_freq", strconv.FormatInt(hwMax, 10), "valid policy")
	all("energy_performance_preference", "performance", "valid policy")

	// scaling_cur_freq is an average over the time a core runs, so an idle core can read low whatever the
	// limits are (measured on the box: 654 MHz on a core pinned at 2400 MHz). To see the pin, keep every core busy.
	stop := make(chan struct{})
	for i := 0; i < nc*2; i++ {
		go func() {
			x := 0
			for {
				select {
				case <-stop:
					return
				default:
					for k := 0; k < 1e6; k++ {
						x += k
					}
				}
			}
		}()
	}
	time.Sleep(time.Second)
	for n := 0; n < nc; n++ {
		cur, _ := strconv.ParseInt(hwGet(t, n, "scaling_cur_freq"), 10, 64)
		t.Logf("cpu%d busy, now %d kHz", n, cur)
		if cur < hwMax*95/100 {
			t.Errorf("cpu%d runs at %d kHz with the policy pinned at %d", n, cur, hwMax)
		}
	}
	close(stop)

	e := cpuConfig(t, pin)
	d, _ := s.Desired(e)
	if drift, al := s.Verify(ctx, d), s.Alerts(ctx, d); len(drift) != 0 || len(al) != 0 {
		t.Errorf("drift %v or alarm %v after a good write", drift, al)
	}
	st, _ := s.Status(ctx, e.Rows(system.CPUPath)[0])
	t.Logf("status: %v", st)
	if st["governor"] != "performance" || st["supported"] != "yes" {
		t.Errorf("status governor %v supported %v", st["governor"], st["supported"])
	}

	// 2. Refusals write nothing: put a known range in place, snapshot, refuse, compare. A governor change
	// resets the energy preference on this driver (CPUFREQ-1), so it is part of the snapshot.
	if _, err := pass(t, s, cpuConfig(t, map[string]string{"governor": "powersave", "min-frequency": "800MHz", "max-frequency": "1.2GHz"})); err != nil {
		t.Fatalf("range refused: %v", err)
	}
	before := hwSnapshot(t, nc)
	for n := 0; n < nc; n++ {
		if before[strconv.Itoa(n)+"/scaling_min_freq"] != "800000" || before[strconv.Itoa(n)+"/scaling_max_freq"] != "1200000" {
			t.Errorf("cpu%d does not hold 800000..1200000 after the pass returned: %v", n, before)
		}
	}
	for _, c := range []struct {
		name, code string
		fields     map[string]string
	}{
		{"min above the hardware's maximum", "E-CPU-3", map[string]string{"min-frequency": "3GHz"}},
		{"a governor the driver does not offer", "E-CPU-1", map[string]string{"governor": "ondemand"}},
		{"min above the max the kernel holds", "E-CPU-2", map[string]string{"min-frequency": "2GHz"}},
	} {
		d, _ := s.Desired(cpuConfig(t, c.fields))
		a, _ := s.Actual(ctx)
		err := s.Check(ctx, s.Plan(d, a))
		if err == nil || problemOf(t, err).Code != c.code {
			t.Errorf("%s: %v, want %s", c.name, err, c.code)
		} else {
			t.Logf("%s: %s", c.name, err)
		}
		if now := hwSnapshot(t, nc); !equalFiles(before, now) {
			t.Errorf("%s: the kernel's files changed: %v -> %v", c.name, before, now)
		}
	}
	// An empty config writes nothing.
	if _, err := pass(t, s, cpuConfig(t, nil)); err != nil {
		t.Fatal(err)
	}
	if now := hwSnapshot(t, nc); !equalFiles(before, now) {
		t.Errorf("an empty config wrote: %v -> %v", before, now)
	}

	// 3. A value changed behind the daemon's back is reported with the kernel's number.
	cfg := cpuConfig(t, map[string]string{"min-frequency": "800MHz", "max-frequency": "1.2GHz"})
	if _, err := pass(t, s, cfg); err != nil {
		t.Fatal(err)
	}
	d, _ = s.Desired(cfg)
	if al := s.Alerts(ctx, d); len(al) != 0 {
		t.Errorf("alarm before the change: %v", al)
	}
	os.WriteFile(filepath.Join(realCPU, "cpu2", "cpufreq", "scaling_max_freq"), []byte("1500000"), 0o644)
	al := s.Alerts(ctx, d)
	t.Logf("alerts: %v", al)
	if len(al) != 1 || al[0].Kind != "cpu-mismatch" || !strings.Contains(al[0].Detail, "cpu2 max-frequency: config 1.2GHz, kernel holds 1.5GHz") {
		t.Errorf("alerts %v", al)
	}
	// 4. The next pass puts it right again and the alarm clears.
	if _, err := pass(t, s, cfg); err != nil {
		t.Fatal(err)
	}
	if hwGet(t, 2, "scaling_max_freq") != "1200000" || len(s.Alerts(ctx, d)) != 0 {
		t.Errorf("not put right: cpu2 max %s, alerts %v", hwGet(t, 2, "scaling_max_freq"), s.Alerts(ctx, d))
	}
}
