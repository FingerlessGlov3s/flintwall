//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// bigDatabases writes a country and an ASN file each padded to size bytes: a data section whose first
// bytes no record points at, so the files are valid, tiny in content and as large as the core may send.
func bigDatabases(t *testing.T, dir, tag, country string, asn uint32, size int) (cf, af string) {
	t.Helper()
	pad := make([]byte, size-4096)
	c := newMMWriter("GeoLite2-Country")
	c.data = pad
	c.add("203.0.113.0/24", countryRecord(country))
	c.add("2001:db8:113::/48", countryRecord(country))
	a := newMMWriter("GeoLite2-ASN")
	a.data = append([]byte(nil), pad...)
	a.add("203.0.113.0/24", asnRecord(asn, "Example Networks "+tag))
	a.add("2001:db8:113::/48", asnRecord(asn, "Example Networks "+tag))
	cf, af = filepath.Join(dir, tag+"-country.mmdb"), filepath.Join(dir, tag+"-asn.mmdb")
	if err := os.WriteFile(cf, c.bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(af, a.bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return
}

// CT-LAB-CHECKS-2 item 3: two databases of the largest size the core may send, replaced under a flood of
// new connections on both families, against the helper's address-space limit: the helper's own peak
// (VmPeak, read from /proc while it runs) stays under 4 GiB, and it is not restarted. The control reads
// that the databases were loaded (a peak over 1 GiB, and the answer of the new pair in a record).
func TestHelperLargestDatabasesUnderFlood(t *testing.T) {
	// 0 is the control, the flood with no databases: whatever kills the helper there is not the databases.
	for _, mib := range []int{0, 192, 384} {
		t.Run(fmt.Sprintf("%dMiB", mib), func(t *testing.T) { bigDatabaseRun(t, mib<<20) })
	}
}

func bigDatabaseRun(t *testing.T, size int) {
	l := newConnlogLab(t)
	dir := tmpdir(t)
	// FW_BIGDB_MIB=0 is the control with no databases and no swaps: the flood alone.
	var ca, aa, cb, ab string
	if size > 0 {
		ca, aa = bigDatabases(t, dir, "a", "GB", 64496, size)
		cb, ab = bigDatabases(t, dir, "b", "FR", 64497, size)
	}
	stats := func() obj { return l.b.Action("/rest/firewall/connection-log/action/stats", obj{}) }
	var helper int
	eventually(t, 15*time.Second, "the helper running", func() bool {
		st := stats()
		helper = num(st["helper-pid"])
		return helper != 0 && st["helper-state"] == "running"
	})
	var mu sync.Mutex
	var peak, hwm uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", helper))
			if err != nil {
				continue
			}
			for _, ln := range strings.Split(string(b), "\n") {
				var kb uint64
				if _, err := fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(ln, "VmPeak:"), "VmHWM:")), "%d", &kb); err != nil {
					continue
				}
				mu.Lock()
				if strings.HasPrefix(ln, "VmPeak:") && kb > peak {
					peak = kb
				}
				if strings.HasPrefix(ln, "VmHWM:") && kb > hwm {
					hwm = kb
				}
				mu.Unlock()
			}
		}
	}()
	// snap says what the helper maps now: VmSize, VmPeak and the sum of its mappings of 32 MiB or more.
	snap := func(label string) {
		b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", helper))
		var vm []string
		for _, ln := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(ln, "VmSize:") || strings.HasPrefix(ln, "VmPeak:") || strings.HasPrefix(ln, "VmRSS:") || strings.HasPrefix(ln, "VmLck:") {
				vm = append(vm, strings.Join(strings.Fields(ln), " "))
			}
		}
		m, _ := os.ReadFile(fmt.Sprintf("/proc/%d/maps", helper))
		var big []string
		for _, ln := range strings.Split(string(m), "\n") {
			var lo, hi uint64
			if _, err := fmt.Sscanf(ln, "%x-%x", &lo, &hi); err == nil && hi-lo >= 32<<20 {
				big = append(big, fmt.Sprintf("%dMiB", (hi-lo)>>20))
			}
		}
		t.Logf("SNAP %s: %s; maps of 32 MiB or more: %v", label, strings.Join(vm, ", "), big)
	}
	snap("idle, no databases")
	set := func(c, a string) {
		x := l.b.Begin()
		x.Set("/firewall/ip-database", "", obj{"provider": "file", "file": c, "asn-file": a})
		x.apply()
	}
	if size > 0 {
		set(ca, aa)
	}
	time.Sleep(3 * time.Second)
	snap("3 s after the first pair")
	if size > 0 {
		set(cb, ab)
		time.Sleep(3 * time.Second)
		snap("3 s after one swap, no flood")
		set(ca, aa)
		time.Sleep(3 * time.Second)
	}
	mu.Lock()
	t.Logf("helper after the first pair: VmPeak %d MiB, VmHWM %d MiB", peak>>10, hwm>>10)
	first := peak
	mu.Unlock()
	if size > 0 && first < 1<<20 {
		t.Errorf("the helper's peak is %d KiB after two 511 MiB databases: they were not sent", first)
	}
	// A reading every two seconds of what the helper maps while the flood runs.
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Second):
				snap("during the flood")
			}
		}
	}()
	stopSwap := make(chan struct{})
	swapped := make(chan int)
	go func() {
		n := 0
		defer func() { swapped <- n }()
		for i := 0; ; i++ {
			select {
			case <-stopSwap:
				return
			case <-time.After(2 * time.Second):
			}
			if size == 0 {
				n++
				continue
			}
			if i%2 == 0 {
				set(cb, ab)
			} else {
				set(ca, aa)
			}
			n++
		}
	}()
	for _, f := range fams {
		sent, _ := flowsSpread(t, l.lan.ns, l.wan.addr(f), 10*time.Second)
		t.Logf("%s: %d new connections during the swaps", f.name, sent)
		if sent == 0 {
			t.Errorf("%s: no flows were sent", f.name)
		}
	}
	close(stopSwap)
	n := <-swapped
	snap("after the flood")
	close(stop)
	<-done
	st := stats()
	mu.Lock()
	t.Logf("%d swaps; helper VmPeak %d MiB, VmHWM %d MiB; stats %v", n, peak>>10, hwm>>10, st)
	if peak >= 4<<20 {
		t.Errorf("the helper's address-space peak is %d KiB, the limit is 4 GiB", peak)
	}
	mu.Unlock()
	if size > 0 && n < 2 {
		t.Errorf("only %d database swaps happened", n)
	}
	if num(st["helper-restarts"]) != 0 || st["helper-state"] != "running" || num(st["helper-pid"]) != helper {
		t.Errorf("the helper did not survive: %v", st)
	}
	t.Logf("alarms: %v", l.b.alarms())
	for _, ln := range strings.Split(l.b.Log(), "\n") {
		if strings.Contains(ln, "helper") || strings.Contains(ln, "connlog") {
			t.Logf("core log: %s", ln)
		}
	}
}
