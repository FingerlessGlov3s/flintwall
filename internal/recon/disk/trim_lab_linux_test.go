//go:build linux

package disk

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestTrimScheduleRunsARealZpoolTrim runs the schedule against a real zpool, on a pool made of a sparse file.
// It needs ZFS and root, so it runs only in the lab (FW_LAB_ZFS=1). The wall clock is the test's, so a slot
// is reached without waiting for it; the trim itself is the kernel's.
func TestTrimScheduleRunsARealZpoolTrim(t *testing.T) {
	if os.Getenv("FW_LAB_ZFS") != "1" {
		t.Skip("lab only: set FW_LAB_ZFS=1 on a box with ZFS")
	}
	t.Setenv("TZ", "UTC")
	dir := t.TempDir()
	img := filepath.Join(dir, "pool.img")
	f, err := os.Create(img)
	if err != nil {
		t.Fatal(err)
	}
	f.Truncate(512 << 20)
	f.Close()
	const pool = "fwtrimlab"
	run := func(args ...string) string {
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
		return string(out)
	}
	run("zpool", "create", "-f", pool, img)
	t.Cleanup(func() { exec.Command("zpool", "destroy", "-f", pool).Run() })
	// Data written and deleted, so there is something to trim.
	run("dd", "if=/dev/urandom", "of=/"+pool+"/junk", "bs=1M", "count=150")
	run("sync")
	os.Remove("/" + pool + "/junk")
	run("sync")

	now := time.Date(2026, 11, 26, 3, 55, 0, 0, time.UTC)
	d := New(Options{Dir: dir, Zpool: "zpool", Now: func() time.Time { return now }})
	p := NewPool(d, PoolOptions{Pool: pool, Zfs: "zfs"})
	p.set, p.applied = PoolSettings{Scrub: "none", Trim: "daily 04:00"}, true
	ctx := context.Background()
	det := func() PoolDetail {
		x, err := p.detail(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	p.Tick(ctx) // the first look only notes the time
	if got := LastTrim(det().Devices, "", time.Time{}, time.Time{}); got != "" {
		t.Fatalf("a trim before the slot: %q", got)
	}
	now = time.Date(2026, 11, 26, 4, 1, 0, 0, time.UTC)
	p.Tick(ctx)
	var last string
	for i := 0; i < 60; i++ {
		last = LastTrim(det().Devices, "", time.Time{}, time.Time{})
		if strings.HasPrefix(last, "complete ") {
			break
		}
		time.Sleep(time.Second)
	}
	t.Logf("last-trim: %s", last)
	t.Logf("zpool status -t:\n%s", run("zpool", "status", "-t", pool))
	if !strings.HasPrefix(last, "complete ") || strings.Contains(last, " 0 bytes trimmed") {
		t.Fatalf("the scheduled trim did not complete with bytes trimmed: %q", last)
	}
	if v := TrimVerdict(det().Devices); v != "run" {
		t.Errorf("verdict after a finished trim: %s", v)
	}
	// A slot while a trim runs (rate limited so it is still going) leaves it alone and raises nothing.
	run("zpool", "trim", "-r", "1M", pool)
	if v := TrimVerdict(det().Devices); v != "running" {
		t.Fatalf("a rate limited trim reads as %q, want running (zpool says: %s)", v, run("zpool", "status", "-t", pool))
	}
	now = time.Date(2026, 11, 27, 4, 1, 0, 0, time.UTC)
	before := strings.Count(run("zpool", "history", pool), "zpool trim")
	p.Tick(ctx)
	after := strings.Count(run("zpool", "history", pool), "zpool trim")
	if after != before {
		t.Errorf("a slot started a trim over one that runs: %d to %d", before, after)
	}
	for _, a := range p.Alerts(ctx, p.set) {
		if a.Kind == "disk-trim-failed:"+pool {
			t.Errorf("a running trim raised %s", a.Detail)
		}
	}
	run("zpool", "trim", "-s", pool)
}
