package run

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/addon/sandbox"
)

// A kernel without the io cost controller has no io.weight, and Linux refuses to create it (the lab
// VM's 6.18: "permission denied"). The start goes on, with the weight in io.bfq.weight and a
// warning. The control: a cgroup with io.weight gets it there with no warning. A mandatory file
// that can't be written still refuses the start.
func TestCgroupIOWeightWhereTheKernelHasIt(t *testing.T) {
	mk := func(files ...string) string {
		d := t.TempDir()
		for _, f := range files {
			if err := os.WriteFile(filepath.Join(d, f), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	read := func(d, f string) string { b, _ := os.ReadFile(filepath.Join(d, f)); return string(b) }

	bfq := mk("io.bfq.weight", "io.max")
	warn, err := writeCgroup(bfq, sandbox.Limits{IOWeight: 50})
	if err != nil || !strings.Contains(warn, "io.bfq.weight") || read(bfq, "io.bfq.weight") != "default 50" {
		t.Errorf("bfq only: err %v, warning %q, io.bfq.weight %q", err, warn, read(bfq, "io.bfq.weight"))
	}
	if _, err := os.Stat(filepath.Join(bfq, "io.weight")); err == nil {
		t.Error("io.weight was written where the kernel has none")
	}
	if read(bfq, "memory.max") == "" || read(bfq, "pids.max") != "64" {
		t.Error("the mandatory limits weren't written")
	}

	cost := mk("io.weight", "io.bfq.weight")
	warn, err = writeCgroup(cost, sandbox.Limits{IOWeight: 50})
	if err != nil || warn != "" || read(cost, "io.weight") != "default 50" || read(cost, "io.bfq.weight") != "" {
		t.Errorf("with io.weight: err %v, warning %q", err, warn)
	}

	none := mk()
	if warn, err = writeCgroup(none, sandbox.Limits{}); err != nil || !strings.Contains(warn, "isn't enforced") {
		t.Errorf("no io weight file: err %v, warning %q", err, warn)
	}

	bad := mk()
	if err := os.Mkdir(filepath.Join(bad, "pids.max"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := writeCgroup(bad, sandbox.Limits{}); err == nil || !strings.Contains(err.Error(), "pids.max") {
		t.Errorf("a mandatory file that can't be written: %v", err)
	}
}

// Processes an earlier run of the core left in the cgroup are killed through cgroup.kill before a
// start, and a start is refused if they don't go. The control: an empty cgroup is left alone.
func TestLeftoversAreKilledBeforeAStart(t *testing.T) {
	empty := t.TempDir()
	os.WriteFile(filepath.Join(empty, "cgroup.procs"), nil, 0o644)
	if n, err := clearCgroup(empty, time.Second); n != 0 || err != nil {
		t.Fatalf("an empty cgroup: %d %v", n, err)
	}
	if _, err := os.Stat(filepath.Join(empty, "cgroup.kill")); err == nil {
		t.Fatal("an empty cgroup was killed")
	}
	left := t.TempDir()
	os.WriteFile(filepath.Join(left, "cgroup.procs"), []byte("7910 7919"), 0o644)
	go func() {
		// The kernel empties cgroup.procs once the kill lands.
		for {
			if b, _ := os.ReadFile(filepath.Join(left, "cgroup.kill")); string(b) == "1" {
				os.WriteFile(filepath.Join(left, "cgroup.procs"), nil, 0o644)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	if n, err := clearCgroup(left, 2*time.Second); n != 2 || err != nil {
		t.Fatalf("leftovers: %d %v", n, err)
	}
	stuck := t.TempDir()
	os.WriteFile(filepath.Join(stuck, "cgroup.procs"), []byte("42"), 0o644)
	if _, err := clearCgroup(stuck, 200*time.Millisecond); err == nil || !strings.Contains(err.Error(), "42") {
		t.Fatalf("leftovers that don't go: %v", err)
	}
}
