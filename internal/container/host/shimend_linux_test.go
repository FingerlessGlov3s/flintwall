//go:build linux

package host

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/container/spec"
)

// A shim that ended before its first record leaves a record of its end; one that wrote its
// exit is left as it wrote it; one that wrote its start and was killed gets the exit.
func TestRecordShimEnd(t *testing.T) {
	dir := t.TempDir()
	rec := filepath.Join(dir, "shim.json")
	recordShimEnd(rec, 77, errors.New("exit status 1"))
	r, ok := ReadShim(rec)
	if !ok || r.Exited.IsZero() || r.Exit.Code != -1 || r.Why == "" || r.ShimPID != 77 {
		t.Fatalf("a shim that never wrote: %+v %v", r, ok)
	}
	// Control: its own exit stays as it wrote it.
	t0 := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	WriteShim(rec, ShimRecord{ShimPID: 5, Started: t0, Exited: t0.Add(time.Second), Why: "own"})
	recordShimEnd(rec, 5, nil)
	if r, _ := ReadShim(rec); r.Why != "own" {
		t.Errorf("the shim's own record was overwritten: %+v", r)
	}
	// Started and then killed.
	WriteShim(rec, ShimRecord{ShimPID: 5, Started: t0})
	recordShimEnd(rec, 5, nil)
	if r, _ := ReadShim(rec); r.Exited.IsZero() || !r.Started.Equal(t0) {
		t.Errorf("a killed shim: %+v", r)
	}
}

// ReapShims writes the end of a shim whose process is gone, and leaves one that lives. A real child that
// is killed stands for the shim; a real sleeping child for the live one.
func TestReapShims(t *testing.T) {
	run := t.TempDir()
	h := &Linux{P: Paths{Run: run}}
	t0 := time.Now()
	start := func(id string) *exec.Cmd {
		cmd := exec.Command("/bin/sh", "-c", "sleep 30")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		os.MkdirAll(filepath.Join(run, id), 0o700)
		WriteShim(h.P.ShimFile(id), ShimRecord{ShimPID: cmd.Process.Pid, ShimStart: ProcStartTime("/proc", cmd.Process.Pid), Started: t0})
		return cmd
	}
	live, dead := start("live"), start("dead")
	t.Cleanup(func() { live.Process.Kill(); live.Wait() })
	dead.Process.Kill()
	dead.Wait()
	// A third whose pid is alive, as another process: the record names a start time it does not have.
	os.MkdirAll(filepath.Join(run, "reused"), 0o700)
	WriteShim(h.P.ShimFile("reused"), ShimRecord{ShimPID: live.Process.Pid, ShimStart: "1", Started: t0})
	h.ReapShims()
	for id, want := range map[string]bool{"live": false, "dead": true, "reused": true} {
		r, _ := ReadShim(h.P.ShimFile(id))
		if got := !r.Exited.IsZero(); got != want {
			t.Errorf("%s: exit recorded %v, want %v (pid %s)", id, got, want, strconv.Itoa(r.ShimPID))
		}
	}
	if _, ok := h.Running()["live"]; !ok {
		t.Error("the live shim is not listed as running")
	}
	if _, ok := h.Running()["dead"]; ok {
		t.Error("the dead shim is listed as running")
	}
}

// A shim that writes its exit and ends between the reaper's first read and its check of the
// process keeps its own exit: the reaper's -1 does not replace it. The control is a shim that ends
// without writing one.
func TestReapShimsKeepsAnExitWrittenJustBefore(t *testing.T) {
	run := t.TempDir()
	h := &Linux{P: Paths{Run: run}}
	t0 := time.Now()
	for _, id := range []string{"clean", "silent"} {
		os.MkdirAll(filepath.Join(run, id), 0o700)
		WriteShim(h.P.ShimFile(id), ShimRecord{ShimPID: 4242, ShimStart: "1", Started: t0})
	}
	h.reapShims(func(pid int) (string, error) {
		// The shim "clean" writes its exit as the check runs; "silent" does not.
		r, _ := ReadShim(h.P.ShimFile("clean"))
		r.Exited = time.Now()
		WriteShim(h.P.ShimFile("clean"), r)
		return "", nil
	})
	if r, _ := ReadShim(h.P.ShimFile("clean")); r.Exit.Code != 0 || r.Why != "" || r.Exited.IsZero() {
		t.Errorf("the shim's own exit was replaced: %+v", r)
	}
	if r, _ := ReadShim(h.P.ShimFile("silent")); r.Exit.Code != -1 || r.Exited.IsZero() {
		t.Errorf("control: a silent end was not written: %+v", r)
	}
}

// A killed stuck shim leaves no record for the reaper to complete as an exit (the next start
// would take it for its own). Controls: the shim is dead, and a record of another shim is left alone.
func TestKillShimLeavesNoRecordToReap(t *testing.T) {
	run := t.TempDir()
	h := &Linux{P: Paths{Run: run}}
	cmd := exec.Command("/bin/sh", "-c", "sleep 30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	c := spec.Container{ID: "c1"}
	os.MkdirAll(filepath.Join(run, "c1"), 0o700)
	WriteShim(h.P.ShimFile("c1"), ShimRecord{ShimPID: cmd.Process.Pid, ShimStart: ProcStartTime("/proc", cmd.Process.Pid), Started: time.Now()})
	if err := h.KillShim(c); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	if _, ok := ReadShim(h.P.ShimFile("c1")); ok {
		t.Error("the record of the killed shim is still there")
	}
	h.ReapShims()
	if _, ok := ReadShim(h.P.ShimFile("c1")); ok {
		t.Error("the reaper wrote an exit for the killed shim")
	}
	// Control: a record that names a shim whose process is gone and was not killed here is still completed.
	os.MkdirAll(filepath.Join(run, "c2"), 0o700)
	WriteShim(h.P.ShimFile("c2"), ShimRecord{ShimPID: cmd.Process.Pid, ShimStart: ProcStartTime("/proc", cmd.Process.Pid), Started: time.Now()})
	h.ReapShims()
	if r, ok := ReadShim(h.P.ShimFile("c2")); !ok || r.Exited.IsZero() {
		t.Errorf("control: a dead shim's record was not completed: %+v %v", r, ok)
	}
}
