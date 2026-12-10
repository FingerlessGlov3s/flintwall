//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// T-CT-18. A stop that gives up on a stuck shim kills it. A restart's start that follows must not then be ended by
// the exit the reaper wrote for the dead shim: the restarts count does not rise, the new run has its secret file,
// and it stays running. The shim is stopped by SIGSTOP, so its stop waits out the kill timeout and is "stuck".
// Control: the same change with a live shim restarts the container with the same count.
func TestContainerP8StuckShimRestartIsNotAnExit(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"t1": l.toolRow("t1", obj{"stop-timeout": "2s"})}, nil)
	id := ids["t1"]
	x := l.b.Begin()
	x.Add("/container/env", obj{"container": id, "name": "SEC_A", "secret": "net-test-secret-a-4Hf", "delivery": "file"})
	x.commitAcked()
	hasSecret := func() bool {
		out, err := l.exec(id, "/bin/sh", "-c", "ls /run/secrets")
		return err == nil && strings.Contains(out, "SEC_A") && fmt.Sprint(l.cstatus(id)["state"]) == "running"
	}
	eventually(t, 90*time.Second, "running with its secret file", hasSecret)
	restarts := func() string { return fmt.Sprint(l.cstatus(id)["restarts"]) }
	before := restarts()
	// A new run is a running state with another start time than the one the change was made over.
	var started string
	change := func(arg string) {
		started = fmt.Sprint(l.cstatus(id)["started-at"])
		x := l.b.Begin()
		x.Set("/container", id, obj{"args": []string{arg}})
		x.commitAcked()
	}
	newRun := func(why string, d time.Duration) {
		t.Helper()
		eventually(t, d, why, func() bool {
			st := l.cstatus(id)
			return fmt.Sprint(st["state"]) == "running" && fmt.Sprint(st["started-at"]) != started && hasSecret()
		})
	}
	// The control: a live shim.
	change("1000001")
	newRun("running again after a restart with a live shim", 120*time.Second)
	// A restart by a config change is counted as one start: what the control costs is what the fault may cost.
	b1, _ := strconv.Atoi(before)
	r1, _ := strconv.Atoi(restarts())
	step := r1 - b1
	if step < 0 || step > 1 {
		t.Fatalf("control: restarts %s -> %d after a plain restart", before, r1)
	}
	t.Logf("control: restarts %s -> %d", before, r1)
	// The fault: the shim stopped by a signal.
	raw, err := os.ReadFile(ctRunDir + "/" + id + "/shim.json")
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Pid int `json:"shim-pid"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil || rec.Pid <= 1 {
		t.Fatalf("the shim record: %v %s", err, raw)
	}
	if err := syscall.Kill(rec.Pid, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Kill(rec.Pid, syscall.SIGCONT) })
	change("1000002")
	// Stuck after the kill timeout (30 s), then the new start.
	newRun("running again after the stuck shim was ended", 240*time.Second)
	// The window of the fault is the second after the kill, while the new start prepares: watch past it.
	run := fmt.Sprint(l.cstatus(id)["started-at"])
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		st := l.cstatus(id)
		if got := fmt.Sprint(st["restarts"]); got != strconv.Itoa(r1+step) || fmt.Sprint(st["started-at"]) != run || fmt.Sprint(st["state"]) != "running" {
			t.Fatalf("restarts %d -> %s, run %s -> %v, state %v: the dead shim's record was taken for an exit of the new start\n%v", r1, got, run, st["started-at"], st["state"], st)
		}
		time.Sleep(time.Second)
	}
	if !hasSecret() {
		t.Errorf("the new run has no secret file, or is not running: %v", l.cstatus(id))
	}
	if _, err := os.Stat(fmt.Sprintf("/proc/%d", rec.Pid)); err == nil {
		t.Errorf("the stuck shim %d is still there", rec.Pid)
	}
}

// A mount row whose type changes from dataset to tmpfs keeps its dataset inside a confirm window: the
// timer lapses, the revert brings the dataset row back with its file. Control: the same change with no confirm
// (final) destroys a keep-on-remove=no dataset once it settles.
func TestContainerP8TypeChangeKeepsDatasetInConfirm(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"t1": l.toolRow("t1", obj{"address": "192.0.2.12", "address6": "2001:db8:1::12"})}, nil)
	id := ids["t1"]
	x := l.b.Begin()
	m := x.Add("/container/mount", obj{"container": id, "name": "d", "destination": "/d", "keep-on-remove": false})
	x.commitAcked()
	eventually(t, 90*time.Second, "running with the mount", func() bool {
		_, err := l.exec(id, "/bin/sh", "-c", "test -d /d")
		return err == nil && fmt.Sprint(l.cstatus(id)["state"]) == "running"
	})
	if out, err := l.exec(id, "/bin/sh", "-c", "echo kept > /d/f && sync"); err != nil {
		t.Fatalf("writing: %v %s", err, out)
	}
	vol := ctPool + "/ct/" + id + "/vol/" + m
	has := func() bool { return exec.Command("zfs", "list", "-H", "-o", "name", vol).Run() == nil }
	x = l.b.Begin()
	x.Set("/container/mount", m, obj{"type": "tmpfs"})
	if r := x.commitBody(nil, "1m"); r.Status != "applied" {
		t.Fatalf("the type change with a confirm: %s", r.raw)
	}
	eventually(t, 120*time.Second, "the container runs with a tmpfs", func() bool {
		_, err := l.exec(id, "/bin/sh", "-c", "test -d /d && test ! -f /d/f")
		return err == nil && fmt.Sprint(l.cstatus(id)["state"]) == "running"
	})
	time.Sleep(3 * time.Second)
	if !has() {
		t.Fatalf("a type change inside the confirm window destroyed %s", vol)
	}
	eventually(t, 240*time.Second, "the revert brings the dataset and its file back", func() bool {
		out, err := l.exec(id, "cat", "/d/f")
		return err == nil && strings.TrimSpace(out) == "kept"
	})
	// The control: final, it is destroyed.
	x = l.b.Begin()
	x.Set("/container/mount", m, obj{"type": "tmpfs"})
	x.commitAcked()
	eventually(t, 120*time.Second, "a final type change destroys the dataset", func() bool { return !has() })
}

// The logs action answers the last `lines` lines, 50 when unset. Control: the whole ring when `lines`
// is above what there is.
func TestContainerP8LogsLines(t *testing.T) {
	l := newCTLab(t)
	script := "i=1; while [ $i -le 120 ]; do echo line$i; i=$((i+1)); done; exec sleep infinity"
	ids := l.up(map[string]obj{"t1": l.toolRow("t1", obj{"command": []string{"/bin/sh"}, "args": []string{"-c", script}, "log-buffer": 200})}, nil)
	id := ids["t1"]
	get := func(args obj) []any {
		code, out := l.b.runAction("/rest/container/"+id+"/action/logs", args)
		if code != 200 {
			t.Fatalf("logs %v: %d %v", args, code, out)
		}
		lines, _ := out["recent-logs"].([]any)
		return lines
	}
	eventually(t, 60*time.Second, "all 120 lines in the ring", func() bool { return len(get(obj{"lines": 200})) >= 120 })
	if got := get(obj{"lines": 7}); len(got) != 7 || !strings.Contains(fmt.Sprint(got[6]), "line120") {
		t.Errorf("lines=7: %d lines, %v", len(got), got)
	}
	if got := get(obj{}); len(got) != 50 || !strings.Contains(fmt.Sprint(got[49]), "line120") {
		t.Errorf("the default: %d lines", len(got))
	}
	if got := get(obj{"lines": 200}); len(got) < 120 {
		t.Errorf("control: lines=200 gave %d", len(got))
	}
}

// E-CONFIRM-2: a confirm longer than 30 minutes is refused, whole, on the running box. Control: 30 minutes is taken
// (and confirmed here, so nothing is left to revert).
func TestContainerP8ConfirmBound(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"t1": l.toolRow("t1", nil)}, nil)
	id := ids["t1"]
	x := l.b.Begin()
	x.Set("/container", id, obj{"log-buffer": 150})
	r := x.commitBody(nil, "31m")
	if r.Status == "applied" || !strings.Contains(string(r.raw), "E-CONFIRM-2") {
		t.Fatalf("a 31m confirm: %s %s", r.Status, r.raw)
	}
	if r := x.commitBody(nil, "30m"); r.Status != "applied" {
		t.Fatalf("control: a 30m confirm: %s %s", r.Status, r.raw)
	}
	if code, data := l.b.do("POST", "/rest/commit/confirm", "", obj{}); code != 200 {
		t.Fatalf("confirm: %d %s", code, data)
	}
}
