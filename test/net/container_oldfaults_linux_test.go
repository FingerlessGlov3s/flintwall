//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestContainerStartOnBootAcrossACoreRestart reads start-on-boot=false from the kernel's side. A
// commit starts the container (the control: it is a commit, not a boot), then the core is stopped
// and started again on the same directory, and the container that says false is not running after
// the boot pass while its neighbour at the default is (CT-STARTBOOT-1).
func TestContainerStartOnBootAcrossACoreRestart(t *testing.T) {
	l := newCTLab(t)
	rows := map[string]obj{"c1": l.toolRow("c1", obj{"address": "192.0.2.10", "address6": "2001:db8:1::10"}),
		"c2": l.toolRow("c2", obj{"address": "192.0.2.12", "address6": "2001:db8:1::12", "start-on-boot": false})}
	ids := l.up(rows, nil)
	id1, id2 := ids["c1"], ids["c2"]
	if got := l.cstatus(id2)["state"]; got == "running" {
		t.Logf("c2 ran after the first commit, as a commit starts it: %v", got)
	}
	// Control: a commit starts a container that says false.
	x := l.b.Begin()
	x.Set("/container", id2, obj{"hostname": "again"})
	x.commitAcked()
	l.waitState(id2, "running", 90*time.Second)
	l.b.Stop()
	// The manager and the shims outlive the core, and a container held by a manual stop stays held, so a restart of the
	// core alone leaves them as they are. A box that boots has none of it: the containers cgroup is killed, manager,
	// shims and containers, as a power cut leaves them.
	if err := os.WriteFile("/sys/fs/cgroup/flintwall-containers/cgroup.kill", []byte("1"), 0o644); err != nil {
		t.Fatalf("killing the containers cgroup: %v", err)
	}
	if !poll(30*time.Second, func() bool { return !pidAlive("flintwall-ctr") }) {
		t.Fatal("flintwall-ctr still runs after the cgroup was killed")
	}
	// What was in /run is gone after a boot: a killed shim leaves its record saying it started, which the next manager
	// would report as a start.
	recs, _ := filepath.Glob(filepath.Join(ctRunDir, "*", "shim.json"))
	for _, r := range recs {
		os.Remove(r)
	}
	l.b.Start()
	l.waitState(id1, "running", 120*time.Second)
	time.Sleep(15 * time.Second)
	if got := fmt.Sprint(l.cstatus(id2)["state"]); got == "running" {
		t.Errorf("start-on-boot=false: c2 is running after the core restarted, with c1 %v", l.cstatus(id1)["state"])
		if b, err := os.ReadFile(filepath.Join(ctRunDir, "manager.log")); err == nil {
			t.Logf("manager.log:\n%s", b)
		}
		for _, ln := range strings.Split(l.b.Log(), "\n") {
			if strings.Contains(ln, "set sent to the manager") || strings.Contains(ln, "boot resolved") || strings.Contains(ln, "apply: ") || strings.Contains(ln, "container c") || strings.Contains(ln, "adopted") || strings.Contains(ln, "DEBUGDIFF") {
				t.Logf("core: %s", ln)
			}
		}
	}
	if got := fmt.Sprint(l.cstatus(id1)["state"]); got != "running" {
		t.Errorf("the neighbour at the default isn't running after the restart: %s", got)
	}
	// A commit after the boot starts it, which is what a user who says false and then starts it by hand sees.
	x = l.b.Begin()
	x.Set("/container", id2, obj{"hostname": "third"})
	x.commitAcked()
	l.waitState(id2, "running", 90*time.Second)
}

// TestContainerLogSettingsAreLive changes each log setting of a running container and reads the
// effect from the system log and the container's status, with the container's pid unchanged: no
// restart (CT-LOG-LIVE-1). Each read is against the same read before the change, so none can pass
// on a default.
func TestContainerLogSettingsAreLive(t *testing.T) {
	l := newCTLab(t)
	rows := map[string]obj{"c3": l.toolRow("c3", obj{"address": "192.0.2.13", "address6": "2001:db8:1::13", "command": []string{"/bin/sh"}, "args": []string{"-c", ctLogScript}})}
	ids := l.up(rows, nil)
	id := ids["c3"]
	pid := fmt.Sprint(l.cstatus(id)["pid"])
	if got := ctLogLine(l, id); got != "daemon.info container/c3" {
		t.Fatalf("before any change the line is %q", got)
	}
	if got := ctBursts(l, id); got != "many" {
		t.Fatalf("before any change the burst reads %q", got)
	}
	for _, c := range []struct {
		field string
		value any
		read  func(*ctLab, string) string
		want  string
	}{
		{"log-tag", "livetag", ctLogLine, "daemon.info livetag"},
		{"syslog-facility", "local3", ctLogLine, "local3.info livetag"},
		{"log-rate-limit", 10, ctBursts, "few"},
		{"log-buffer", 5, ctRecent, "5"},
		{"log-target", "none", ctLogLine, "no line"},
	} {
		if r := ctSet(l, id, obj{c.field: c.value}); r.Status != "applied" {
			t.Fatalf("%s: %s\n%s", c.field, r.Status, r.raw)
		}
		got := ""
		if !poll(60*time.Second, func() bool { got = c.read(l, id); return got == c.want }) {
			t.Errorf("%s=%v: reads %q, not %q", c.field, c.value, got, c.want)
		}
		if now := fmt.Sprint(l.cstatus(id)["pid"]); now != pid {
			t.Errorf("%s: the container restarted (pid %s, was %s)", c.field, now, pid)
		}
	}
}

