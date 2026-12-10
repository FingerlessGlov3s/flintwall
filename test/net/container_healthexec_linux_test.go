//go:build linux

package nettest

import (
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// statusField is one "Name:\tvalue" line of a /proc/<pid>/status text.
func statusField(text, name string) string {
	m := regexp.MustCompile(`(?m)^` + name + `:[ 	]*(.*)$`).FindStringSubmatch(text)
	if m == nil {
		return "(absent)"
	}
	return strings.TrimSpace(m[1])
}

// TestContainerHealthCommandRuntime is CT-LAB-CHECKS-1, the review's unread question: what `crun exec` gives
// a container's health command on the crun the component carries (user, capabilities, no-new-privileges,
// seccomp, cgroup), and whether a health command killed at its timeout leaves its process in the container.
//
// The first container's health command writes what the kernel says of itself, /proc/self/status and its
// cgroup, into the container's /tmp; the test reads those and the init's own and compares them. Expected
// values come from the container's init, which the manager started with the config's user and capability
// set, and from the row's own settings: the health command is expected to run with the same user, the same
// capability bounding set, the same seccomp filter and the same no-new-privileges as the container.
//
// The second container's health command sleeps far past its timeout. The check ends at the timeout, and
// afterwards the container's own process list says whether the sleeper is still there; the control is the
// same command in a container whose health command returns at once, which leaves nothing, and a sleeper
// started by hand, which the listing sees. Run on the lab's IPv4 and IPv6 network; the health command is
// not network traffic, so there is no family to vary.
// T-CT-16: a health command's runtime and its kill at the timeout.
func TestContainerHealthCommandRuntime(t *testing.T) {
	l := newCTLab(t)
	probe := `for f in status cgroup; do [ -f /tmp/hc.$f ] || cat /proc/self/$f > /tmp/hc.$f; done; id > /tmp/hc.id`
	hc := obj{"health-command": []string{"/bin/sh", "-c", probe}, "health-interval": "1s", "health-timeout": "5s", "health-retries": 3, "health-start-period": "0s"}
	sleeper := obj{"health-command": []string{"/bin/sh", "-c", "sleep 4711"}, "health-interval": "1s", "health-timeout": "1s", "health-retries": 100, "health-start-period": "0s"}
	rows := map[string]obj{
		"t1": l.toolRow("t1", hc),
		"t2": l.toolRow("t2", sleeper),
	}
	ids := l.up(rows, nil)
	t1, t2 := ids["t1"], ids["t2"]
	sh := func(id, script string) string {
		t.Helper()
		out, err := l.exec(id, "/bin/sh", "-c", script)
		if err != nil {
			t.Fatalf("%s: %s: %v %s", id, script, err, out)
		}
		return strings.TrimSpace(out)
	}

	// What the health command ran with.
	eventually(t, 30*time.Second, "the health command has run in t1", func() bool {
		out, _ := l.exec(t1, "/bin/sh", "-c", "cat /tmp/hc.id 2>/dev/null")
		return strings.TrimSpace(out) != ""
	})
	hStatus := sh(t1, "cat /tmp/hc.status")
	iStatus := sh(t1, "cat /proc/1/status")
	hCg, iCg := sh(t1, "cat /tmp/hc.cgroup"), sh(t1, "cat /proc/1/cgroup")
	hID := sh(t1, "cat /tmp/hc.id")
	t.Logf("health command: id %q, cgroup %q\n%s", hID, hCg, hStatus)
	t.Logf("init:           cgroup %q\n%s", iCg, iStatus)
	for _, f := range []string{"Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp"} {
		h, i := statusField(hStatus, f), statusField(iStatus, f)
		if h == "(absent)" || i == "(absent)" {
			t.Errorf("%s: not in /proc status (health %q, init %q)", f, h, i)
			continue
		}
		t.Logf("%-10s health %-40s init %s", f, h, i)
	}
	// The same user and groups, the same ceiling on capabilities, the same filter. The row asks for
	// CAP_NET_RAW only, so the bounding set is that one capability (bit 13) and nothing else; an exec that
	// gave the host's capabilities would show a full set.
	for _, f := range []string{"Uid", "Gid", "Groups", "CapBnd", "NoNewPrivs", "Seccomp"} {
		if h, i := statusField(hStatus, f), statusField(iStatus, f); h != i {
			t.Errorf("%s: the health command has %q, the container's init %q", f, h, i)
		}
	}
	if b := statusField(hStatus, "CapBnd"); strings.HasSuffix(b, "ffffffffff") {
		t.Errorf("the health command's capability bounding set is the host's: %s", b)
	}
	if got := statusField(iStatus, "Seccomp"); got != "2" {
		t.Errorf("control: the container's own seccomp mode is %q, not 2 (filter)", got)
	}
	if hCg != iCg {
		t.Logf("the health command's cgroup differs from init's: %q and %q", hCg, iCg)
	}
	// The container's processes, from the kernel's own list for its cgroup (the host's view), counted by
	// what they run: a check that is ended at its timeout leaves none of its own behind.
	cg := ctCgroup(t, t2)
	sleepers := func() []string {
		out, _ := exec.Command("sh", "-c", `for p in $(cat `+cg+`/cgroup.procs); do tr '\0' ' ' < /proc/$p/cmdline; echo " [$p]"; done | grep 'sleep 4711'`).CombinedOutput()
		return strings.Split(strings.TrimSpace(string(out)), "\n")
	}
	eventually(t, 20*time.Second, "a health command is running in t2", func() bool { return len(sleepers()) > 0 && sleepers()[0] != "" })
	var worst int
	for i := 0; i < 24; i++ {
		time.Sleep(time.Second)
		n := 0
		for _, s := range sleepers() {
			if s != "" {
				n++
			}
		}
		worst = max(worst, n)
	}
	// One check runs at a time (the timeout is 1s and the next starts after it ends); a shell that runs sleep
	// as its own child is two entries. More than that is checks piling up: without the kill the manager's
	// checks, a few seconds apart, left one more each (3 in 12 seconds, measured).
	t.Logf("t2's cgroup %s: at most %d entries running 'sleep 4711' at once over 24 seconds of checks, each timing out at 1s; now %v", cg, worst, sleepers())
	st := l.cstatus(t2)
	t.Logf("t2's health: %v", st["health"])
	if got := fmt.Sprint(st["health"]); got != "unhealthy" && got != "starting" {
		t.Errorf("control: t2's health is %q although its check never answers in time", got)
	}
	if worst > 2 {
		t.Errorf("a health command killed at its timeout leaves its process in the container: %d at once (the checks pile up): %v", worst, sleepers())
	}
	// Control: the listing sees a process left running on purpose, so a count of 0 is not a blind list.
	sh(t2, "sleep 4711 >/dev/null 2>&1 </dev/null &")
	time.Sleep(time.Second)
	if n := len(sleepers()); n < 1 || sleepers()[0] == "" {
		t.Errorf("control: the listing cannot see a sleeper started by hand")
	}
}
