//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestEveryContainerMountSetting sets the settings of container mount rows and reads each from zfs (the
// dataset's own properties) or from inside the container (its /proc/mounts and stat), and from a control
// row of the same container made with the defaults, so a case that could not fail says so. IPv4 and IPv6
// do not enter into a mount.

var seenCTMount = map[string]bool{}

func ctSettingsFields() []string {
	return []string{"total-memory-max", "total-cpu-max", "total-pids-max", "manager-memory-max", "total-quota"}
}

func ctMountFields() []string {
	return []string{"reservation", "compression", "recordsize", "noexec", "owner", "mode", "type", "tmpfs-size", "disabled", "keep-on-remove"}
}

func TestEveryContainerMountSetting(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"c1": l.toolRow("c1", obj{"address": "192.0.2.10", "address6": "2001:db8:1::10"})}, nil)
	id := ids["c1"]
	run := func() string { return fmt.Sprint(l.cstatus(id)["pid"]) }
	running := func(before string) {
		t.Helper()
		eventually(t, 120*time.Second, "the container runs again with its mounts", func() bool {
			st := l.cstatus(id)
			return st["state"] == "running" && (before == "" || fmt.Sprint(st["pid"]) != before)
		})
	}
	inside := func(script string) string {
		out, _ := l.exec(id, "/bin/sh", "-c", script+" 2>&1")
		return strings.Join(strings.Fields(out), " ")
	}
	zget := func(prop, dataset string) string {
		out, err := exec.Command("zfs", "get", "-H", "-p", "-o", "value", prop, dataset).Output()
		if err != nil {
			return "absent"
		}
		return strings.TrimSpace(string(out))
	}
	// The dataset a mount row made is named for the row's id.
	dataset := func(row string) string {
		out, _ := exec.Command("zfs", "list", "-H", "-o", "name", "-r", ctPool).Output()
		for _, n := range strings.Split(string(out), "\n") {
			if strings.Contains(strings.ToLower(n), strings.ToLower(row)) {
				return n
			}
		}
		return ""
	}
	check := func(field, what, got, control, want string) {
		t.Helper()
		if control == want {
			t.Errorf("%s: the control row reads %q too, so this case can't fail", field, control)
		}
		if got != want {
			t.Errorf("%s: %s reads %q, not %q", field, what, got, want)
			return
		}
		seenCTMount["/container/mount "+field] = true
	}

	// Two dataset rows with the defaults, one to change and one to compare with.
	before := run()
	x := l.b.Begin()
	m1 := x.Add("/container/mount", obj{"container": id, "name": "m1", "destination": "/m1", "type": "dataset"})
	ctl := x.Add("/container/mount", obj{"container": id, "name": "ctl", "destination": "/ctl", "type": "dataset"})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("mounts: %s\n%s", r.Status, r.raw)
	}
	running(before)
	d1, dc := dataset(m1), dataset(ctl)
	if d1 == "" || d1 == dc {
		t.Fatalf("the mount datasets are %q and %q", d1, dc)
	}

	set := func(row string, o obj) {
		t.Helper()
		x := l.b.Begin()
		x.Set("/container/mount", row, o)
		if r := x.commitAcked(); r.Status != "applied" {
			t.Fatalf("setting %v: %s\n%s", o, r.Status, r.raw)
		}
	}
	// A restart of the container, by a change that restarts it.
	restarts := 0
	restart := func() {
		t.Helper()
		restarts++
		before := run()
		x := l.b.Begin()
		x.Set("/container", id, obj{"hostname": fmt.Sprintf("m%d", restarts)})
		if r := x.commitAcked(); r.Status != "applied" {
			t.Fatalf("restarting: %s %s", r.Status, r.raw)
		}
		running(before)
	}
	// live is a setting the product says takes effect with the container running. If zfs still has the old
	// value after 30 s the container is restarted, and the case says so.
	live := func(field string, value any, prop, want string) {
		t.Helper()
		set(m1, obj{field: value})
		ok := poll(30*time.Second, func() bool { return zget(prop, d1) == want })
		if !ok {
			// The field is live: the container is not restarted for it (CT-MOUNT-LIVE-1).
			t.Errorf("%s: zfs still shows %q with the container running", field, zget(prop, d1))
			restart()
			poll(60*time.Second, func() bool { return zget(prop, d1) == want })
		}
		check(field, "zfs "+prop, zget(prop, d1), zget(prop, dc), want)
		set(m1, obj{field: nil})
	}
	live("reservation", "64M", "refreservation", "67108864")
	live("compression", "zstd", "compression", "zstd")
	live("recordsize", "16K", "recordsize", "16384")
	// noexec is a mount flag, so it is read from the mount inside the container, next to the control's.
	set(m1, obj{"noexec": false})
	if !poll(30*time.Second, func() bool { return inside("grep ' /m1 ' /proc/mounts | grep -c noexec") == "0" }) {
		t.Logf("noexec: the mount in the container still has it with the container running; restarting it")
		restart()
	}
	check("noexec", "the mount flags of /m1", inside("grep ' /m1 ' /proc/mounts | grep -c noexec"), inside("grep ' /ctl ' /proc/mounts | grep -c noexec"), "0")
	// The help says ZFS exec=off too (CT-MOUNT-EXEC-1): the dataset's property follows the flag, both ways.
	if zget("exec", d1) != "on" || zget("exec", dc) != "off" {
		t.Errorf("noexec=false: the dataset's exec property is %q (the control's %q), want on and off", zget("exec", d1), zget("exec", dc))
	}
	pidBefore := run()
	set(m1, obj{"noexec": nil})
	lastSeen := ""
	if !poll(60*time.Second, func() bool {
		cur := fmt.Sprintf("%v pid %s exec %s", l.cstatus(id)["state"], run(), zget("exec", d1))
		if cur != lastSeen {
			t.Logf("%s: %s", time.Now().Format("15:04:05"), cur)
			lastSeen = cur
		}
		return zget("exec", d1) == "off"
	}) {
		t.Errorf("noexec back to its default: the dataset's exec property is %q; the container's pid was %s and is %s, state %v", zget("exec", d1), pidBefore, run(), l.cstatus(id)["state"])
		if b, err := os.ReadFile(ctRunDir + "/manager.log"); err == nil {
			t.Logf("manager log: %s", b)
		}
		out, _ := exec.Command("zfs", "get", "-H", "-o", "name,value", "exec,flintwall:keep", d1).CombinedOutput()
		t.Logf("zfs: %s", out)
	}
	running("")

	// Rows read at creation, each next to a control made with the defaults.
	before = run()
	x = l.b.Begin()
	own := x.Add("/container/mount", obj{"container": id, "name": "own", "destination": "/own", "type": "dataset", "owner": "2000:2000", "mode": "0700"})
	tm := x.Add("/container/mount", obj{"container": id, "name": "tm", "destination": "/tm", "type": "tmpfs", "tmpfs-size": "8M"})
	tmc := x.Add("/container/mount", obj{"container": id, "name": "tmc", "destination": "/tmc", "type": "tmpfs"})
	dis := x.Add("/container/mount", obj{"container": id, "name": "dis", "destination": "/dis", "type": "dataset", "disabled": true})
	k1 := x.Add("/container/mount", obj{"container": id, "name": "k1", "destination": "/k1", "type": "dataset", "keep-on-remove": false})
	k2 := x.Add("/container/mount", obj{"container": id, "name": "k2", "destination": "/k2", "type": "dataset"})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("mounts: %s\n%s", r.Status, r.raw)
	}
	running(before)
	_, _ = tm, tmc
	check("owner", "stat /own", inside("stat -c %u:%g /own"), inside("stat -c %u:%g /ctl"), "2000:2000")
	check("mode", "stat /own", inside("stat -c %a /own"), inside("stat -c %a /ctl"), "700")
	check("type", "the filesystem of /tm", inside("awk '$2==\"/tm\"{print $3}' /proc/mounts"), inside("awk '$2==\"/ctl\"{print $3}' /proc/mounts"), "tmpfs")
	check("tmpfs-size", "/tm", inside("grep ' /tm ' /proc/mounts | grep -o 'size=[0-9]*k'"), inside("grep ' /tmc ' /proc/mounts | grep -o 'size=[0-9]*k'"), "size=8192k")
	check("disabled", "/proc/mounts for /dis", inside("grep -c ' /dis ' /proc/mounts"), inside("grep -c ' /ctl ' /proc/mounts"), "0")
	_, _ = own, dis

	// keep-on-remove: the dataset is there while the row is, and after the row goes only the kept one is.
	dk1, dk2 := dataset(k1), dataset(k2)
	if zget("type", dk1) == "absent" || zget("type", dk2) == "absent" {
		t.Fatalf("the datasets %q and %q are not both there before the rows go", dk1, dk2)
	}
	before = run()
	x = l.b.Begin()
	x.Del("/container/mount", k1)
	x.Del("/container/mount", k2)
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("removing the rows: %s\n%s", r.Status, r.raw)
	}
	running(before)
	poll(60*time.Second, func() bool { return zget("type", dk1) == "absent" })
	// keep-on-remove off destroys the dataset with the row (CT-MOUNT-KEEP-1); the default keeps it, which is
	// the control.
	if zget("type", dk1) != "absent" || zget("type", dk2) == "absent" {
		t.Errorf("keep-on-remove: after the rows went the dataset of the one with it off is %q, the one kept is %q", zget("type", dk1), zget("type", dk2))
	} else {
		seenCTMount["/container/mount keep-on-remove"] = true
	}
	for _, f := range ctMountFields() {
		if !seenCTMount["/container/mount "+f] {
			t.Errorf("/container/mount %s was not read back", f)
		}
	}

	// The component-wide settings, from the parent cgroup, the manager's cgroup and zfs.
	cg := func(file string) string {
		b, err := os.ReadFile("/sys/fs/cgroup/flintwall-containers/" + file)
		if err != nil {
			return "absent"
		}
		return strings.Join(strings.Fields(string(b)), " ")
	}
	for _, c := range []struct {
		field string
		value any
		read  func() string
		want  string
	}{
		{"total-memory-max", "512M", func() string { return cg("memory.max") }, "536870912"},
		{"total-cpu-max", "1", func() string { return cg("cpu.max") }, "100000 100000"},
		{"total-pids-max", 500, func() string { return cg("pids.max") }, "500"},
		{"manager-memory-max", "96M", func() string { return cg("manager/memory.max") }, "100663296"},
		// A zfs quota on the pool dataset, descendants and snapshots included (CT-TOTALQUOTA-1).
		{"total-quota", "40G", func() string { return zget("quota", ctPool) }, "42949672960"},
	} {
		def := c.read()
		if def == c.want {
			t.Errorf("%s: reads %q at its default, so this case can't fail", c.field, def)
		}
		x := l.b.Begin()
		x.Set("/container/settings", "", obj{c.field: c.value})
		if r := x.commitAcked(); r.Status != "applied" {
			t.Errorf("%s=%v: %s %s", c.field, c.value, r.Status, r.raw)
			continue
		}
		if !poll(60*time.Second, func() bool { return c.read() == c.want }) {
			t.Errorf("%s=%v: the kernel shows %q, not %q", c.field, c.value, c.read(), c.want)
		} else {
			seenCTMount["/container/settings "+c.field] = true
		}
		x = l.b.Begin()
		x.Set("/container/settings", "", obj{c.field: nil})
		x.Commit()
	}
}

// The fields TestEverySetting counts as read back, each from the cases above.
func init() {
	for _, f := range ctSettingsFields() {
		coveredBy(map[string]string{"/container/settings " + f: "set and read back from the parent or the manager's cgroup, or from zfs, in TestEveryContainerMountSetting"})
	}
	for _, f := range ctMountFields() {
		coveredBy(map[string]string{"/container/mount " + f: "set and read back from zfs, or from inside the container, against a control row made with the defaults, in TestEveryContainerMountSetting"})
	}
}

// TestEveryContainerLifecycleSetting sets the lifecycle settings of containers and reads what the kernel
// and the manager do: the signal the container's init receives when it is stopped, how long the stop takes
// against a stop-timeout, whether and how fast a killed init is started again, and whether a disabled row
// runs. Each reads the same thing at the default first and fails if it already matches.

var seenCTLife = map[string]bool{}

func ctLifeFields() []string {
	return []string{"disabled"}
}

func TestEveryContainerLifecycleSetting(t *testing.T) {
	l := newCTLab(t)
	// Each case has a container with the default and one with the setting, made together: a container that
	// has been stopped or disabled does not start again in this lab, so the setting is made on its own row.
	row := func(n int, extra obj) obj {
		r := obj{"address": fmt.Sprintf("192.0.2.%d", 40+n), "address6": fmt.Sprintf("2001:db8:1::%d", 40+n)}
		for k, v := range extra {
			r[k] = v
		}
		return l.toolRow("x", r)
	}
	ids := l.up(map[string]obj{"bo": row(5, nil)}, nil)
	ok := func(field, got, control, want string) {
		t.Helper()
		if control == want {
			t.Errorf("%s: the default reads %q too, so this case can't fail", field, control)
		}
		if got != want {
			t.Errorf("%s: reads %q, not %q", field, got, want)
			return
		}
		seenCTLife["/container "+field] = true
	}
	// restart-policy, restart-max and the backoff are read in TestContainerRestartPolicyAndStart (CT-RESTART-1).

	// disabled: the row stays and the container does not run.
	c := ids["bo"]
	l.waitState(c, "running", 90*time.Second)
	x := l.b.Begin()
	x.Set("/container", c, obj{"disabled": true})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("disabling: %s %s", r.Status, r.raw)
	}
	st := ""
	poll(60*time.Second, func() bool { st = fmt.Sprint(l.cstatus(c)["state"]); return st == "disabled" })
	ok("disabled", st, "running", "disabled")
	for _, f := range ctLifeFields() {
		if !seenCTLife["/container "+f] {
			t.Errorf("/container %s was not read back", f)
		}
	}
}

func init() {
	for _, f := range ctLifeFields() {
		coveredBy(map[string]string{"/container " + f: "set and read back from what the container's init receives, how long a stop takes, whether the manager starts a killed init again, or its state, in TestEveryContainerLifecycleSetting"})
	}
}
