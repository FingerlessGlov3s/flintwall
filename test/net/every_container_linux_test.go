//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/all"
)

// TestEveryContainerSetting sets one container setting at a time and reads it from the kernel and from
// inside the container, the way TestContainerPermissions and TestContainerLimits do: the cgroup's own
// files, /proc/<pid>, crun exec into the container, and zfs. Each case first reads the same value with
// the setting at its default and fails if it already matches, so a case that could not fail says so.
// TestEverySetting counts the fields in ctCases and ctMountCases as read back, so a case that does
// not run is a field that fails the coverage loop.

type ctCase struct {
	field string
	value any
	also  obj
	// read gives the value from the running container.
	read func(l *ctLab, id string) string
	want string
	// restart says the container is stopped and started by this change, so the read waits for it.
	restart bool
}

// cg reads one of the container's cgroup files, in one line.
func ctCg(file string) func(*ctLab, string) string {
	return func(l *ctLab, id string) string {
		b, err := os.ReadFile(filepath.Join(ctCgroup(l.t, id), file))
		if err != nil {
			return "absent"
		}
		return strings.Join(strings.Fields(string(b)), " ")
	}
}

// inside runs a shell command in the container and gives its output.
func ctInside(script string) func(*ctLab, string) string {
	return func(l *ctLab, id string) string {
		out, _ := l.exec(id, "/bin/sh", "-c", script+" 2>&1")
		return strings.Join(strings.Fields(out), " ")
	}
}

// proc reads a field of the container's init in /proc on the host.
func ctProc(field string) func(*ctLab, string) string {
	return func(l *ctLab, id string) string {
		pid := fmt.Sprint(l.cstatus(id)["pid"])
		if pid == "" || pid == "<nil>" || pid == "0" {
			return "notrunning"
		}
		b, err := os.ReadFile("/proc/" + pid + "/status")
		if err != nil {
			return "notrunning"
		}
		for _, ln := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(ln, ":"); ok && k == field {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
}

// procFile reads a file of the container's init in /proc, with NULs as spaces.
func ctProcFile(name string) func(*ctLab, string) string {
	return func(l *ctLab, id string) string {
		pid := fmt.Sprint(l.cstatus(id)["pid"])
		b, err := os.ReadFile("/proc/" + pid + "/" + name)
		if err != nil {
			return "notrunning"
		}
		return strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
	}
}

// limit is one limit of /proc/<pid>/limits: "soft" or "hard" of "Max open files".
func ctLimit(row, which string) func(*ctLab, string) string {
	return func(l *ctLab, id string) string {
		pid := fmt.Sprint(l.cstatus(id)["pid"])
		b, err := os.ReadFile("/proc/" + pid + "/limits")
		if err != nil {
			return "notrunning"
		}
		for _, ln := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(ln, row) {
				f := strings.Fields(strings.TrimSpace(strings.TrimPrefix(ln, row)))
				if len(f) >= 2 {
					if which == "soft" {
						return f[0]
					}
					return f[1]
				}
			}
		}
		return ""
	}
}

func ctZfsProp(prop string, suffix string) func(*ctLab, string) string {
	return func(l *ctLab, id string) string {
		out, err := exec.Command("zfs", "get", "-H", "-p", "-o", "value", prop, ctPool+"/ct/"+id+suffix).Output()
		if err != nil {
			return "absent"
		}
		return strings.TrimSpace(string(out))
	}
}

func ctCases() []ctCase {
	return []ctCase{
		{field: "oom-score-adj", value: 600, restart: true, read: ctProcFile("oom_score_adj"), want: "600"},
		{field: "nofile", value: 2048, restart: true, read: ctLimit("Max open files", "soft"), want: "2048"},
		{field: "nofile-hard", value: 8192, restart: true, read: ctLimit("Max open files", "hard"), want: "8192"},
		{field: "no-new-privileges", value: false, restart: true, read: ctProc("NoNewPrivs"), want: "0"},
		{field: "hostname", value: "box1", restart: true, read: ctInside("hostname"), want: "box1"},
		{field: "workdir", value: "/tmp", restart: true, read: ctInside("readlink /proc/1/cwd"), want: "/tmp"},
		{field: "user", value: "1000:1000", restart: true, read: ctInside("id -u"), want: "1000"},
		{field: "additional-groups", value: []int{10}, restart: true, read: ctInside("id -G"), want: "1000 10"},
		{field: "read-only-root", value: false, restart: true, read: ctInside("awk '$2==\"/\"{print $4}' /proc/mounts | tr ',' ' ' | tr -s ' ' '\n' | grep -E '^(ro|rw)$'"), want: "rw"},
		{field: "tmpfs-tmp", value: "32M", restart: true, read: ctInside("grep ' /tmp ' /proc/mounts | grep -o 'size=[0-9]*k'"), want: "size=32768k"},
		{field: "mac-address", value: "02:00:00:00:00:42", restart: true, read: ctInside("cat /sys/class/net/eth0/address"), want: "02:00:00:00:00:42"},
		{field: "address", value: "192.0.2.50", restart: true, read: ctInside("ip -o -4 addr show dev eth0 | awk '{print $4}'"), want: "192.0.2.50/24"},
		{field: "address6", value: "2001:db8:1::50", restart: true, read: ctInside("ip -o -6 addr show dev eth0 scope global | awk '{print $4}'"), want: "2001:db8:1::50/64"},
		{field: "dns", value: []string{"192.0.2.53"}, restart: true, read: ctInside("grep nameserver /etc/resolv.conf"), want: "nameserver 192.0.2.53"},
		{field: "dns-search", value: []string{"lab.example.test"}, restart: true, read: ctInside("grep search /etc/resolv.conf"), want: "search lab.example.test"},
		{field: "extra-hosts", value: []string{"db.example.test=192.0.2.99"}, restart: true, read: ctInside("grep db.example.test /etc/hosts"), want: "192.0.2.99 db.example.test"},
		{field: "sysctl", value: []string{"net.core.somaxconn=1024"}, restart: true, read: ctInside("cat /proc/sys/net/core/somaxconn"), want: "1024"},
		{field: "seccomp", value: "unconfined", also: obj{"force-unconfined": true}, restart: true, read: ctProc("Seccomp"), want: "0"},
		{field: "userns", value: "none", restart: true, read: ctInside("cat /proc/self/uid_map | tr -s ' ' | sed 's/^ //'"), want: "0 0 4294967295"},
		{field: "args", value: []string{"1000"}, restart: true, read: ctProcFile("cmdline"), want: "/bin/sleep 1000"},
		{field: "command", value: []string{"/bin/busybox"}, also: obj{"args": []string{"sleep", "1000"}}, restart: true, read: ctProcFile("cmdline"), want: "/bin/busybox sleep 1000"},
		{field: "name", value: "c9", also: obj{"hostname": nil}, restart: true, read: ctInside("hostname"), want: "c9"},
		{field: "memory-max", value: "128M", read: ctCg("memory.max"), want: "134217728"},
		{field: "memory-high", value: "100M", read: ctCg("memory.high"), want: "104857600"},
		{field: "memory-low", value: "16M", read: ctCg("memory.low"), want: "16777216"},
		{field: "memory-swap-max", value: "8M", read: ctCg("memory.swap.max"), want: "8388608"},
		{field: "oom-group", value: false, read: ctCg("memory.oom.group"), want: "0"},
		{field: "cpu-max", value: "2", read: ctCg("cpu.max"), want: "200000 100000"},
		{field: "cpu-weight", value: 200, read: ctCg("cpu.weight"), want: "200"},
		{field: "pids-max", value: 100, read: ctCg("pids.max"), want: "100"},
		{field: "cpu-set", value: "0", read: ctCg("cpuset.cpus"), want: "0"},
		{field: "root-quota", value: "512M", read: ctZfsProp("refquota", "/root"), want: "536870912"},
	}
}

func TestEveryContainerSetting(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"c1": l.toolRow("c1", obj{"address": "192.0.2.10", "address6": "2001:db8:1::10"})}, nil)
	id := ids["c1"]
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	o := reg.Object("/container")
	// Cases run in the order given: cumulative, so a setting stays set unless a later case moves it.
	for _, c := range ctCases() {
		if o.Field(c.field) == nil {
			t.Fatalf("/container has no %s", c.field)
		}
		if !poll(90*time.Second, func() bool { return l.cstatus(id)["state"] == "running" }) {
			t.Fatalf("before %s: the container is %v, with logs %v", c.field, l.cstatus(id)["state"], l.cstatus(id)["recent-logs"])
		}
		if got := c.read(l, id); got == c.want {
			t.Errorf("%s: reads %q with the setting at its default, so this case can't fail", c.field, got)
		}
		before := fmt.Sprint(l.cstatus(id)["pid"])
		x := l.b.Begin()
		x.Set("/container", id, obj{c.field: c.value})
		if c.also != nil {
			x.Set("/container", id, c.also)
		}
		r := x.commitAcked()
		if r.Status != "applied" {
			t.Errorf("%s=%v: %s\n%s", c.field, c.value, r.Status, r.raw)
			continue
		}
		got := ""
		if !poll(90*time.Second, func() bool {
			if c.restart && fmt.Sprint(l.cstatus(id)["pid"]) == before {
				return false
			}
			got = c.read(l, id)
			return got == c.want
		}) {
			t.Errorf("%s=%v: the container shows %q, not %q", c.field, c.value, got, c.want)
			if c.field == "root-quota" {
				t.Logf("zfs refquota under the container: %s", ctZfsTree("refquota", id))
			}
			continue
		}
		seenCT["/container "+c.field] = true
	}
	for _, c := range ctCases() {
		if !seenCT["/container "+c.field] {
			t.Errorf("/container %s was not read back", c.field)
		}
	}
}

var seenCT = map[string]bool{}

// The fields TestEverySetting counts as read back, each from the cases above.
func init() {
	for _, c := range ctCases() {
		coveredBy(map[string]string{"/container " + c.field: "set and read back from the cgroup, /proc, zfs or inside the container in TestEveryContainerSetting"})
	}
}

// ctZfsTree is what zfs says of a property over a container's whole subtree, for a failure to show.
func ctZfsTree(prop, id string) string {
	out, _ := exec.Command("zfs", "get", "-H", "-p", "-r", "-o", "name,value,source", prop, ctPool+"/ct/"+id).CombinedOutput()
	return string(out)
}
