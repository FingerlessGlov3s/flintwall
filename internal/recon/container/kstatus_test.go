package container

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/container/ctl"
	ct "flintwall.org/flintwall/internal/schema/container"
)

// procStatus is /proc/<pid>/status as the kernel writes it, cut to what's read.
func procStatus(nspid, capEff, capBnd, nnp, seccomp string) string {
	return "Name:\tweb server\nUmask:\t0022\nState:\tS (sleeping)\nNSpid:\t" + nspid + "\nUid:\t1001000\t1001000\t1001000\t1001000\n" +
		"CapInh:\t0000000000000000\nCapPrm:\t" + capEff + "\nCapEff:\t" + capEff + "\nCapBnd:\t" + capBnd + "\nCapAmb:\t" + capEff + "\n" +
		"NoNewPrivs:\t" + nnp + "\nSeccomp:\t" + seccomp + "\nSeccomp_filters:\t1\n"
}

const id = "01J00000000000000000000C00"

// kernel is a container's cgroup and processes: 4200 its init, 4300 a child.
func kernel(init string) (map[string]string, map[string]string) {
	cg := map[string]string{
		id + "/cpu.stat":       "usage_usec 81234\nuser_usec 60000\nsystem_usec 21234\nnr_periods 10\nnr_throttled 2\nthrottled_usec 512\n",
		id + "/memory.current": "52428800\n", id + "/memory.peak": "62914560\n", id + "/memory.max": "max\n",
		id + "/memory.events": "low 0\nhigh 0\nmax 3\noom 1\noom_kill 1\noom_group_kill 0\n",
		id + "/pids.current":  "7\n",
		id + "/io.stat":       "8:0 rbytes=1000 wbytes=200 rios=3 wios=1 dbytes=0 dios=0\n230:0 rbytes=24 wbytes=56 rios=1 wios=1 dbytes=0 dios=0\n",
		id + "/cgroup.procs":  "4300\n4200\n",
	}
	proc := map[string]string{
		"4300/status":  procStatus("4300\t7", "0000000000000000", "0000000000001000", "1", "2"),
		"4200/status":  init,
		"4200/uid_map": "         0    1065536      65536\n",
		"4200/gid_map": "         0    1065536      65536\n",
	}
	return cg, proc
}

func status(t *testing.T, raw map[string]any, cg, proc map[string]string) map[string]any {
	out := map[string]any{}
	r, _ := eff(t, true, raw).Config.Row(ct.Path, id)
	kernelStatus(out, id, func(f string) string { return cg[f] }, func(pid int, f string) string { return proc[fmt.Sprintf("%d/%s", pid, f)] },
		expectedOf(r), time.Unix(1000, 0), time.Unix(1090, 0))
	return out
}

// The control: a container as config asked, every field read from the kernel, nothing mismatched.
func TestKernelStatusReadsTheKernel(t *testing.T) {
	c := web()
	c["capabilities"] = []any{"CAP_NET_BIND_SERVICE"}
	cg, proc := kernel(procStatus("4200\t1", "0000000000000400", "0000000000000400", "1", "2"))
	out := status(t, c, cg, proc)
	want := map[string]any{"cpu-usage": int64(81234), "cpu-throttled": int64(512), "memory-current": int64(52428800), "memory-peak": int64(62914560),
		"memory-max": "max", "oom-kills": int64(1), "pids-current": int64(7), "io-read-bytes": int64(1024), "io-write-bytes": int64(256),
		"pid": 4200, "capabilities-effective": "CAP_NET_BIND_SERVICE", "capabilities-bounding": "CAP_NET_BIND_SERVICE",
		"no-new-privileges-effective": true, "seccomp-mode": "filter", "uid-map": "0 1065536 65536", "uptime": int64(90)}
	for k, v := range want {
		if fmt.Sprint(out[k]) != fmt.Sprint(v) {
			t.Errorf("%s = %v, want %v", k, out[k], v)
		}
	}
	if m := out["privilege-mismatch"].([]string); len(m) != 0 {
		t.Errorf("mismatch on a container as asked: %v", m)
	}
}

// Each thing the kernel shows that config didn't ask for is named.
func TestKernelStatusNamesEveryMismatch(t *testing.T) {
	for _, c := range []struct {
		name, init, want string
		maps             string
	}{
		{"an extra effective capability", procStatus("4200\t1", "0000000000003000", "0000000000000000", "1", "2"), "CapEff holds CAP_NET_RAW", ""},
		{"an extra bounding capability", procStatus("4200\t1", "0000000000000000", "0000000000200000", "1", "2"), "CapBnd holds CAP_SYS_ADMIN", ""},
		{"no_new_privs off", procStatus("4200\t1", "0000000000000000", "0000000000000000", "0", "2"), "no_new_privs is off", ""},
		{"no seccomp", procStatus("4200\t1", "0000000000000000", "0000000000000000", "1", "0"), "seccomp isn't filtering", ""},
		{"the host's ids", procStatus("4200\t1", "0000000000000000", "0000000000000000", "1", "2"), "uid_map maps to the host's root", "0 0 4294967295"},
	} {
		cg, proc := kernel(c.init)
		if c.maps != "" {
			proc["4200/uid_map"] = c.maps
		}
		out := status(t, web(), cg, proc)
		m := out["privilege-mismatch"].([]string)
		if !slices.ContainsFunc(m, func(s string) bool { return strings.Contains(s, c.want) }) {
			t.Errorf("%s: %v", c.name, m)
		}
	}
}

// With no process that's pid 1 in its namespace, nothing about a process is guessed.
func TestKernelStatusWithNoInit(t *testing.T) {
	cg, proc := kernel(procStatus("4200\t9", "0000000000000000", "0000000000000000", "1", "2"))
	out := status(t, web(), cg, proc)
	if _, ok := out["pid"]; ok {
		t.Errorf("a pid with no init: %v", out["pid"])
	}
	if _, ok := out["privilege-mismatch"]; ok {
		t.Error("a mismatch with no init to read")
	}
	if out["cpu-usage"] != int64(81234) {
		t.Error("the cgroup's fields went with the init")
	}
}

func TestCapabilityOrderIsTheKernels(t *testing.T) {
	for bit, name := range map[int]string{0: "CAP_CHOWN", 12: "CAP_NET_ADMIN", 13: "CAP_NET_RAW", 21: "CAP_SYS_ADMIN", 39: "CAP_BPF", 40: "CAP_CHECKPOINT_RESTORE"} {
		got, _ := capNames(fmt.Sprintf("%x", uint64(1)<<bit))
		if len(got) != 1 || got[0] != name {
			t.Errorf("bit %d: %v, want %s", bit, got, name)
		}
	}
	if got, _ := capNames(fmt.Sprintf("%x", uint64(1)<<41)); len(got) != 1 || got[0] != "CAP_41" {
		t.Errorf("an unknown bit: %v", got)
	}
}

// Through Status: a running container's fields come from the kernel, a stopped one's don't.
func TestStatusReadsTheKernelWhileRunning(t *testing.T) {
	s, o, m := setup()
	o.running = true
	cg, proc := kernel(procStatus("4200\t1", "0000000000000000", "0000000000000000", "1", "2"))
	o.cgroup, o.proc = cg, proc
	e := eff(t, true, web())
	row, _ := e.Row(ct.Path, id)
	m.statuses = []ctl.Status{{ID: id, State: "running"}}
	out, err := s.Status(context.Background(), row)
	if err != nil || out["pid"] != 4200 || out["memory-current"] != int64(52428800) {
		t.Errorf("%v %v", err, out)
	}
	m.statuses = []ctl.Status{{ID: id, State: "stopped"}}
	if out, _ := s.Status(context.Background(), row); out["pid"] != nil {
		t.Errorf("a stopped container has a pid: %v", out["pid"])
	}
}
