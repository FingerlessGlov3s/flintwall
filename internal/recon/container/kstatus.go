package container

import (
	"fmt"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	ct "flintwall.org/flintwall/internal/schema/container"
)

// A running container's status as the kernel has it, read by the core from the container's cgroup
// and its init's /proc files, never from what the manager says: "show the kernel's truth". Pure
// parsing here; the reads are OS.ReadCgroup and OS.ReadProc.

// keyed reads "key value" lines, as cpu.stat, memory.events and /proc/<pid>/status have them.
func keyed(text string) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(text, "\n") {
		i := strings.IndexAny(l, ": \t")
		if i <= 0 {
			continue
		}
		out[l[:i]] = strings.Trim(l[i:], ": \t")
	}
	return out
}

// ioBytes adds up io.stat's rbytes and wbytes over every device.
func ioBytes(text string) (r, w int64) {
	for _, l := range strings.Split(text, "\n") {
		for _, f := range strings.Fields(l) {
			k, v, ok := strings.Cut(f, "=")
			if !ok {
				continue
			}
			n, _ := strconv.ParseInt(v, 10, 64)
			switch k {
			case "rbytes":
				r += n
			case "wbytes":
				w += n
			}
		}
	}
	return r, w
}

// capNames turns a /proc capability mask into names, in the kernel's order, which ct.Capabilities
// keeps. A bit past the list is shown by number, so nothing the kernel holds is hidden.
func capNames(hex string) ([]string, error) {
	mask, err := strconv.ParseUint(strings.TrimSpace(hex), 16, 64)
	if err != nil {
		return nil, fmt.Errorf("a capability mask %q", hex)
	}
	out := []string{}
	for mask != 0 {
		i := bits.TrailingZeros64(mask)
		mask &^= 1 << i
		if i < len(ct.Capabilities) {
			out = append(out, ct.Capabilities[i])
		} else {
			out = append(out, fmt.Sprintf("CAP_%d", i))
		}
	}
	return out, nil
}

var seccompModes = map[string]string{"0": "disabled", "1": "strict", "2": "filter"}

// initPID finds a container's init among its cgroup's processes: the one that's pid 1 in its own
// pid namespace, by the last NSpid. 0 when none is.
func initPID(procs string, status func(pid int) string) int {
	for _, f := range strings.Fields(procs) {
		pid, err := strconv.Atoi(f)
		if err != nil || pid <= 0 {
			continue
		}
		ns := strings.Fields(keyed(status(pid))["NSpid"])
		if len(ns) > 1 && ns[len(ns)-1] == "1" {
			return pid
		}
	}
	return 0
}

// expected is what config asks of a container's init, for privilege-mismatch.
type expected struct {
	caps       []string
	noNewPrivs bool
	userns     bool
}

func expectedOf(raw schema.Row) expected {
	var e expected
	for _, v := range ct.Get(ct.Path, raw, "capabilities").Items() {
		e.caps = append(e.caps, v.Str())
	}
	e.noNewPrivs = ct.Get(ct.Path, raw, "no-new-privileges").Bool()
	e.userns = ct.Get(ct.Path, raw, "userns").Str() == "auto"
	return e
}

// kernelStatus fills a running container's fields from its cgroup and its init's /proc files, and
// privilege-mismatch with whatever the kernel shows that config didn't ask for. A file that can't be
// read leaves its field out, never a guess.
func kernelStatus(out map[string]any, id string, cg func(string) string, proc func(pid int, file string) string, want expected, started time.Time, now time.Time) {
	c := func(f string) string { return strings.TrimSpace(cg(id + "/" + f)) }
	num := func(v string) (int64, bool) {
		n, err := strconv.ParseInt(v, 10, 64)
		return n, err == nil
	}
	cpu := keyed(c("cpu.stat"))
	if n, ok := num(cpu["usage_usec"]); ok {
		out["cpu-usage"] = n
	}
	if n, ok := num(cpu["throttled_usec"]); ok {
		out["cpu-throttled"] = n
	}
	for field, file := range map[string]string{"memory-current": "memory.current", "memory-peak": "memory.peak", "pids-current": "pids.current"} {
		if n, ok := num(c(file)); ok {
			out[field] = n
		}
	}
	if v := c("memory.max"); v != "" {
		out["memory-max"] = v // a number, or max
	}
	if n, ok := num(keyed(c("memory.events"))["oom_kill"]); ok {
		out["oom-kills"] = n
	}
	if io := c("io.stat"); io != "" {
		out["io-read-bytes"], out["io-write-bytes"] = ioBytes(io)
	}
	if !started.IsZero() {
		out["uptime"] = max(0, int64(now.Sub(started)/time.Second))
	}
	pid := initPID(c("cgroup.procs"), func(p int) string { return proc(p, "status") })
	if pid == 0 {
		return
	}
	out["pid"] = pid
	netStatus(out, proc, pid)
	st := keyed(proc(pid, "status"))
	var mismatch []string
	for field, key := range map[string]string{"capabilities-effective": "CapEff", "capabilities-bounding": "CapBnd"} {
		names, err := capNames(st[key])
		if err != nil {
			mismatch = append(mismatch, field+" unreadable")
			continue
		}
		out[field] = strings.Join(names, " ")
		for _, n := range names {
			if !slices.Contains(want.caps, n) {
				mismatch = append(mismatch, fmt.Sprintf("%s holds %s, which config didn't add", key, n))
			}
		}
	}
	nnp := st["NoNewPrivs"] == "1"
	out["no-new-privileges-effective"] = nnp
	if want.noNewPrivs && !nnp {
		mismatch = append(mismatch, "no_new_privs is off")
	}
	mode := seccompModes[st["Seccomp"]]
	out["seccomp-mode"] = mode
	if mode != "filter" {
		mismatch = append(mismatch, "seccomp isn't filtering: "+st["Seccomp"])
	}
	for field, file := range map[string]string{"uid-map": "uid_map", "gid-map": "gid_map"} {
		m := strings.Join(strings.Fields(proc(pid, file)), " ")
		out[field] = m
		if f := strings.Fields(m); want.userns && len(f) >= 2 && f[1] == "0" {
			mismatch = append(mismatch, file+" maps to the host's root, with userns=auto")
		}
	}
	slices.Sort(mismatch)
	out["privilege-mismatch"] = mismatch
}
