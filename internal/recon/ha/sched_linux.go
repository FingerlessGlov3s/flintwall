package ha

import (
	"fmt"
	"os"
	"sort"
	"strconv"

	"golang.org/x/sys/unix"
)

// setSched gives a process and every thread it has the realtime policy, and reads each back (HA-SCHED-1).
// conntrackd would set it itself with sched_setscheduler, which musl does not have, so the core does it
// with sched_setattr. A thread started afterwards inherits the policy. It returns what was read back, or
// the first thing the kernel refused.
func setSched(pid int, policy string, prio int) (string, error) {
	want := uint32(unix.SCHED_RR)
	if policy == "fifo" {
		want = unix.SCHED_FIFO
	}
	ents, err := os.ReadDir("/proc/" + strconv.Itoa(pid) + "/task")
	if err != nil {
		return "", fmt.Errorf("the process has gone: %w", err)
	}
	var tids []int
	for _, e := range ents {
		if n, err := strconv.Atoi(e.Name()); err == nil {
			tids = append(tids, n)
		}
	}
	sort.Ints(tids)
	done := 0
	for _, tid := range tids {
		a := &unix.SchedAttr{Size: unix.SizeofSchedAttr, Policy: want, Priority: uint32(prio)}
		if err := unix.SchedSetAttr(tid, a, 0); err != nil {
			if err == unix.ESRCH {
				continue // the thread ended meanwhile
			}
			return "", fmt.Errorf("the kernel refused %s %d on thread %d: %w", policy, prio, tid, err)
		}
		got, err := unix.SchedGetAttr(tid, 0)
		if err != nil {
			if err == unix.ESRCH {
				continue
			}
			return "", fmt.Errorf("reading the policy back from thread %d: %w", tid, err)
		}
		if got.Policy != want || got.Priority != uint32(prio) {
			return "", fmt.Errorf("thread %d reads back policy %d priority %d, not %s %d", tid, got.Policy, got.Priority, policy, prio)
		}
		done++
	}
	if done == 0 {
		return "", fmt.Errorf("no thread of the process took it")
	}
	return fmt.Sprintf("%s %d on %d thread%s, read back", policy, prio, done, map[bool]string{true: "", false: "s"}[done == 1]), nil
}

