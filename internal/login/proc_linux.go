//go:build linux

package login

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// procStat reads a process's parent and start time from /proc/PID/stat. The command name, in
// parentheses, can hold spaces and parentheses itself, so the fields are read after the last ')'.
func procStat(pid int) (int, uint64, error) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, 0, err
	}
	s := string(data)
	i := strings.LastIndexByte(s, ')')
	if i < 0 || i+2 > len(s) {
		return 0, 0, fmt.Errorf("/proc/%d/stat doesn't parse", pid)
	}
	// From the state, field 3: ppid is field 4, starttime field 22.
	f := strings.Fields(s[i+1:])
	if len(f) < 20 {
		return 0, 0, fmt.Errorf("/proc/%d/stat is short", pid)
	}
	ppid, err := strconv.Atoi(f[1])
	if err != nil {
		return 0, 0, err
	}
	start, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return 0, 0, err
	}
	return ppid, start, nil
}
