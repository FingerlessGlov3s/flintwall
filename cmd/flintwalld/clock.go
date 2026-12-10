package main

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// clockState says how the clock is kept, from chronyc tracking, for the alarm about an expired
// update index: an expired index is the sign of a clock that is wrong as often as of a stale mirror.
// It is only called when that alarm is judged.
func clockState(chronyc, sock string) func() string {
	return func() string {
		if chronyc == "" {
			return ""
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, chronyc, "-h", sock, "tracking").Output()
		if err != nil {
			return "chrony isn't answering"
		}
		var keep []string
		for _, l := range strings.Split(string(out), "\n") {
			if k, v, ok := strings.Cut(l, ":"); ok {
				switch strings.TrimSpace(k) {
				case "Stratum", "Leap status", "System time":
					keep = append(keep, strings.TrimSpace(k)+" "+strings.TrimSpace(v))
				}
			}
		}
		if len(keep) == 0 {
			return "chrony gave no tracking"
		}
		return strings.Join(keep, ", ")
	}
}
