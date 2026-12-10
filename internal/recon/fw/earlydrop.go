package fw

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// earlyDrops watches one of the kernel's conntrack counters for a full table. early_drop is entries
// replaced to make room: a table full of unreplied ones replaces them rather than refusing, so
// nothing is logged (the memory spike). drop, with refusals set, is new connections refused: a
// table full of entries it can't replace, established ones, takes no more, the box's own included,
// and says so only in a rate-limited kernel line; early_drop doesn't move then, so that alarm alone
// stayed silent through it (A-818).
type earlyDrops struct {
	last     uint64
	seen     bool
	moved    time.Time
	total    uint64
	refusals bool
}

// earlyDropClear is how long an alarm stays with no more drops, so it can be seen.
const earlyDropClear = 10 * time.Minute

// next takes the counter's value now, and says what the alarm should say, if anything.
func (e *earlyDrops) next(cur uint64, now time.Time) string { return e.observe(cur, now, true) }

// observe is next, counting what the counter moved by only when counts is set: drop also counts a
// packet lost to a race between two CPUs making the same entry, which isn't a full table, so the
// refusals are counted only while the table is near its maximum (tableNearFull).
func (e *earlyDrops) observe(cur uint64, now time.Time, counts bool) string {
	if !e.seen {
		e.seen, e.last = true, cur
	}
	if cur > e.last && counts {
		e.total += cur - e.last
		e.moved = now
	}
	e.last = cur
	if e.moved.IsZero() || now.Sub(e.moved) > earlyDropClear {
		e.total = 0
		return ""
	}
	if e.refusals {
		return fmt.Sprintf("the connection table is full of connections that can't be dropped to make room: %d new connections have been refused, the last at %s, the box's own among them, such as a new SSH session: an SSH session already open, and the console, still work. Raise max-entries, or find what holds the table (/firewall/connection summary), and a pair's source-connection-limit stops one source holding it all; connections that have closed keep their room until tcp-time-wait-timeout passes", e.total, e.moved.UTC().Format(time.RFC3339))
	}
	return fmt.Sprintf("the connection table is full: %d connections have been dropped to make room, the last at %s. Raise max-entries", e.total, e.moved.UTC().Format(time.RFC3339))
}

// Alerts implements recon.Alerter.
func (s *Conntrack) Alerts(context.Context, recon.State) []recon.Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	stats := readConntrackStats()
	if len(stats) == 0 {
		// Neither the netlink nor the proc read answered. The next good read would count the kernel's
		// whole total since boot as drops, so nothing is observed now and the alarms that stand stay.
		return []recon.Alert{recon.HoldOnly("conntrack-early-drop", "conntrack-full")}
	}
	now := time.Now()
	var out []recon.Alert
	if msg := s.drops.next(stats["early-drop"], now); msg != "" {
		out = append(out, recon.Alert{Kind: "conntrack-early-drop", Detail: msg})
	}
	s.refused.refusals = true
	if msg := s.refused.observe(stats["drop"], now, tableNearFull()); msg != "" {
		out = append(out, recon.Alert{Kind: "conntrack-full", Detail: msg})
	}
	return out
}

// tableNearFull is whether conntrack holds 90% of its maximum or more: drop moving then is a full
// table's refusals. In the lab, a table at 4% of its maximum moved drop by 2 in 30 minutes, races
// between CPUs that the kernel counts there too, and the alarm said the table was full (A-818).
// Tests replace it.
var tableNearFull = func() bool {
	count, maxE := sysctlInt("nf_conntrack_count"), sysctlInt("nf_conntrack_max")
	return maxE > 0 && count*10 >= maxE*9
}

// memoryRule is max-entries when an operator hasn't set one: RAM / 16 KiB, so 262,144 at 4 GB. Each
// entry costs about 416 B (the memory spike), so that's about 2.5% of RAM.
func memoryRule(ram uint64) uint64 { return ram / (16 << 10) }

// ramBytes reads the box's memory.
func ramBytes() uint64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(l, "MemTotal:"); ok {
			if f := strings.Fields(rest); len(f) > 0 {
				n, _ := strconv.ParseUint(f[0], 10, 64)
				return n << 10
			}
		}
	}
	return 0
}

// Prepare implements recon.Preparer: what the rule says here, if this namespace can write it. Only
// the initial namespace can, so a box in a test keeps what it has.
func (s *Conntrack) Prepare(context.Context, *schema.Effective) {
	ram := ramBytes()
	writable := map[string]bool{}
	for _, key := range ctKeys {
		if fi, err := os.Stat(filepath.Join(ctProc, key)); err == nil && fi.Mode()&0o200 != 0 {
			writable[key] = true
		}
	}
	// nf_flowtable's don't exist until a flowtable is loaded, and are the namespace's own, so they're
	// written when they do (Apply skips them until then)
	for _, key := range ctKeys {
		if strings.HasPrefix(key, "nf_flowtable") {
			writable[key] = writable[key] || writable["nf_conntrack_udp_timeout"]
		}
	}
	want := uint64(0)
	if writable["nf_conntrack_max"] {
		want = memoryRule(ram)
	}
	s.mu.Lock()
	// running-state: the machine's memory and what the kernel lets be written, whatever the config
	s.maxDefault, s.ram, s.writable = want, ram, writable
	s.mu.Unlock()
}
