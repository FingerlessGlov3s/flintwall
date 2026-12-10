//go:build linux

// Command boundicmp is a test addon: it pings a target from each interface it's given, with a ping
// socket bound to that interface (SO_BINDTODEVICE), on IPv4 and IPv6, and reports what came back.
// It tests how a bound socket meets the box's routing (policy rules, managed tables and their
// blackholes, a strict underlay), and isn't a monitoring tool.
//
// Run by the addon platform it reads /addon/boundicmp, probes each interface every interval, and
// logs one line a probe, "BOUNDICMP <json>", with "<n> replies, <m> without" as its status. Run by
// hand, or by the network suite in the box's namespace, it's a command:
//
//	boundicmp [-uid N -gid N -groups G,...] ping  -dst A [-dev IF] [-count N] [-interval D] [-timeout D] [-ttl N] [-payload S]
//	boundicmp [-uid N -gid N -groups G,...] trace -dst A [-dev IF] [-max N] [-timeout D] [-payload S]
//
// printing one JSON object a probe. -uid, -gid and -groups drop root first, to an addon's uid and
// its ping group, so the probe has what a sandboxed addon has: no capabilities.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"flintwall.org/flintwall/sdk/addon"
	"flintwall.org/flintwall/test/addon/boundicmp/bound"
)

func main() {
	if len(os.Args) > 1 {
		os.Exit(command(os.Args[1:]))
	}
	runAddon()
}

func command(args []string) int {
	top := flag.NewFlagSet("boundicmp", flag.ContinueOnError)
	uid := top.Int("uid", -1, "drop to this uid first")
	gid := top.Int("gid", -1, "and this gid")
	groups := top.String("groups", "", "and these supplementary groups, such as the ping group")
	if err := top.Parse(args); err != nil {
		return 2
	}
	if *uid >= 0 {
		if err := drop(*uid, *gid, *groups); err != nil {
			fmt.Fprintln(os.Stderr, "boundicmp:", err)
			return 1
		}
	}
	rest := top.Args()
	if len(rest) == 0 {
		fmt.Fprintln(os.Stderr, "boundicmp: ping or trace")
		return 2
	}
	fs := flag.NewFlagSet(rest[0], flag.ContinueOnError)
	dev := fs.String("dev", "", "the interface to bind to; unbound if empty")
	dst := fs.String("dst", "", "the target")
	count := fs.Int("count", 1, "probes (ping)")
	interval := fs.Duration("interval", 200*time.Millisecond, "between probes (ping)")
	timeout := fs.Duration("timeout", 2*time.Second, "each probe's wait")
	ttl := fs.Int("ttl", 0, "the hop limit (ping); 0 is the kernel's")
	max := fs.Int("max", 8, "the highest hop limit (trace)")
	payload := fs.String("payload", "boundicmp", "the echo's data, which a capture can match")
	seq := fs.Int("seq", 1, "the first sequence number")
	if err := fs.Parse(rest[1:]); err != nil {
		return 2
	}
	a, err := netip.ParseAddr(*dst)
	if err != nil {
		fmt.Fprintln(os.Stderr, "boundicmp: -dst:", err)
		return 2
	}
	p := bound.Probe{Dev: *dev, Dst: a, TTL: *ttl, Seq: *seq, Payload: []byte(*payload), Timeout: *timeout}
	enc := json.NewEncoder(os.Stdout)
	switch rest[0] {
	case "ping":
		for i := 0; i < *count; i++ {
			if i > 0 {
				time.Sleep(*interval)
			}
			q := p
			q.Seq = p.Seq + i
			enc.Encode(bound.Ping(q))
		}
	case "trace":
		for _, r := range bound.Trace(p, *max) {
			enc.Encode(r)
		}
	default:
		fmt.Fprintln(os.Stderr, "boundicmp: ping or trace, not", rest[0])
		return 2
	}
	return 0
}

// drop leaves root for an addon's uid, gid and groups. Go's syscalls change every thread. It fails
// if any capability is left, so a probe that passes never passed by privilege.
func drop(uid, gid int, groups string) error {
	var gs []int
	for _, g := range strings.Split(groups, ",") {
		if g = strings.TrimSpace(g); g == "" {
			continue
		}
		n, err := strconv.Atoi(g)
		if err != nil {
			return fmt.Errorf("-groups: %w", err)
		}
		gs = append(gs, n)
	}
	if gid < 0 {
		gid = uid
	}
	// The standard library's calls, which change every thread: x/sys/unix's Setgroups changes only
	// the calling one, and a socket opened on another thread then had root's groups, and was refused
	// its ping socket now and then.
	if err := syscall.Setgroups(gs); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setresgid(gid, gid, gid); err != nil {
		return fmt.Errorf("setresgid: %w", err)
	}
	if err := syscall.Setresuid(uid, uid, uid); err != nil {
		return fmt.Errorf("setresuid: %w", err)
	}
	// Every thread, as each can open a socket.
	tasks, err := filepath.Glob("/proc/self/task/*/status")
	if err != nil || len(tasks) == 0 {
		return fmt.Errorf("reading the threads: %v", err)
	}
	want := strings.TrimSpace(strings.Trim(fmt.Sprint(gs), "[]"))
	for _, f := range tasks {
		st, err := os.ReadFile(f)
		if err != nil {
			continue // a thread that's gone
		}
		for _, l := range strings.Split(string(st), "\n") {
			k, v, _ := strings.Cut(l, ":")
			v = strings.TrimSpace(v)
			switch {
			case k == "CapEff" && v != "0000000000000000":
				return fmt.Errorf("%s: capabilities left after dropping root: %s", f, v)
			case k == "Groups" && v != want:
				return fmt.Errorf("%s: groups %q, wanted %q", f, v, want)
			case k == "Uid" && strings.Fields(v)[1] != strconv.Itoa(uid):
				return fmt.Errorf("%s: uids %q", f, v)
			}
		}
	}
	return nil
}

// runAddon is the addon: every interval, a probe from each interface to each family's target.
func runAddon() {
	ctx := context.Background()
	c, err := addon.New()
	if err != nil {
		fmt.Println("BOUNDICMP api", err)
		os.Exit(1)
	}
	if err := c.Ready(ctx); err != nil {
		fmt.Println("BOUNDICMP ready", err)
	}
	seq := 1
	for {
		row, err := c.Row(ctx, "/addon/boundicmp", "")
		every := 10 * time.Second
		if err != nil {
			c.Status(ctx, "no config: "+err.Error(), true)
			time.Sleep(every)
			continue
		}
		if d, err := time.ParseDuration(fmt.Sprint(row["interval"])); err == nil && d >= time.Second {
			every = d
		}
		var targets []netip.Addr
		for _, f := range []string{"target-v4", "target-v6"} {
			if a, err := netip.ParseAddr(fmt.Sprint(row[f])); err == nil {
				targets = append(targets, a)
			}
		}
		var devs []string
		if l, ok := row["interfaces"].([]any); ok {
			for _, d := range l {
				devs = append(devs, fmt.Sprint(d))
			}
		}
		replies, without := 0, 0
		for _, d := range devs {
			for _, a := range targets {
				r := bound.Ping(bound.Probe{Dev: d, Dst: a, Seq: seq, Payload: []byte("boundicmp " + d), Timeout: 2 * time.Second})
				seq++
				if r.Outcome == "reply" {
					replies++
				} else {
					without++
				}
				line, _ := json.Marshal(r)
				fmt.Printf("BOUNDICMP %s\n", line)
				c.Log(ctx, "info", "BOUNDICMP "+string(line))
			}
		}
		c.Status(ctx, fmt.Sprintf("%d replies, %d without", replies, without), without > 0)
		time.Sleep(every)
	}
}
