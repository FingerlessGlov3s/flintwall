package supportbundle

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Runner runs a program and returns what it printed. Tests replace it.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// MaxCommandBytes is the most of one program's output a bundle keeps. A box with full routing tables
// would otherwise hold some hundred megabytes of route text in the core, more than once, while the bundle
// is built. Past it the program is stopped and the file says so.
const MaxCommandBytes = 4 << 20

// capWriter keeps the first max bytes and, past them, cancels the program.
type capWriter struct {
	buf    bytes.Buffer
	max    int
	cut    bool
	cancel context.CancelFunc
}

func (w *capWriter) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); len(p) > room {
		w.buf.Write(p[:max(room, 0)])
		if !w.cut {
			w.cut = true
			w.cancel()
		}
		return len(p), nil
	}
	return w.buf.Write(p)
}

// ExecRunner runs a real program with a time limit, and returns stdout with stderr after it, cut at
// MaxCommandBytes with a line saying so.
func ExecRunner(limit time.Duration) Runner {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		c, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		cmd := exec.CommandContext(c, name, args...)
		cmd.Env = append(os.Environ(), "TZ=UTC", "LC_ALL=C")
		w := &capWriter{max: MaxCommandBytes, cancel: cancel}
		cmd.Stdout, cmd.Stderr = w, w
		// A program that starts another (a shell running a pipeline) is killed alone: the child keeps
		// the output pipe open, and without a wait delay Run would wait for it for ever.
		cmd.WaitDelay = 2 * time.Second
		err := cmd.Run()
		if w.cut {
			w.buf.WriteString(fmt.Sprintf("%s[output cut at %d bytes: the rest is not in this bundle]%s", "\n", MaxCommandBytes, "\n"))
			err = nil
		}
		return w.buf.Bytes(), err
	}
}

// Command is a file made of one program's output, with the command line at its head so a reader knows
// what was asked.
func Command(run Runner, file string, name string, args ...string) Source {
	return Source{Name: file, Fn: func(ctx context.Context) ([]byte, error) {
		out, err := run(ctx, name, args...)
		head := "$ " + name + " " + strings.Join(args, " ") + "\n"
		if err != nil {
			return []byte(head + string(out)), fmt.Errorf("%s: %w", name, err)
		}
		return []byte(head + string(out)), nil
	}}
}

// Commands are the programs a bundle runs: the kernel's account of the pool, the clock and the network
// on both families, and the firewall's ruleset as loaded.
//
// chronySock is the time client's control socket, which it listens on instead of a network port: chronyc
// reaches it only with -h and this path, and without it the two files hold only chronyc's error.
// Empty runs chronyc with its own default.
func Commands(run Runner, chronySock string) []Source {
	chronyc := func(args ...string) []string {
		if chronySock == "" {
			return args
		}
		return append([]string{"-h", chronySock}, args...)
	}
	return []Source{
		Command(run, "commands/dmesg.txt", "dmesg"),
		Command(run, "commands/zpool-status.txt", "zpool", "status", "-v"),
		Command(run, "commands/zpool-history.txt", "zpool", "history"),
		Command(run, "commands/zpool-list.txt", "zpool", "list", "-v"),
		Command(run, "commands/chronyc-tracking.txt", "chronyc", chronyc("tracking")...),
		Command(run, "commands/chronyc-sources.txt", "chronyc", chronyc("sources", "-v")...),
		Command(run, "commands/nft-ruleset.txt", "nft", "list", "ruleset"),
		Command(run, "commands/ip-addr-4.txt", "ip", "-4", "addr", "show"),
		Command(run, "commands/ip-addr-6.txt", "ip", "-6", "addr", "show"),
		Command(run, "commands/ip-route-4.txt", "ip", "-4", "route", "show", "table", "all"),
		Command(run, "commands/ip-route-6.txt", "ip", "-6", "route", "show", "table", "all"),
		Command(run, "commands/ip-rule-4.txt", "ip", "-4", "rule", "show"),
		Command(run, "commands/ip-rule-6.txt", "ip", "-6", "rule", "show"),
		Command(run, "commands/ip-link.txt", "ip", "-d", "link", "show"),
		Command(run, "commands/uname.txt", "uname", "-a"),
	}
}

// Smart is smartctl -x for each disk smartctl --scan lists.
func Smart(run Runner) Source {
	return Source{Name: "commands/smartctl-scan.txt", Fn: func(ctx context.Context) ([]byte, error) {
		out, err := run(ctx, "smartctl", "--scan")
		if err != nil {
			return out, fmt.Errorf("smartctl --scan: %w", err)
		}
		var b strings.Builder
		b.WriteString("$ smartctl --scan\n" + string(out))
		for _, l := range strings.Split(string(out), "\n") {
			f := strings.Fields(l)
			if len(f) < 3 || f[0][0] == '#' {
				continue
			}
			// smartctl -x of each disk; -d is the type the scan gave.
			rep, rerr := run(ctx, "smartctl", "-x", "-d", f[2], f[0])
			fmt.Fprintf(&b, "\n$ smartctl -x -d %s %s\n%s", f[2], f[0], rep)
			if rerr != nil {
				fmt.Fprintf(&b, "\n(exit: %v)\n", rerr)
			}
		}
		return []byte(b.String()), nil
	}}
}

// LogFiles are the files in dir changed since the cutoff, each cut to its last maxBytes, except those the
// bundle never holds (the connection log among them).
func LogFiles(dir string, since time.Time, maxBytes int64) []Source {
	var out []Source
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []Source{{Name: "logs/UNREADABLE", Fn: func(context.Context) ([]byte, error) { return nil, err }}}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || e.IsDir() || !info.Mode().IsRegular() || info.ModTime().Before(since) {
			continue
		}
		name := "logs/" + e.Name()
		path := filepath.Join(dir, e.Name())
		out = append(out, Source{Name: name, Fn: func(context.Context) ([]byte, error) {
			f, err := os.Open(path)
			if err != nil {
				return nil, err
			}
			defer f.Close()
			st, err := f.Stat()
			if err != nil {
				return nil, err
			}
			off := int64(0)
			if st.Size() > maxBytes {
				off = st.Size() - maxBytes
			}
			buf := make([]byte, st.Size()-off)
			if _, err := f.ReadAt(buf, off); err != nil && int64(len(buf)) > 0 && err.Error() != "EOF" {
				return nil, err
			}
			return buf, nil
		}})
	}
	return out
}
