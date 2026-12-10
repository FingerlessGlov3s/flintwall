//go:build linux

package logd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Disk searches (A-834): a search reads its files on a thread of its own at SCHED_IDLE with idle I/O
// priority, one at a time, and a follow's look back isn't held to that. Searching has no network
// side, so there's no IPv4 or IPv6 case of its own; the measurements' firewall lines are half of
// each family.

// fwEntry is a firewall line as logd makes one from NFLOG, every third an IPv6 one.
func fwEntry(i int, t time.Time) Entry {
	src, dst, ttl := fmt.Sprintf("192.0.2.%d", i%250+1), fmt.Sprintf("198.51.100.%d", (i/250)%250+1), "ttl"
	if i%2 == 1 {
		src, dst, ttl = fmt.Sprintf("2001:db8:10::%x", i%65000+1), fmt.Sprintf("2001:db8:20::%x", (i/7)%65000+1), "hlim"
	}
	proto, dpt := []string{"tcp", "udp", "tcp"}[i%3], []string{"443", "53", "22"}[i%3]
	return Entry{ID: uint64(i + 1), Time: t, Source: "nflog", Topic: "firewall", Severity: Info, Program: "kernel", Message: "fw",
		Fields: Fields{{"action", "drop"}, {"rule", "deny-iot-to-lan"}, {"zone-pair", "iot->lan"}, {"in", "vlan20"}, {"out", "vlan10"},
			{"proto", proto}, {"src", src}, {"spt", strconv.Itoa(1024 + i%60000)}, {"dst", dst}, {"dpt", dpt}, {"len", "60"},
			{ttl, "63"}, {"flags", "SYN"}, {"ct", "new"}}}
}

// writeLogFiles writes files disk files of about size bytes each, as a disk action named log
// leaves them (log.<files-1> oldest, log the one being written), firewall lines evenly from from to
// to, each file's mtime its last line's. Every 20,000th line has 203.0.113.77 as its destination,
// for a narrow search. It gives how many lines it wrote.
func writeLogFiles(t *testing.T, dir string, files int, size int64, from, to time.Time) int {
	t.Helper()
	os.MkdirAll(dir, 0o750)
	// A line's mean length, to space the times evenly; the file being written takes what's left, so
	// the last line is at to
	var sum int
	for k := 0; k < 600; k++ {
		b, _ := json.Marshal(fwEntry(k, from))
		sum += len(b) + 1
	}
	total := int(int64(files) * size * 600 / int64(sum))
	step := to.Sub(from) / time.Duration(total)
	i := 0
	for n := files - 1; n >= 0; n-- {
		name := filepath.Join(dir, "log")
		if n > 0 {
			name += "." + strconv.Itoa(n)
		}
		f, err := os.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w := bufio.NewWriterSize(f, 1<<20)
		var written int64
		var last time.Time
		for (written < size || n == 0) && i < total {
			last = from.Add(time.Duration(i) * step)
			e := fwEntry(i, last)
			if i%20000 == 10000 {
				e.Fields[8].V = "203.0.113.77"
			}
			b, _ := json.Marshal(e)
			w.Write(append(b, '\n'))
			written += int64(len(b) + 1)
			i++
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
		f.Close()
		os.Chtimes(name, last, last)
	}
	return i
}

// threads are a process's threads by name, with their scheduling policy (5 is SCHED_IDLE) and I/O
// priority class (3 is idle).
type thread struct {
	tid, policy, ioclass int
}

func threads(pid int) map[string][]thread {
	out := map[string][]thread{}
	tasks, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*", pid))
	for _, task := range tasks {
		tid, _ := strconv.Atoi(filepath.Base(task))
		comm, err := os.ReadFile(task + "/comm")
		if err != nil {
			continue
		}
		stat, err := os.ReadFile(task + "/stat")
		if err != nil {
			continue
		}
		s := string(stat)
		rest := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
		if len(rest) < 39 {
			continue
		}
		policy, _ := strconv.Atoi(rest[38]) // field 41, policy
		v, _, _ := unix.Syscall(unix.SYS_IOPRIO_GET, 1, uintptr(tid), 0)
		name := strings.TrimSpace(string(comm))
		out[name] = append(out[name], thread{tid, policy, int(v) >> 13})
	}
	return out
}

// T-LOGD-SEARCH-1: a search's files are read on a thread named log-search at SCHED_IDLE with idle I/O
// priority, in the worker of the privilege split, which has no capabilities; the pipeline thread
// stays at the normal policy beside it (the control that the reading can tell). One search at a
// time: a second read started while the first runs waits, and finishes after it. The control for
// the count of threads: a follow started with the second looks back on a thread of its own, so two
// are seen at once, three if the second hadn't waited; and the follow's live line arrives. On master's code there's no log-search thread.
func TestSearchRunsIdleAndOneAtATime(t *testing.T) {
	needRoot(t)
	bin := logdBinary(t)
	dir, err := os.MkdirTemp("/tmp", "logd-search-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	os.Chmod(dir, 0o755)
	now := time.Now()
	lines := writeLogFiles(t, filepath.Join(dir, "var"), 5, 40<<20, now.Add(-72*time.Hour), now.Add(-time.Minute))
	sock := filepath.Join(dir, "logd.sock")
	cmd := exec.Command(bin, "-user", "64999:64999", "-state-dir", filepath.Join(dir, "state"), "-log-dir", filepath.Join(dir, "var"),
		"-socket", sock, "-dev-log", filepath.Join(dir, "log"), "-kmsg=")
	out := &strings.Builder{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cmd.Process.Signal(syscall.SIGTERM)
		cmd.Wait()
		t.Logf("logd said:\n%s", out)
	}()
	waitFor(t, "the control socket", 5*time.Second, func() bool { _, err := os.Stat(sock); return err == nil })
	cfg := Config{NflogGroup: -1, Revision: 3,
		Actions: []Action{{Name: "disk", Target: "disk", DiskFileName: "log", DiskMaxSize: 64 << 20, DiskFileCount: 5}},
		Rules:   []Rule{{ID: "r", Severity: Debug, Action: "disk", Facility: -1}}}
	cl := NewClient(sock)
	cl.Timeout = 2 * time.Minute
	defer cl.Close()
	if _, err := cl.SetConfig(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	var worker int
	waitFor(t, "the worker", 5*time.Second, func() bool {
		kids, _ := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/children", cmd.Process.Pid, cmd.Process.Pid))
		f := strings.Fields(string(kids))
		if len(f) > 0 {
			worker, _ = strconv.Atoi(f[0])
		}
		return worker != 0
	})

	// Watch the worker's threads throughout
	var mu sync.Mutex
	var seen []thread
	most, pipelineIdle, pipelineSeen := 0, false, false
	stopWatch := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		for {
			select {
			case <-stopWatch:
				return
			default:
			}
			th := threads(worker)
			mu.Lock()
			s := th["log-search"]
			seen = append(seen, s...)
			most = max(most, len(s))
			for _, p := range th["pipeline"] {
				pipelineSeen = true
				if len(s) > 0 && (p.policy == 5 || p.ioclass == 3) {
					pipelineIdle = true
				}
			}
			mu.Unlock()
			time.Sleep(2 * time.Millisecond)
		}
	}()
	searching := func() int { mu.Lock(); defer mu.Unlock(); return most }

	never := Filter{Actions: []string{"disk"}, Text: "no-such-text-anywhere", Limit: 10}
	type res struct {
		n    int
		err  error
		took time.Duration
		at   time.Time
	}
	read := func(c chan res) {
		c2 := NewClient(sock)
		c2.Timeout = 2 * time.Minute
		defer c2.Close()
		start := time.Now()
		es, err := c2.Read(context.Background(), never)
		c <- res{len(es), err, time.Since(start), time.Now()}
	}
	a, b := make(chan res, 1), make(chan res, 1)
	go read(a)
	if !until(20*time.Second, func() bool { return searching() >= 1 }) {
		close(stopWatch)
		<-watched
		t.Fatalf("no log-search thread was seen in the worker while a search of %d lines ran", lines)
	}
	// With the first running: a second read, which waits, and the control, a follow, whose look back has
	// a thread of its own beside the first. Two threads then, three if the second didn't wait.
	go read(b)
	m := marker()
	got := make(chan string, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		err := NewClient(sock).Follow(ctx, Filter{Actions: []string{"disk"}, Text: m}, func(e Entry) { got <- e.Message }, nil)
		if err != nil && ctx.Err() == nil {
			got <- "follow: " + err.Error()
		}
	}()
	beside := until(20*time.Second, func() bool { return searching() >= 2 })
	ra, rb := <-a, <-b
	waiting := searching()
	// The follow's live line, once its look back is done
	time.Sleep(500 * time.Millisecond)
	if err := cl.Submit(context.Background(), []Entry{{Topic: "system", Severity: Warning, Message: m}}, false); err != nil {
		t.Fatal(err)
	}
	var live string
	select {
	case live = <-got:
	case <-time.After(60 * time.Second):
	}
	close(stopWatch)
	<-watched
	st, _ := cl.Status(context.Background())
	mu.Lock()
	idle, notIdle := 0, 0
	for _, s := range seen {
		if s.policy == 5 && s.ioclass == 3 {
			idle++
		} else {
			notIdle++
		}
	}
	after := threads(worker)["log-search"]
	mu.Unlock()
	t.Logf("RESULT %d lines in 5 files of 40 MiB: first search %d found in %v (%v), second %d found in %v (%v), finished %v after the first; log-search threads at once at most %d (the follow beside: %v); samples idle %d, not idle %d; pipeline thread seen %v, idle %v; left after %d; status searches-refused %d, search-priority %q; the follow's live line %q",
		lines, ra.n, ra.took.Round(time.Millisecond), ra.err, rb.n, rb.took.Round(time.Millisecond), rb.err, rb.at.Sub(ra.at).Round(time.Millisecond),
		waiting, beside, idle, notIdle, pipelineSeen, pipelineIdle, len(after), st.SearchesRefused, st.SearchPriority, live)
	if ra.err != nil {
		t.Errorf("the first search: %v", ra.err)
	}
	if notIdle > 0 || idle == 0 {
		t.Errorf("a log-search thread wasn't at SCHED_IDLE with idle I/O priority: %d of %d samples", notIdle, idle+notIdle)
	}
	if !pipelineSeen || pipelineIdle {
		t.Errorf("the control: the pipeline thread seen %v, and idle %v beside a search", pipelineSeen, pipelineIdle)
	}
	if waiting > 2 {
		t.Errorf("%d log-search threads at once: the second read ran beside the first", waiting)
	}
	// The second waited for the first: served after it, or refused past the wait with the reason
	switch {
	case rb.err == nil && rb.at.Before(ra.at):
		t.Errorf("the second search finished before the first")
	case rb.err != nil && (!strings.HasPrefix(rb.err.Error(), "busy: another log search") || st.SearchesRefused != 1):
		t.Errorf("the second search: %v, searches-refused %d", rb.err, st.SearchesRefused)
	}
	if !beside {
		t.Errorf("the control: a follow's look back never had a thread beside the search, so the count can't tell")
	}
	if live != m {
		t.Errorf("the follow's live line: %q", live)
	}
	if st.SearchPriority != "idle" {
		t.Errorf("search-priority %q", st.SearchPriority)
	}
	if len(after) != 0 {
		t.Errorf("%d log-search threads left after the searches", len(after))
	}
}

func procKB(t *testing.T, pid int, key string) int64 {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, key+":") {
			f := strings.Fields(l)
			n, _ := strconv.ParseInt(f[1], 10, 64)
			return n
		}
	}
	t.Fatalf("no %s in /proc/%d/status", key, pid)
	return 0
}

func measuring(t *testing.T) {
	if os.Getenv("LOGD_MEASURE") == "" {
		t.Skip("a measurement: set LOGD_MEASURE=1")
	}
	needRoot(t)
}

// Measurement: what a memory action's line costs, for memory-lines in the catalogue. A logd with a
// memory action of n lines is filled twice over with firewall lines (so the ring is full and has
// been written over), and its resident memory compared with one of a single line filled the same
// way. IPv4 lines, IPv6 lines and half of each.
func TestMeasureMemoryPerLine(t *testing.T) {
	measuring(t)
	rss := func(n int, family string) (int64, int64) {
		p := newProc(t)
		p.start()
		defer p.stop()
		cfg := Config{NflogGroup: -1, Revision: 2, Actions: []Action{{Name: "m", Target: "memory", MemoryLines: n}},
			Rules: []Rule{{ID: "r", Severity: Debug, Action: "m", Facility: -1, Topics: []string{"firewall"}}}}
		p.setConfig(cfg)
		cl := p.client()
		total := max(2*n, 2000)
		for i := 0; i < total; i += 500 {
			var es []Entry
			for j := i; j < min(i+500, total); j++ {
				k := j * 2 // even: IPv4
				switch family {
				case "ipv6":
					k = j*2 + 1
				case "both":
					k = j
				}
				e := fwEntry(k, time.Now())
				e.ID = 0
				es = append(es, e)
			}
			if err := cl.Submit(context.Background(), es, false); err != nil {
				t.Fatal(err)
			}
		}
		waitFor(t, "the ring filled", 30*time.Second, func() bool {
			v, _ := p.action("m")["messages-sent"].(float64)
			return int(v) >= total
		})
		time.Sleep(300 * time.Millisecond)
		pid := p.cmd.Process.Pid
		return procKB(t, pid, "VmRSS"), procKB(t, pid, "VmHWM")
	}
	for _, family := range []string{"ipv4", "ipv6", "both"} {
		base, _ := rss(1, family)
		for _, n := range []int{1000, 65535} {
			r, hwm := rss(n, family)
			t.Logf("RESULT memory-lines %d, %s firewall lines: VmRSS %d KiB, one line's logd %d KiB, so %.0f bytes a line (VmHWM %d KiB)",
				n, family, r, base, float64(r-base)*1024/float64(n-1), hwm)
		}
	}
}

// Measurement: a search over five disk files of 50 MiB of firewall lines, five days of them, with a
// broad filter (every firewall line, the default limit of 1,000), a narrow one (one destination
// address, in 1 line of 20,000), a since of the last hour, and the whole history (every line, the
// most a read gives, 100,000). Each from a cold cache and then a warm one: wall time, the logd
// process's CPU time, and its peak resident memory (VmHWM, reset before each search). Run with
// LOGD_BINARY set to each build to compare.
func TestMeasureSearch(t *testing.T) {
	measuring(t)
	p := newProc(t)
	now := time.Now()
	lines := writeLogFiles(t, p.logs, 5, 50<<20, now.Add(-120*time.Hour), now.Add(-time.Minute))
	p.start()
	p.setConfig(Config{NflogGroup: -1, Revision: 2,
		Actions: []Action{{Name: "disk", Target: "disk", DiskFileName: "log", DiskMaxSize: 64 << 20, DiskFileCount: 5}},
		Rules:   []Rule{{ID: "r", Severity: Debug, Action: "disk", Facility: -1, Topics: []string{"firewall"}}}})
	pid := p.cmd.Process.Pid
	cl := p.client()
	cl.Timeout = 10 * time.Minute
	idle := procKB(t, pid, "VmRSS")
	t.Logf("RESULT %s: %d lines in 5 files of 50 MiB; logd at rest VmRSS %d KiB", p.bin, lines, idle)
	for _, s := range []struct {
		name string
		f    Filter
	}{
		{"broad", Filter{Actions: []string{"disk"}, Topics: []string{"firewall"}}},
		{"narrow", Filter{Actions: []string{"disk"}, Text: "203.0.113.77"}},
		{"last-hour", Filter{Actions: []string{"disk"}, Since: time.Now().Add(-time.Hour)}},
		{"whole-history", Filter{Actions: []string{"disk"}, Limit: 100000}},
	} {
		for _, cache := range []string{"cold", "warm"} {
			if cache == "cold" {
				syscall.Sync()
				os.WriteFile("/proc/sys/vm/drop_caches", []byte("3"), 0o200)
			}
			os.WriteFile(fmt.Sprintf("/proc/%d/clear_refs", pid), []byte("5"), 0o200)
			before := procKB(t, pid, "VmRSS")
			c0 := cpuTicks(pid)
			start := time.Now()
			es, err := cl.Read(context.Background(), s.f)
			took := time.Since(start)
			cpu := float64(cpuTicks(pid)-c0) / 100
			hwm := procKB(t, pid, "VmHWM")
			t.Logf("RESULT %s %s: %d found, %v, %.2f s CPU, VmHWM %d KiB (VmRSS %d KiB before), error %v",
				s.name, cache, len(es), took.Round(time.Millisecond), cpu, hwm, before, err)
			if err != nil {
				t.Errorf("%s: %v", s.name, err)
			}
		}
	}
	st := p.status()
	t.Logf("RESULT status: search-priority %q, search-lines-skipped %d", st.SearchPriority, st.SearchLinesSkipped)
}

// Measurement (A-837): a whole-history read (100,000 lines) over five files of 50 MiB from a reader
// that takes its reply in time, one that takes none of it, and one that takes 64 KiB every 100 ms
// (about 40 s for the whole reply). For each: logd's peak resident memory (VmHWM, reset first), how
// long until the reply ended and how much of it came, and read-replies-cut. With the stalled reader
// holding its reply, a narrow read is asked for after 1 s: when it's served says whether the turn was
// held. Run with LOGD_BINARY set to each build to compare.
func TestMeasureSlowReader(t *testing.T) {
	measuring(t)
	p := newProc(t)
	now := time.Now()
	lines := writeLogFiles(t, p.logs, 5, 50<<20, now.Add(-120*time.Hour), now.Add(-time.Minute))
	p.start()
	p.setConfig(Config{NflogGroup: -1, Revision: 2,
		Actions: []Action{{Name: "disk", Target: "disk", DiskFileName: "log", DiskMaxSize: 64 << 20, DiskFileCount: 5}},
		Rules:   []Rule{{ID: "r", Severity: Debug, Action: "disk", Facility: -1, Topics: []string{"firewall"}}}})
	pid := p.cmd.Process.Pid
	t.Logf("RESULT %s: %d lines in 5 files of 50 MiB; logd at rest VmRSS %d KiB", p.bin, lines, procKB(t, pid, "VmRSS"))
	ask := []byte(`{"id":1,"op":"read","filter":{"actions":["disk"],"limit":100000}}` + "\n")
	for _, reader := range []string{"in-time", "stalled", "64KiB-per-100ms"} {
		os.WriteFile(fmt.Sprintf("/proc/%d/clear_refs", pid), []byte("5"), 0o200)
		c, err := net.Dial("unix", p.sock)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if _, err := c.Write(ask); err != nil {
			t.Fatal(err)
		}
		// A narrow read beside it, after 1 s
		type res struct {
			n    int
			err  error
			took time.Duration
		}
		narrow := make(chan res, 1)
		go func() {
			time.Sleep(time.Second)
			cl := NewClient(p.sock)
			cl.Timeout = 2 * time.Minute
			defer cl.Close()
			s := time.Now()
			es, err := cl.Read(context.Background(), Filter{Actions: []string{"disk"}, Text: "203.0.113.77"})
			narrow <- res{len(es), err, time.Since(s)}
		}()
		// The reply is one line, its only newline at its end; logd keeps the connection after it, and
		// closes it on a reply it cut off
		var got int64
		whole := false
		buf := make([]byte, 64<<10)
		take := func(pause time.Duration) {
			for {
				n, err := c.Read(buf)
				got += int64(n)
				if n > 0 && bytes.IndexByte(buf[:n], '\n') >= 0 {
					whole = true
					return
				}
				if err != nil {
					return
				}
				time.Sleep(pause)
			}
		}
		c.SetReadDeadline(time.Now().Add(150 * time.Second))
		switch reader {
		case "in-time":
			take(0)
		case "stalled":
			// Nothing read until logd cuts it off, or 60 s
			for time.Since(start) < 60*time.Second {
				time.Sleep(200 * time.Millisecond)
				if p.status().ReadRepliesCut > 0 {
					break
				}
			}
			take(0)
		default:
			take(100 * time.Millisecond)
		}
		took := time.Since(start)
		hwm := procKB(t, pid, "VmHWM")
		c.Close()
		nr := <-narrow
		st := p.status()
		t.Logf("RESULT %s: the reply ended after %v with %d bytes, whole %v; VmHWM %d KiB; read-replies-cut %d; the narrow read beside it: %d found in %v, error %v",
			reader, took.Round(time.Millisecond), got, whole, hwm, st.ReadRepliesCut, nr.n, nr.took.Round(time.Millisecond), nr.err)
	}
}

// Measurement, for test/lab/throughput/logsearch.sh on the router VM: five files of 50 MiB of
// firewall lines, then whole-history searches (the most a read gives, 100,000) one after another for
// LOGD_SEARCH_SECS seconds, each said with its time, from a logd of its own (LOGD_BINARY: the build
// with SCHED_IDLE, or one built without, to compare). "searching from" says the files are written and
// the searches have begun, so the forwarding probes can start.
func TestMeasureSearchLoad(t *testing.T) {
	measuring(t)
	secs, _ := strconv.Atoi(os.Getenv("LOGD_SEARCH_SECS"))
	if secs <= 0 {
		t.Skip("set LOGD_SEARCH_SECS")
	}
	p := newProc(t)
	now := time.Now()
	lines := writeLogFiles(t, p.logs, 5, 50<<20, now.Add(-120*time.Hour), now.Add(-time.Minute))
	p.start()
	p.setConfig(Config{NflogGroup: -1, Revision: 2,
		Actions: []Action{{Name: "disk", Target: "disk", DiskFileName: "log", DiskMaxSize: 64 << 20, DiskFileCount: 5}},
		Rules:   []Rule{{ID: "r", Severity: Debug, Action: "disk", Facility: -1, Topics: []string{"firewall"}}}})
	cl := p.client()
	cl.Timeout = 10 * time.Minute
	pid := p.cmd.Process.Pid
	t.Logf("RESULT searching from %d (%s): %d lines in 5 files of 50 MiB", time.Now().Unix(), p.bin, lines)
	end := time.Now().Add(time.Duration(secs) * time.Second)
	n := 0
	c0 := cpuTicks(pid)
	for time.Now().Before(end) {
		start := time.Now()
		es, err := cl.Read(context.Background(), Filter{Actions: []string{"disk"}, Limit: 100000})
		n++
		t.Logf("RESULT search %d: %d found in %v, error %v", n, len(es), time.Since(start).Round(time.Millisecond), err)
	}
	st := p.status()
	t.Logf("RESULT searching until %d: %d searches, %.1f s of logd's CPU, search-priority %q", time.Now().Unix(), n,
		float64(cpuTicks(pid)-c0)/100, st.SearchPriority)
}
