//go:build linux

package logd

// The paths of the worker's system call list that the other tests do not make with the filter on: a
// collector named, not addressed (musl's resolver and /etc/hosts), over TLS and over both families, a
// name that does not resolve, a spool turned off (a directory tree removed), and the worker's
// uptime and memory limit in status. Each runs the shipped command split in two, as the image does,
// so the filter is the real one and a call outside it ends the worker: the test then sees a changed
// worker, a restart counted, or a message that never arrives. Root, and LOGD_BINARY, as the package's
// other process tests (test/lab/run-logd-tests.sh). test/lab/logd-seccomp-calls.sh runs them under the
// logging build as well, which names any call outside the list.

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// splitProc is a logd started as the image starts it: a parent that drops to another uid, and a worker
// behind the filter.
func splitProc(t *testing.T, extra ...string) *proc {
	t.Helper()
	needRoot(t)
	p := newProc(t, append([]string{"-user=64999:64999"}, extra...)...)
	p.start()
	waitFor(t, "a worker", 5*time.Second, func() bool { return p.worker() != 0 })
	return p
}

// worker is the parent's child, or 0.
func (p *proc) worker() int {
	tasks, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/children", p.cmd.Process.Pid))
	for _, task := range tasks {
		kids, _ := os.ReadFile(task)
		if f := strings.Fields(string(kids)); len(f) > 0 {
			var c int
			fmt.Sscan(f[0], &c)
			return c
		}
	}
	return 0
}

// lived says the worker is the one it was and no restart was counted: no call outside the list.
func (p *proc) lived(worker int, what string) {
	p.t.Helper()
	st := p.status()
	if w := p.worker(); w != worker || st.WorkerRestarts != 0 {
		p.t.Fatalf("%s: the worker %d is now %d, restarts %d, last exit %q: %s", what, worker, w, st.WorkerRestarts, st.WorkerLastExit, p.out)
	}
}

// A collector given by name: logd looks it up (the worker's resolver reads /etc/hosts) and the lines
// arrive (localhost is IPv4 and localhost6 is IPv6 in a box's hosts file), over TCP and over TLS with the name the certificate has, on IPv4 and on IPv6. The control:
// the same collector by address, which the other tests make.
func TestP6CollectorByName(t *testing.T) {
	caPEM, cert := testCA(t, "collector.example.net")
	for _, tc := range []struct {
		name, network, remote string
		tls                   bool
	}{
		{"tcp by address, the control", "tcp4", "", false},
		{"tcp, IPv4, by name", "tcp4", "localhost", false},
		{"tcp, IPv6, by name", "tcp6", "localhost6", false},
		{"tls, IPv4, by name", "tcp4", "localhost", true},
		{"tls, IPv6, by name", "tcp6", "localhost6", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &collector{t: t, network: tc.network}
			a := Action{QueueSize: 1000}
			if tc.tls {
				c.tlsConf = &tls.Config{Certificates: []tls.Certificate{cert}}
				a.Protocol, a.CAPEM, a.TLSServerName, a.CheckCertificate = "tls", caPEM, "collector.example.net", true
			}
			c.start()
			t.Cleanup(c.stop)
			p := splitProc(t)
			worker := p.worker()
			cfg := remoteConfig(c, a)
			if tc.remote != "" {
				cfg.Actions[0].Remote = tc.remote
			}
			p.setConfig(cfg)
			m := marker()
			if err := p.client().Submit(context.Background(), []Entry{{Topic: "system", Severity: Info, Program: "test", Message: m}}, false); err != nil {
				t.Fatal(err)
			}
			if got := c.wait(1, hasText(m), 10*time.Second); len(got) != 1 {
				t.Fatalf("the line did not arrive: %v, %s", p.action("collector"), p.out)
			}
			p.lived(worker, tc.name)
		})
	}
}

// A collector name that does not resolve: the lookup goes to the resolver (the name server over UDP, or
// nothing to ask), fails, is said in the action's status, and the worker lives and goes on writing to disk.
// The control is the disk action taking the line.
func TestP6CollectorNameThatDoesNotResolve(t *testing.T) {
	c := &collector{t: t, network: "tcp4"}
	c.start()
	t.Cleanup(c.stop)
	p := splitProc(t)
	worker := p.worker()
	cfg := remoteConfig(c, Action{QueueSize: 100})
	cfg.Actions[0].Remote = "collector.invalid"
	p.setConfig(cfg)
	m := marker()
	if err := p.client().Submit(context.Background(), []Entry{{Topic: "system", Severity: Info, Program: "test", Message: m}}, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the lookup's failure said", 20*time.Second, func() bool {
		e, _ := p.action("collector")["last-error"].(string)
		return e != ""
	})
	es, err := p.client().Read(context.Background(), Filter{Actions: []string{"disk"}, Text: m})
	if err != nil || len(es) != 1 {
		t.Fatalf("control: the disk action has %d lines of it, %v", len(es), err)
	}
	p.lived(worker, "an unresolvable name")
}

// A spool turned off: its directory tree is removed by the worker (remove_dir_all, an openat and
// unlinkat sweep) and it goes on sending from memory. The control: the directory exists while the spool is on.
func TestP6SpoolTurnedOff(t *testing.T) {
	c := &collector{t: t, network: "tcp4"}
	c.start()
	t.Cleanup(c.stop)
	p := splitProc(t)
	worker := p.worker()
	p.setConfig(remoteConfig(c, Action{QueueToDisk: true, QueueDiskMax: 32 << 20}))
	spool := filepath.Join(p.logs, "spool", "collector")
	if err := p.client().Submit(context.Background(), longEntries(0, 50), false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the spool made", 10*time.Second, func() bool { _, err := os.Stat(spool); return err == nil })
	if got := c.wait(1, hasText("message 0 "), 10*time.Second); len(got) != 1 {
		t.Fatalf("the first line did not arrive: %v", p.action("collector"))
	}
	p.setConfig(remoteConfig(c, Action{QueueToDisk: false}))
	waitFor(t, "the spool removed", 10*time.Second, func() bool { _, err := os.Stat(spool); return os.IsNotExist(err) })
	m := marker()
	if err := p.client().Submit(context.Background(), []Entry{{Topic: "system", Severity: Info, Program: "test", Message: m}}, false); err != nil {
		t.Fatal(err)
	}
	if got := c.wait(1, hasText(m), 10*time.Second); len(got) != 1 {
		t.Fatalf("a line after the spool went did not arrive: %v", p.action("collector"))
	}
	p.lived(worker, "a spool turned off")
}

// TestP6StatusUptimeAndMemoryLimit is in memlimit_linux_test.go, in the outside test package, so it
// reads the limit from the schema's own formula.

// Measurement: what a line queued for a collector that has stopped reading costs the worker,
// for what the memory limit is compared with. A remote action with a queue of n lines, a collector
// that accepts and never reads, and 2n firewall lines submitted (so the queue is full and has dropped
// the oldest); the process's resident memory is compared with one that queued a single line.
func TestMeasureRemoteQueuePerLine(t *testing.T) {
	measuring(t)
	rss := func(n int) (int64, int64) {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		var held []net.Conn
		var mu sync.Mutex
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				mu.Lock()
				held = append(held, c)
				mu.Unlock()
			}
		}()
		defer func() {
			l.Close()
			mu.Lock()
			for _, c := range held {
				c.Close()
			}
			mu.Unlock()
		}()
		_, port, _ := net.SplitHostPort(l.Addr().String())
		pn, _ := strconv.Atoi(port)
		p := newProc(t)
		p.start()
		defer p.stop()
		cfg := Config{NflogGroup: -1, Revision: 2, Actions: []Action{{Name: "r", Target: "remote", Remote: "127.0.0.1", RemotePort: pn,
			Protocol: "tcp", Format: "rfc5424", QueueSize: n}},
			Rules: []Rule{{ID: "r", Severity: Debug, Action: "r", Facility: -1, Topics: []string{"firewall"}}}}
		p.setConfig(cfg)
		cl := p.client()
		total := max(2*n, 2000)
		for i := 0; i < total; i += 500 {
			var es []Entry
			for j := i; j < min(i+500, total); j++ {
				e := fwEntry(j, time.Now())
				e.ID = 0
				es = append(es, e)
			}
			if err := cl.Submit(context.Background(), es, false); err != nil {
				t.Fatal(err)
			}
		}
		waitFor(t, "the queue full", 60*time.Second, func() bool {
			q, _ := p.action("r")["queued"].(float64)
			return int(q) >= min(n, total)-5000
		})
		time.Sleep(500 * time.Millisecond)
		pid := p.cmd.Process.Pid
		return procKB(t, pid, "VmRSS"), procKB(t, pid, "VmHWM")
	}
	base, _ := rss(1)
	for _, n := range []int{10000, 100000, 300000} {
		r, hwm := rss(n)
		t.Logf("RESULT remote queue-size %d, firewall lines: VmRSS %d KiB, one line's logd %d KiB, so %.0f bytes a queued line (VmHWM %d KiB)",
			n, r, base, float64(r-base)*1024/float64(n-1), hwm)
	}
}
