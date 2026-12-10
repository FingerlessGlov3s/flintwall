package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"flintwall.org/flintwall/internal/doh"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/safefs"
	"flintwall.org/flintwall/internal/schema"
)

// The DoH forwarder (A-309) is flintwalld run as `doh-forwarder`, a process of its own in its own
// session, as unbound is, so a restart of the core leaves both answering. It runs as unbound's user,
// on loopback, from a config file the core writes whole. A changed config restarts it, which costs
// unbound one retry: its cache answers meanwhile.

// dohOp carries what the forwarder needs at start: its config, and the CA bundle copied first.
type dohOp struct{ Rendered }

// dohActual is the forwarder's config file and its pid, 0 if it isn't running.
func (s *Subsystem) dohActual() (string, int) {
	conf := ""
	if b, err := os.ReadFile(s.o.DoHFile()); err == nil {
		conf = string(b)
	}
	return conf, s.dohPID()
}

// dohPID is the forwarder's pid from its file, if that process is still the forwarder.
func (s *Subsystem) dohPID() int {
	b, err := os.ReadFile(s.o.DoHPID())
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if pid <= 0 {
		return 0
	}
	cmd, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || !strings.Contains(string(cmd), "doh-forwarder") || !strings.Contains(string(cmd), s.o.DoHFile()) {
		return 0
	}
	return pid
}

// planDoH puts the forwarder's start ahead of unbound's ops, so unbound's root forward has
// something to ask, and its stop after them.
func (s *Subsystem) planDoH(d Desired, a Actual, ops []recon.Op) []recon.Op {
	want := d.Enabled && d.DoH != ""
	switch {
	case want && (a.DoHPID == 0 || a.DoH != d.DoH):
		detail := "the DoH forwarder starts on loopback"
		if a.DoHPID != 0 {
			detail = "the DoH forwarder restarts with its new config: unbound's cache answers meanwhile"
		}
		return append([]recon.Op{{Kind: "doh-start", Object: "doh-forwarder", Detail: detail, Impact: schema.Restart, Data: dohOp{d.Rendered}}}, ops...)
	case !want && a.DoHPID != 0:
		return append(ops, recon.Op{Kind: "doh-stop", Object: "doh-forwarder", Detail: "no doh-upstream", Impact: schema.Restart})
	}
	return ops
}

func (s *Subsystem) stopDoH() {
	pid := s.dohPID()
	if pid == 0 {
		return
	}
	if p, err := os.FindProcess(pid); err == nil {
		p.Signal(syscall.SIGTERM)
	}
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	os.Remove(s.o.DoHPID())
}

// startDoH writes the config, stops any forwarder there is, and starts one, waiting until it
// answers on TCP.
func (s *Subsystem) startDoH(ctx context.Context, conf string) error {
	if err := os.MkdirAll(s.o.Dir, 0o755); err != nil {
		return err
	}
	if err := writeAtomic(s.o.DoHFile(), []byte(conf)); err != nil {
		return err
	}
	c, err := doh.Load(s.o.DoHFile())
	if err != nil {
		return err
	}
	s.stopDoH()
	self := s.o.Self
	if self == "" {
		if self, err = os.Executable(); err != nil {
			return err
		}
	}
	pid, err := spawnDoH(self, s.o.DoHFile(), s.o.Dir+"/doh.log", s.o.User)
	if err != nil {
		return fmt.Errorf("the DoH forwarder didn't start: %w", err)
	}
	if err := os.WriteFile(s.o.DoHPID(), []byte(strconv.Itoa(pid)+"\n"), 0o644); err != nil {
		return err
	}
	for i := 0; i < 100; i++ {
		if conn, err := net.DialTimeout("tcp", c.Listen[0], 100*time.Millisecond); err == nil {
			conn.Close()
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		time.Sleep(30 * time.Millisecond)
	}
	return errors.New("the DoH forwarder started, and never answered on " + c.Listen[0] + ": " + lastLine(readFile(s.o.Dir+"/doh.log")))
}

// readFile is the end of a log: the forwarder's file grows with what it logs, so only a bounded tail
// is read.
func readFile(p string) string {
	b, _ := safefs.ReadTail(p, 16<<10)
	return string(b)
}

// dohStatus is the forwarder's state and the last thing it logged.
func (s *Subsystem) dohStatus(want bool) string {
	pid := s.dohPID()
	log := strings.TrimSpace(lastLine(readFile(s.o.Dir + "/doh.log")))
	switch {
	case pid != 0 && log != "":
		return fmt.Sprintf("running, pid %d; last logged: %s", pid, log)
	case pid != 0:
		return fmt.Sprintf("running, pid %d", pid)
	case want:
		return "not running, though doh-upstream is set: " + log
	}
	return "stopped"
}
