package ha

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"flintwall.org/flintwall/internal/ha/keepalived"
)

// The keepalived and conntrackd an earlier run of the core left running (A-775). keepalived writes
// its FIFO only on a transition, so a core that restarts beside a running keepalived would know
// every instance as init: the role standby, the gate closed every 5 s on a box that's forwarding,
// the active-only list stopped, and the status empty. So the first look at the world asks
// keepalived for its state with SIGUSR1, reads the dump it writes, and adopts it: no transition
// happened, so no step runs. conntrackd's start is read from its process, for takeover-ready.

func (s *Subsystem) dumpFile() string { return filepath.Join(s.o.RunDir, "keepalived.data") }

// adopt runs once, at the first of Actual, Role, Poll or Status.
func (s *Subsystem) adopt() {
	s.adoptMu.Lock()
	defer s.adoptMu.Unlock()
	if s.adopted {
		return
	}
	s.adopted = true
	now := s.o.Now()
	if pid := s.conntrackdDaemon().PID(); pid != 0 {
		s.mu.Lock()
		s.conntrackdStarted = now
		if t := procStarted(pid); !t.IsZero() && t.Before(now) {
			s.conntrackdStarted = t
		}
		s.ct.pid, s.ct.upSince = pid, s.conntrackdStarted
		s.mu.Unlock()
	}
	dm := s.keepalivedDaemon(false)
	if dm.PID() == 0 {
		return
	}
	states, err := s.readDump(dm)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.adoption = fmt.Sprintf("; running before this core started, and its state couldn't be read: %v", err)
		s.o.Log.Error("ha: keepalived was running, and its state can't be read: the role stays unknown until its next transition", "err", err)
		return
	}
	s.machine.Adopt(states, now)
	s.adoption = fmt.Sprintf("; running before this core started, its state read from its dump at %s: %d instances", now.UTC().Format(time.RFC3339), len(states))
	s.o.Log.Info("ha: adopted the running keepalived's state", "states", states, "role", s.machine.Role())
}

// readDump asks keepalived for its dump and reads it. The file is the one keepalived.conf names
// (state_dump_file) and nothing else: keepalived's own default is in /tmp, which any local user can
// write, and a file there is not evidence of keepalived's state.
func (s *Subsystem) readDump(dm Daemon) (map[string]string, error) {
	f := s.dumpFile()
	var before time.Time
	if fi, err := os.Stat(f); err == nil {
		before = fi.ModTime()
	}
	if err := dm.Signal("USR1"); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if fi, err := os.Stat(f); err == nil && fi.ModTime().After(before) {
			// keepalived writes it at once; a moment more, so a dump being written is read whole.
			time.Sleep(100 * time.Millisecond)
			data, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			states := keepalived.ParseDump(string(data))
			if len(states) == 0 {
				return nil, fmt.Errorf("%s names no instance", f)
			}
			return states, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("no dump in %s within 3 s of SIGUSR1", f)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// adoptionText is keepalived-state's note on adoption, under s.mu.
func (s *Subsystem) adoptionText() string { return s.adoption }
