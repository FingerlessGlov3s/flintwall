package dhcp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/safefs"
)

// A DHCP client WAN on an HA pair is active-only, with one identity on both boxes (A-394). Its lease
// replicates as dhcpcd's own lease file, the last message the server sent, with the time it was
// written: dhcpcd takes that time as when the lease began. The new active's dhcpcd starts with the
// file in place, so it asks for the same lease at once: INIT-REBOOT with the address on DHCPv4,
// and on DHCPv6 Rebind with the replicated IA_NA and IA_PD, or Confirm when it holds no prefix, as
// dhcpcd chooses (A-652).

func (s *Subsystem) leasePath(iface string, fam int) (string, error) {
	if iface == "" || strings.ContainsAny(iface, `/\`) || iface == "." || iface == ".." || fam != 4 && fam != 6 {
		return "", fmt.Errorf("not a DHCP client's interface: %q, family %d", iface, fam)
	}
	if s.o.DBDir == "" {
		return "", errors.New("dhcpcd's directory isn't set")
	}
	name := iface + ".lease"
	if fam == 6 {
		name += "6"
	}
	return filepath.Join(s.o.DBDir, name), nil
}

// WANLease reads dhcpcd's lease file for a client and when it was written.
func (s *Subsystem) WANLease(iface string, fam int) ([]byte, time.Time, bool) {
	p, err := s.leasePath(iface, fam)
	if err != nil {
		return nil, time.Time{}, false
	}
	// dhcpcd's directory is its user's: a regular file of a lease's size, never through a link (A-1960).
	b, err := safefs.ReadFile(p, maxLease)
	if err != nil || len(b) == 0 {
		return nil, time.Time{}, false
	}
	st, err := os.Lstat(p)
	if err != nil {
		return nil, time.Time{}, false
	}
	return b, st.ModTime(), true
}

// maxLease is the most of a dhcpcd lease file the core reads: a DHCP message, a few KiB at most.
const maxLease = 64 << 10

// PutWANLease writes a lease the peer sent as dhcpcd's lease file, dated when the peer's was, so
// dhcpcd's next start asks for it. While this box's dhcpcd for it runs, the file is its own and
// nothing is written: it reports false.
func (s *Subsystem) PutWANLease(iface string, fam int, data []byte, at time.Time) (bool, error) {
	p, err := s.leasePath(iface, fam)
	if err != nil {
		return false, err
	}
	if _, up := s.proc.Running(Key(iface, fam)); up {
		return false, nil
	}
	if err := os.MkdirAll(s.o.DBDir, 0o755); err != nil {
		return false, err
	}
	// Written whole by a fresh name and renamed, dated on its descriptor, never through a link (A-1960).
	if err := safefs.WriteFileAt(p, data, 0o640, -1, -1, at); err != nil {
		return false, err
	}
	return true, nil
}

// RemoveWANLease removes a lease file the peer let go of, unless this box's dhcpcd runs for it.
func (s *Subsystem) RemoveWANLease(iface string, fam int) error {
	p, err := s.leasePath(iface, fam)
	if err != nil {
		return err
	}
	if _, up := s.proc.Running(Key(iface, fam)); up {
		return nil
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
