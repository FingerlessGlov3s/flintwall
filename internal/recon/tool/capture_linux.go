//go:build linux

package tool

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/safefs"
	"golang.org/x/sys/unix"
)

// DefaultBandwidthUser is the account iperf3 runs as when none is set: one of its own, with no
// capabilities and no files, so a fault in iperf3 does not reach the saved captures the capture
// user owns (A-2378). An image without it falls back to the capture user, unless that is one of the
// helper users whose output the firewall drops (A-2378).
const DefaultBandwidthUser = "flintiperf"

// userLookup reads an account by name; tests replace it.
var userLookup = user.Lookup

// cred is the capture user.
type cred struct{ uid, gid uint32 }

// captureCred looks the capture user up. Root is refused: a capture that ran as root would be the
// thing the design exists to avoid.
func (s *Subsystem) captureCred() (*cred, error) {
	if s.o.RunAsSelf {
		s.ownerUID.Store(-1)
		return nil, nil
	}
	c, err := lookupCred(s.o.CaptureUser, "the capture user", "a capture would not be unprivileged")
	if err != nil {
		return nil, recon.Refused("E-CAPTURE-7", "E-CAPTURE-7: %v", err)
	}
	s.ownerUID.Store(int64(c.uid))
	return c, nil
}

// lookupCred reads an account by name, or as uid:gid as the connection log's user takes it (for a lab
// with no such account). Root is refused.
func lookupCred(name, what, consequence string) (*cred, error) {
	uidText, gidText := "", ""
	if a, b, ok := strings.Cut(name, ":"); ok {
		uidText, gidText = a, b
	} else {
		u, err := userLookup(name)
		if err != nil {
			return nil, fmt.Errorf("%s %s isn't on this box: %w", what, name, err)
		}
		uidText, gidText = u.Uid, u.Gid
	}
	uid, err1 := strconv.ParseUint(uidText, 10, 32)
	gid, err2 := strconv.ParseUint(gidText, 10, 32)
	if err1 != nil || err2 != nil || uid == 0 || gid == 0 {
		return nil, fmt.Errorf("%s %s is root or has no usable ids, so %s", what, name, consequence)
	}
	return &cred{uint32(uid), uint32(gid)}, nil
}

// bandwidthCred is the account iperf3 runs as, for the bandwidth server and test: the one set for it,
// flintiperf when none is, and the capture user only when the image has no flintiperf (A-2378). Never
// root, and no account is an error, not a fallback to the core's own rights. A flintiperf that is
// there but unusable is an error too: only an account that is not there falls back. An account whose
// output the firewall drops (a helper user) is an error, set or fallen back to (A-2378).
func (s *Subsystem) bandwidthCred() (*cred, error) {
	if s.o.RunAsSelf {
		return nil, nil
	}
	name := s.o.BandwidthUser
	if name == "" {
		name = DefaultBandwidthUser
	}
	c, err := lookupCred(name, "the account iperf3 runs as,", "iperf3 would not be unprivileged")
	var unknown user.UnknownUserError
	if errors.As(err, &unknown) && name == DefaultBandwidthUser && s.o.CaptureUser != "" {
		c, err = lookupCred(s.o.CaptureUser, "the account iperf3 runs as,", "iperf3 would not be unprivileged")
	}
	if err != nil {
		return nil, recon.Refused("E-BANDWIDTH-1", "E-BANDWIDTH-1: %v", err)
	}
	// A helper user's output is dropped by the firewall (A-3043), so iperf3 run as one would open its
	// port and answer nothing: refused, whether it was set or is the capture user fallen back to (A-2378).
	if h, ok := nft.HelperByUID(int(c.uid)); ok {
		return nil, recon.Refused("E-BANDWIDTH-1", "E-BANDWIDTH-1: the account iperf3 would run as has uid %d, the %s helper's, whose traffic the firewall drops, so iperf3 would not be reachable; set --bandwidth-user to an account of its own", c.uid, h)
	}
	return c, nil
}

// dropPlain makes the command run as that account with no capabilities, in a process group of its
// own, with an empty environment and from the root directory. iperf3 parses what its peer sends.
func (s *Subsystem) dropPlain(cmd *exec.Cmd, c *cred) {
	if c == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: c.uid, Gid: c.gid},
		Setpgid:    true,
	}
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	cmd.Dir = "/"
}

// drop makes the command run as the capture user, with CAP_NET_RAW as its only capability, in a
// process group of its own.
func (s *Subsystem) drop(cmd *exec.Cmd, c *cred) {
	if c == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: c.uid, Gid: c.gid},
		AmbientCaps: []uintptr{unix.CAP_NET_RAW},
		Setpgid:     true,
	}
}

// niceDown makes a capture yield to forwarding.
func niceDown(pid int) { _ = unix.Setpriority(unix.PRIO_PROCESS, pid, 10) }

func freeSpace(dir string) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

// owner is the capture user's uid, or -1 where files aren't checked for it, or -2 when the capture
// user can't be resolved, which refuses every file (never root's uid by default). It is looked up on
// first use, not only when a capture starts, so saved captures can be listed after a restart.
func (s *Subsystem) owner() int {
	if v := s.ownerUID.Load(); v != 0 {
		return int(v)
	}
	if _, err := s.captureCred(); err != nil {
		return -2
	}
	return int(s.ownerUID.Load())
}

// openNoFollow opens a regular file the capture user owns, never through a symbolic link: its
// directory is the capture user's, so a name there is not to be trusted.
func openNoFollow(path string, owner int) (*os.File, int64, error) {
	if owner < -1 {
		return nil, 0, errors.New("the capture user is not known")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, err
	}
	f := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		f.Close()
		return nil, 0, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		f.Close()
		return nil, 0, errors.New("not a regular file")
	}
	if owner >= 0 && int(st.Uid) != owner {
		f.Close()
		return nil, 0, errors.New("not the capture user's file")
	}
	return f, st.Size, nil
}

func readFileNoFollow(path string, max int64, owner int) ([]byte, error) {
	f, size, err := openNoFollow(path, owner)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if size > max {
		return nil, errors.New("too large")
	}
	return io.ReadAll(io.LimitReader(f, max))
}

func writeFileNoFollow(path string, b []byte, owner int) error {
	if owner < -1 {
		return errors.New("the capture user is not known")
	}
	// A fresh file renamed over the name, so a FIFO, a link or another account's file left at it is
	// replaced and never opened or truncated. A process that is not root can't hand the
	// file to the capture user; that is left as it was, the caller's own.
	err := safefs.WriteFile(path, b, 0o600, owner, owner)
	if owner >= 0 && errors.Is(err, unix.EPERM) {
		err = safefs.WriteFile(path, b, 0o600, -1, -1)
	}
	return err
}

func sha256File(f *os.File) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, 0, 1<<62)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
