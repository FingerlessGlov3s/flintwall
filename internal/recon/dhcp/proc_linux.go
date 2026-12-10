//go:build linux

package dhcp

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/safefs"
)

// proc runs one dhcpcd per instance, each in its own process group, so a restart of the core
// leaves them, and their leases, alone. Its own pid file per instance lets a restarted core
// find them again.
type proc struct {
	o    Options
	mu   sync.Mutex
	mine map[string]*exec.Cmd
	// stopping marks instances being stopped on purpose, whose exit isn't news.
	stopping map[string]bool
}

func newProc(o Options) Proc {
	return &proc{o: o, mine: map[string]*exec.Cmd{}, stopping: map[string]bool{}}
}

func (p *proc) pidFile(key string) string {
	return filepath.Join(p.o.Paths.RunDir, "dhcpcd-"+strings.ReplaceAll(key, "/", "-")+".pid")
}

// isOurs says whether a pid from our own pid file is still dhcpcd. dhcpcd retitles itself, so its
// command line no longer names the file it was started with: the program is what's checked.
func isOurs(pid int, _ string) bool {
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	return err == nil && strings.HasPrefix(filepath.Base(exe), "dhcpcd")
}

// Running implements Proc.
func (p *proc) Running(key string) (int, bool) {
	b, err := os.ReadFile(p.pidFile(key))
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	if syscall.Kill(pid, 0) != nil || !isOurs(pid, p.o.Paths.ConfFile(key)) {
		// We started it and it's gone, however it went: whatever it left is cleared, and said.
		p.reap(key, "its process is gone")
		os.Remove(p.pidFile(key))
		os.Remove(p.pidFile(key) + ".ifindex")
		return 0, false
	}
	return pid, true
}

// ownDir is where dhcpcd keeps its own pid file and control socket for each instance.
func (p *proc) ownDir() string {
	if p.o.OwnRunDir != "" {
		return p.o.OwnRunDir
	}
	return "/run/dhcpcd"
}

// reap removes the pid file and control socket dhcpcd itself keeps for an instance
// (<interface>-<family>.pid and .sock) when they belong to nobody: dhcpcd removes them only on
// a clean exit, so one that was killed leaves them. The pid in a stale file may since belong to
// another process, which dhcpcd -k would then wait on for as long as it lives. They stay when the
// pid is a running dhcpcd, whose they are. What it removed is logged.
func (p *proc) reap(key, why string) {
	iface, fam := SplitKey(key)
	base := filepath.Join(p.ownDir(), fmt.Sprintf("%s-%d", iface, fam))
	if b, err := os.ReadFile(base + ".pid"); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 &&
			syscall.Kill(pid, 0) == nil && isOurs(pid, "") {
			return
		}
	}
	var gone []string
	for _, ext := range []string{".pid", ".sock"} {
		if err := os.Remove(base + ext); err == nil {
			gone = append(gone, filepath.Base(base+ext))
		}
	}
	if len(gone) > 0 && p.o.Log != nil {
		p.o.Log.Warn("removed files dhcpcd left behind", "instance", key, "files", strings.Join(gone, ","), "why", why)
	}
}

// Start implements Proc.
func (p *proc) Start(in Instance) error {
	// Leftovers of an earlier dhcpcd for this interface and family that nobody is running.
	p.reap(in.Key, "found before starting")
	conf := p.o.Paths.ConfFile(in.Key)
	cmd := exec.Command(p.o.Dhcpcd, fmt.Sprintf("-%d", in.Fam), "-B", "-f", conf, in.Iface)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdin = nil
	// What dhcpcd says goes to its logfile. Anything before that, such as a bad option, comes here.
	errf, err := os.OpenFile(p.o.Paths.LogFile(in.Key)+".err", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = errf, errf
	if err := cmd.Start(); err != nil {
		errf.Close()
		return err
	}
	if err := os.WriteFile(p.pidFile(in.Key), []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o600); err != nil {
		cmd.Process.Kill()
		errf.Close()
		return err
	}
	// The interface it started on, so an instance whose interface has since been made again, as
	// a PPP session's is on every reconnect, is known: dhcpcd lets go of it and never takes it up.
	os.WriteFile(p.pidFile(in.Key)+".ifindex", []byte(strconv.Itoa(p.IfIndex(in.Iface))+"\n"), 0o600)
	p.mu.Lock()
	p.mine[in.Key] = cmd
	delete(p.stopping, in.Key)
	p.mu.Unlock()
	go func() {
		cmd.Wait()
		errf.Close()
		p.mu.Lock()
		quiet := p.stopping[in.Key]
		if p.mine[in.Key] == cmd {
			delete(p.mine, in.Key)
		}
		p.mu.Unlock()
		if !quiet && p.o.OnExit != nil {
			p.o.OnExit(in.Key)
		}
	}()
	return nil
}

// Stop implements Proc. dhcpcd ends on SIGTERM with no release.
func (p *proc) Stop(key string) error {
	pid, ok := p.Running(key)
	p.mu.Lock()
	p.stopping[key] = true
	p.mu.Unlock()
	if !ok {
		os.Remove(p.pidFile(key))
		p.reap(key, "stopped with nothing running")
		return nil
	}
	syscall.Kill(-pid, syscall.SIGTERM)
	syscall.Kill(pid, syscall.SIGTERM)
	for i := 0; i < 100; i++ {
		if syscall.Kill(pid, 0) != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	killed := syscall.Kill(pid, 0) == nil
	if killed {
		p.o.Log.Warn("dhcpcd did not end on SIGTERM and was killed", "instance", key, "pid", pid)
		syscall.Kill(-pid, syscall.SIGKILL)
		syscall.Kill(pid, syscall.SIGKILL)
		for i := 0; i < 40 && syscall.Kill(pid, 0) == nil; i++ {
			time.Sleep(50 * time.Millisecond)
		}
	}
	os.Remove(p.pidFile(key))
	os.Remove(p.pidFile(key) + ".ifindex")
	if killed {
		p.reap(key, "killed")
	}
	return nil
}

// Quiet implements Proc.
func (p *proc) Quiet(key string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopping[key] = true
}

// Control implements Proc: dhcpcd -n or -k for one instance, through its control socket.
func (p *proc) Control(ctx context.Context, fam int, iface, flag string) error {
	out, err := exec.CommandContext(ctx, p.o.Dhcpcd, fmt.Sprintf("-%d", fam), flag, iface).CombinedOutput()
	if err != nil {
		return fmt.Errorf("dhcpcd %s: %v: %s", flag, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// HasIface implements Proc.
func (p *proc) HasIface(name string) bool {
	_, err := netlink.LinkByName(name)
	return err == nil
}

// IfIndex implements Proc.
func (p *proc) IfIndex(name string) int {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return 0
	}
	return l.Attrs().Index
}

// StartedOn implements Proc: the index Start wrote beside the pid file.
func (p *proc) StartedOn(key string) int {
	b, err := os.ReadFile(p.pidFile(key) + ".ifindex")
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// Defaults implements Proc: which interfaces have an IPv6 default route, in any table. It runs every
// two seconds, so only the default routes of the dump are parsed: on a box with a full IPv6 table the
// rest is hundreds of thousands of routes (A-1658). A dump that keeps running into a change, or fails,
// answers none, as it did.
func (p *proc) Defaults() map[string]bool {
	out := map[string]bool{}
	idx, err := defaultIfindexes6()
	if err != nil {
		return out
	}
	names := map[int]string{}
	links, _ := netlink.LinkList()
	for _, l := range links {
		names[l.Attrs().Index] = l.Attrs().Name
	}
	for i := range idx {
		if n := names[i]; n != "" {
			out[n] = true
		}
	}
	return out
}

// defaultIfindexes6 is the interfaces, by index, of every unicast IPv6 default route in any table:
// the route's own, or each of its multipath hops'.
func defaultIfindexes6() (map[int]bool, error) {
	var idx map[int]bool
	var err error
	for try := 0; try < 5; try++ {
		idx = map[int]bool{}
		req := nl.NewNetlinkRequest(unix.RTM_GETROUTE, unix.NLM_F_DUMP)
		m := nl.NewRtMsg()
		m.Family, m.Table = unix.AF_INET6, unix.RT_TABLE_UNSPEC
		m.Protocol, m.Scope, m.Type = 0, 0, 0
		req.AddData(m)
		err = req.ExecuteIter(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE, func(msg []byte) bool {
			// rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags.
			if len(msg) < 12 || msg[1] != 0 || msg[7] != unix.RTN_UNICAST {
				return true
			}
			attrs, perr := nl.ParseRouteAttr(msg[12:])
			if perr != nil {
				return true
			}
			for _, a := range attrs {
				switch a.Attr.Type {
				case unix.RTA_OIF:
					if len(a.Value) >= 4 {
						idx[int(int32(binary.NativeEndian.Uint32(a.Value)))] = true
					}
				case unix.RTA_MULTIPATH:
					// struct rtnexthop: len (2), flags, hops, ifindex (4), then its attributes.
					for b := a.Value; len(b) >= 8; {
						l := int(binary.NativeEndian.Uint16(b))
						if l < 8 || l > len(b) {
							break
						}
						idx[int(int32(binary.NativeEndian.Uint32(b[4:8])))] = true
						b = b[(l+3)&^3:]
					}
				}
			}
			return true
		})
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	delete(idx, 0)
	return idx, err
}

// logTrimAt is how much of an instance's log has to have been read before its read part is given
// back. dhcpcd appends to it and the run directory is memory.
const logTrimAt = 1 << 20

// ReadLog implements Proc: the lines of an instance's log from an offset, and the new offset. The
// offset moves past complete lines only: a last line with no line end yet is read again, whole,
// when dhcpcd finishes it, and the file is never taken for a new one because the offset ran past
// its end. A line over 64 KiB is cut there and the rest of it skipped, not waited for.
func (p *proc) ReadLog(key string, off int64) ([]string, int64) {
	path := p.o.Paths.LogFile(key)
	f, err := os.Open(path)
	if err != nil {
		return nil, off
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, off
	}
	if st.Size() < off {
		off = 0 // a new file
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return nil, off
	}
	var lines []string
	br := bufio.NewReaderSize(f, 64<<10)
	read := off
	for len(lines) <= 10000 {
		line, err := br.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			// Longer than the buffer: it is cut here and the rest of the line skipped.
			read += int64(len(line))
			for err == bufio.ErrBufferFull {
				var more []byte
				more, err = br.ReadSlice('\n')
				read += int64(len(more))
			}
			if err != nil {
				break
			}
			continue
		}
		if err != nil {
			break // a partial last line, or the end: not counted yet
		}
		read += int64(len(line))
		lines = append(lines, strings.TrimRight(string(line), "\r\n"))
	}
	if read-off > 0 && read >= logTrimAt {
		_ = trimRead(path, read) // the part read is a hole now; the offset stays true
	}
	return lines, read
}

// trimRead gives back the first off bytes of a log that have been read, as a hole, so the file's
// later bytes stay where they are. A file system without hole punching keeps the file whole.
func trimRead(path string, off int64) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	err = unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, 0, off)
	if err == unix.EOPNOTSUPP || err == unix.ENOSYS {
		return nil
	}
	return err
}

// LeaseFile implements Proc: the last message dhcpcd kept for an interface.
func (p *proc) LeaseFile(iface string, fam int) []byte {
	name := iface + ".lease"
	if fam == 6 {
		name += "6"
	}
	b, _ := safefs.ReadFile(filepath.Join(p.o.DBDir, name), maxLease)
	return b
}

// WriteDUID implements Proc: dhcpcd's DUID file, so the DUID it sends is the one kept.
func (p *proc) WriteDUID(duid string) error {
	if duid == "" {
		return nil
	}
	path := filepath.Join(p.o.DBDir, "duid")
	if b, err := safefs.ReadFile(path, 4096); err == nil && strings.TrimSpace(string(b)) == duid {
		return nil
	}
	if err := os.MkdirAll(p.o.DBDir, 0o755); err != nil {
		return err
	}
	// dhcpcd's directory is its user's: written whole, never through a link (A-1960).
	return safefs.WriteFile(path, []byte(duid+"\n"), 0o640, -1, -1)
}

// ReadDUID implements Proc.
func (p *proc) ReadDUID() string {
	b, _ := safefs.ReadFile(filepath.Join(p.o.DBDir, "duid"), 4096)
	return strings.ToLower(strings.TrimSpace(string(b)))
}
