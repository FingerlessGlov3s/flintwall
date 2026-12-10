//go:build linux

package ppp

import (
	"bufio"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type linuxOS struct{ log *slog.Logger }

func newOS(log *slog.Logger) OS { return linuxOS{log: log} }

// devPPP is the node pppd opens, and loadModule is how ensureDevPPP loads the driver behind it. Tests replace them.
var (
	devPPP     = "/dev/ppp"
	loadModule = func(name string) error { return exec.Command("modprobe", "-q", name).Run() }
)

// ensureDevPPP loads ppp_generic when /dev/ppp isn't there. The kernel loads the drivers of a VLAN or a
// bridge by itself when the interface is made, but nothing loads the one behind /dev/ppp when pppd opens it,
// so on a box that booted without a PPP client in its config (and isn't sealed) every dial ended with
// "Couldn't open the /dev/ppp device", seen on the reference box (A-3881). A sealed box refuses the load, and
// its commit already warned (W-SETTINGS-1). The error is returned, and Start logs it once for each attempt, so a
// box where the load fails for another reason shows more than pppd's own line.
func ensureDevPPP() error {
	if _, err := os.Stat(devPPP); err == nil {
		return nil
	}
	if err := loadModule("ppp_generic"); err != nil {
		return fmt.Errorf("loading ppp_generic: %w", err)
	}
	return nil
}

func (o linuxOS) Start(pppd string, args []string, password []byte, extra []*os.File) (int, func() int, error) {
	if err := ensureDevPPP(); err != nil && o.log != nil {
		o.log.Warn("the PPP device is missing and could not be made", "topic", "ppp-client", "error", err)
	}
	cmd := exec.Command(pppd, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return 0, nil, err
	}
	defer null.Close()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = null, null, null
	var w *os.File
	if password != nil {
		r, wr, err := os.Pipe()
		if err != nil {
			return 0, nil, err
		}
		defer r.Close()
		w = wr
		cmd.ExtraFiles = append(cmd.ExtraFiles, r)
	} else {
		cmd.ExtraFiles = append(cmd.ExtraFiles, null)
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, extra...)
	if err := cmd.Start(); err != nil {
		if w != nil {
			w.Close()
		}
		return 0, nil, err
	}
	if w != nil {
		// The plugin reads to end of file, so nothing but the password goes in, and the end
		// of the pipe is what ends it.
		w.Write(password)
		w.Close()
	}
	return cmd.Process.Pid, func() int {
		cmd.Wait()
		if cmd.ProcessState == nil {
			return -1
		}
		return cmd.ProcessState.ExitCode()
	}, nil
}

func (linuxOS) Alive(pid int, ifname, owner string) bool {
	if pid <= 0 || syscall.Kill(pid, 0) != nil {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return false
	}
	s := string(b)
	return strings.Contains(s, "\x00ifname\x00"+ifname+"\x00") && strings.Contains(s, "\x00ipparam\x00"+owner+"\x00")
}

func (linuxOS) Signal(pid int, sig string) {
	if pid <= 0 {
		return
	}
	s := syscall.SIGTERM
	if sig == "kill" {
		s = syscall.SIGKILL
	}
	syscall.Kill(pid, s)
}

func (linuxOS) Link(name string) LinkState {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return LinkState{}
	}
	a := l.Attrs()
	st := LinkState{Exists: true, Carrier: a.RawFlags&unix.IFF_LOWER_UP != 0 && a.Flags&(1<<0) != 0, MTU: a.MTU}
	if a.Statistics != nil {
		st.RxB, st.TxB, st.RxP, st.TxP = a.Statistics.RxBytes, a.Statistics.TxBytes, a.Statistics.RxPackets, a.Statistics.TxPackets
	}
	return st
}

// Sysctl writes a value to a file that is there. It never creates one: a path that names no
// interface is an error, not a new file.
func (linuxOS) Sysctl(path, value string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.Write([]byte(value))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (linuxOS) ReadFile(name string) ([]byte, error) { return os.ReadFile(name) }

// PPPoE's ethertypes, and the tc priority its filters have, which names them as ours.
const (
	ethPPPoED      = 0x8863
	ethPPPoES      = 0x8864
	filterPriority = 0xc8e3
)

func (linuxOS) VLANPriority(parent string, prio int) error {
	l, err := netlink.LinkByName(parent)
	if err != nil {
		if prio < 0 {
			return nil
		}
		return err
	}
	idx := l.Attrs().Index
	ours := func() ([]netlink.Filter, error) {
		fs, err := netlink.FilterList(l, netlink.HANDLE_MIN_EGRESS)
		if err != nil {
			return nil, err
		}
		var out []netlink.Filter
		for _, f := range fs {
			if p := f.Attrs().Priority; p == filterPriority || p == filterPriority+1 {
				out = append(out, f)
			}
		}
		return out, nil
	}
	have, _ := ours()
	if prio < 0 {
		for _, f := range have {
			netlink.FilterDel(f)
		}
		return nil
	}
	// Already right: two filters of ours with this priority.
	if len(have) == 2 {
		right := true
		for _, f := range have {
			m, ok := f.(*netlink.MatchAll)
			if !ok || len(m.Actions) != 1 {
				right = false
				continue
			}
			if a, ok := m.Actions[0].(*netlink.SkbEditAction); !ok || a.Priority == nil || *a.Priority != uint32(prio) {
				right = false
			}
		}
		if right {
			return nil
		}
	}
	for _, f := range have {
		netlink.FilterDel(f)
	}
	qs, err := netlink.QdiscList(l)
	if err != nil {
		return err
	}
	has := false
	for _, q := range qs {
		if q.Type() == "clsact" {
			has = true
		}
	}
	if !has {
		q := &netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: idx, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT}}
		if err := netlink.QdiscAdd(q); err != nil {
			return fmt.Errorf("clsact on %s: %w", parent, err)
		}
	}
	for i, proto := range []uint16{ethPPPoED, ethPPPoES} {
		p := uint32(prio)
		act := netlink.NewSkbEditAction()
		act.Priority = &p
		f := &netlink.MatchAll{FilterAttrs: netlink.FilterAttrs{LinkIndex: idx, Parent: netlink.HANDLE_MIN_EGRESS, Priority: filterPriority + uint16(i), Protocol: proto, Handle: 1},
			Actions: []netlink.Action{act}}
		if err := netlink.FilterAdd(f); err != nil {
			return fmt.Errorf("a priority filter on %s: %w", parent, err)
		}
	}
	return nil
}

// PPPoESessions reads /proc/net/pppoe, whose id is network order printed raw: session 1 is
// 00000100 on x86_64, measured.
func (linuxOS) PPPoESessions() map[string]int {
	out := map[string]int{}
	f, err := os.Open("/proc/net/pppoe")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 3 || fs[0] == "Id" {
			continue
		}
		raw, err := strconv.ParseUint(fs[0], 16, 32)
		if err != nil {
			continue
		}
		out[strings.ToLower(fs[1])] = int(SwapSessionID(uint32(raw)))
	}
	return out
}

// SwapSessionID turns /proc/net/pppoe's printed id into the session's number.
func SwapSessionID(raw uint32) uint16 {
	return uint16(raw>>8&0xff) | uint16(raw&0xff)<<8
}

// WatchLink calls f each time the kernel says a link of that name is there, from netlink, so
// what's set on it is set within a moment of pppd making it, before LCP has even opened.
func (linuxOS) WatchLink(name string, f func()) (stop func()) {
	ch := make(chan netlink.LinkUpdate, 16)
	done := make(chan struct{})
	if err := netlink.LinkSubscribe(ch, done); err != nil {
		return func() {}
	}
	go func() {
		for u := range ch {
			if u.Link != nil && u.Link.Attrs().Name == name && u.Header.Type == unix.RTM_NEWLINK {
				f()
			}
		}
	}()
	// One that's there already.
	if _, err := netlink.LinkByName(name); err == nil {
		f()
	}
	return func() { close(done) }
}
