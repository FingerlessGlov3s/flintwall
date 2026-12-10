//go:build linux

package ra

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/recon/ifcache"
)

// proc runs radvd in its own process group, so a restart of the core leaves hosts' routers
// alone: a core that starts with radvd already up takes it over by its pid file.
type proc struct {
	o   Options
	mu  sync.Mutex
	pid int
}

func newProc(o Options) Proc { return &proc{o: o} }

func (p *proc) pidFile() string { return filepath.Join(p.o.RunDir, "radvd.pid") }

func (p *proc) isRadvd(pid int) bool {
	if pid <= 0 || syscall.Kill(pid, 0) != nil {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return false
	}
	args := strings.Split(string(b), "\x00")
	return len(args) > 0 && filepath.Base(args[0]) == "radvd" && strings.Contains(string(b), filepath.Join(p.o.RunDir, "radvd.conf"))
}

func (p *proc) Running() (int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.isRadvd(p.pid) {
		return p.pid, true
	}
	if b, err := os.ReadFile(p.pidFile()); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && p.isRadvd(n) {
			p.pid = n
			return n, true
		}
	}
	return 0, false
}

func (p *proc) Start(conf string) error {
	if _, up := p.Running(); up {
		return p.Reload()
	}
	args := []string{"-n", "-C", conf, "-p", p.pidFile(), "-m", "logfile", "-l", filepath.Join(p.o.RunDir, "radvd.log")}
	if p.o.User != "" {
		args = append(args, "-u", p.o.User)
	}
	cmd := exec.Command(p.o.Radvd, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	// It's up once it has written its pid file; if it exits first, say why.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-exited:
			return fmt.Errorf("radvd stopped as it started: %v, %s", err, tail(filepath.Join(p.o.RunDir, "radvd.log")))
		default:
		}
		if b, err := os.ReadFile(p.pidFile()); err == nil && strings.TrimSpace(string(b)) == strconv.Itoa(pid) {
			p.mu.Lock()
			p.pid = pid
			p.mu.Unlock()
			go func() {
				if err := <-exited; err != nil {
					p.o.Log.Warn("radvd stopped", "error", err, "log", tail(filepath.Join(p.o.RunDir, "radvd.log")))
				}
				if p.o.OnExit != nil {
					p.o.OnExit()
				}
			}()
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return errors.New("radvd didn't write its pid file within 5 seconds")
}

func tail(file string) string {
	b, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > 3 {
		lines = lines[len(lines)-3:]
	}
	return strings.Join(lines, " | ")
}

func (p *proc) Reload() error {
	pid, up := p.Running()
	if !up {
		return errors.New("radvd isn't running")
	}
	return syscall.Kill(pid, syscall.SIGHUP)
}

func (p *proc) Stop() error {
	pid, up := p.Running()
	if !up {
		return nil
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return err
	}
	for i := 0; i < 150 && p.isRadvd(pid); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if p.isRadvd(pid) {
		syscall.Kill(pid, syscall.SIGKILL)
	}
	p.mu.Lock()
	p.pid = 0
	p.mu.Unlock()
	return nil
}

func (p *proc) Test(ctx context.Context, conf string) error {
	out, err := exec.CommandContext(ctx, p.o.Radvd, "-c", "-C", conf, "-m", "stderr").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

type counters struct{ out, inRS, inRA uint64 }

// readCounters reads an interface's ICMPv6 counters from the kernel.
func readCounters(iface string) counters {
	var c counters
	f, err := os.Open("/proc/net/dev_snmp6/" + iface)
	if err != nil {
		return c
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) != 2 {
			continue
		}
		n, _ := strconv.ParseUint(fs[1], 10, 64)
		switch fs[0] {
		case "Icmp6OutRouterAdvertisements":
			c.out = n
		case "Icmp6InRouterSolicits":
			c.inRS = n
		case "Icmp6InRouterAdvertisements":
			c.inRA = n
		}
	}
	return c
}

func ifaceExists(name string) bool {
	_, err := os.Stat("/sys/class/net/" + name)
	return err == nil
}

func onInterface(name string, p netip.Prefix) bool {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return false
	}
	addrs, _ := ifi.Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && p.Contains(ip.Unmap()) {
				return true
			}
		}
	}
	return false
}

// run samples the counters each second and reads every RA the box receives, keeping those
// from other routers on interfaces it advertises on. RAs are only taken with a hop limit of
// 255, as RFC 4861 requires, so nothing routed in can raise the alarm.
func (m *monitor) run(ctx context.Context, log *slog.Logger) {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMPV6)
	if err != nil {
		log.Warn("can't listen for other routers' advertisements", "error", err)
		m.sampleLoop(ctx)
		return
	}
	defer unix.Close(fd)
	var filt unix.ICMPv6Filter
	for i := range filt.Data {
		filt.Data[i] = 0xffffffff
	}
	filt.Data[134>>5] &^= 1 << (134 & 31)
	unix.SetsockoptICMPv6Filter(fd, unix.SOL_ICMPV6, unix.ICMPV6_FILTER, &filt)
	unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
	unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVHOPLIMIT, 1)
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1})
	buf := make([]byte, 2048)
	oob := make([]byte, 256)
	next := time.Now()
	var names ifcache.Cache
	for ctx.Err() == nil {
		if time.Now().After(next) {
			m.sampleAll()
			next = time.Now().Add(time.Second)
		}
		n, oobn, _, from, err := unix.Recvmsg(fd, buf, oob, 0)
		if err != nil {
			continue
		}
		sa, ok := from.(*unix.SockaddrInet6)
		if !ok || n < 16 || buf[0] != 134 {
			continue
		}
		ifindex, hops := 0, -1
		cms, _ := unix.ParseSocketControlMessage(oob[:oobn])
		for _, cm := range cms {
			if cm.Header.Level != unix.IPPROTO_IPV6 {
				continue
			}
			switch cm.Header.Type {
			case unix.IPV6_PKTINFO:
				if len(cm.Data) >= 20 {
					ifindex = int(binary.NativeEndian.Uint32(cm.Data[16:20]))
				}
			case unix.IPV6_HOPLIMIT:
				if len(cm.Data) >= 4 {
					hops = int(binary.NativeEndian.Uint32(cm.Data[:4]))
				}
			}
		}
		src := netip.AddrFrom16(sa.Addr)
		if hops != 255 || ifindex == 0 || !src.IsLinkLocalUnicast() {
			continue
		}
		// An interface this box doesn't advertise on is dropped before its addresses are read.
		name, ok := names.Name(ifindex, time.Now())
		if !ok || !m.isOn(name) || names.Own(ifindex, src, time.Now()) {
			continue
		}
		r := otherRouter{Addr: src.String(), Last: time.Now(), Lifetime: int(binary.BigEndian.Uint16(buf[6:8]))}
		for o := 16; o+2 <= n; {
			l := int(buf[o+1]) * 8
			if l == 0 || o+l > n {
				break
			}
			if buf[o] == 3 && l == 32 {
				var a [16]byte
				copy(a[:], buf[o+16:o+32])
				r.Prefixes = append(r.Prefixes, netip.PrefixFrom(netip.AddrFrom16(a), int(buf[o+2])).String())
			}
			o += l
		}
		m.hear(name, r)
	}
}

func (m *monitor) sampleAll() {
	m.mu.Lock()
	on := append([]string(nil), m.on...)
	m.mu.Unlock()
	now := time.Now()
	for _, iface := range on {
		m.sample(iface, readCounters(m.deviceOf(iface)).out, now)
	}
}

func (m *monitor) sampleLoop(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.sampleAll()
		}
	}
}
