//go:build linux

package sshd

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

func signalProcess(pid int, sig string) error {
	s := map[string]syscall.Signal{"HUP": syscall.SIGHUP, "TERM": syscall.SIGTERM}[sig]
	if s == 0 {
		return fmt.Errorf("unknown signal %s", sig)
	}
	return syscall.Kill(pid, s)
}

// alive says a pid is a running process. A zombie still answers kill 0 until its parent reaps it,
// and sshd's is init, after it detaches: one killed is gone in every way that matters, so its
// state in /proc/<pid>/stat, Z, counts as dead.
func alive(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	st, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	// "pid (comm) S ...": the state follows the last ')', as comm may hold one.
	if i := strings.LastIndexByte(string(st), ')'); i >= 0 && i+2 < len(st) && st[i+2] == 'Z' {
		return false
	}
	return true
}

// listening reads the kernel's socket tables for listening TCP sockets on the given ports:
// what sshd really has open, which may differ from its config when an address couldn't be
// bound.
func listening(ports map[int]bool) []string {
	out := []string{}
	for _, s := range sockets(ports) {
		if strings.Contains(s.Addr, ":") {
			out = append(out, fmt.Sprintf("[%s]:%d", s.Addr, s.Port))
		} else {
			out = append(out, fmt.Sprintf("%s:%d", s.Addr, s.Port))
		}
	}
	sort.Strings(out)
	return out
}

// sockets reads the kernel's listening TCP sockets on the given ports, both families, with each
// one's inode: a socket bound again after sshd's re-exec on SIGHUP has a new one.
func sockets(ports map[int]bool) []Socket {
	var out []Socket
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(data), "\n")[1:] {
			fs := strings.Fields(l)
			if len(fs) < 10 || fs[3] != "0A" {
				continue
			}
			host, port, ok := strings.Cut(fs[1], ":")
			if !ok {
				continue
			}
			p, err := strconv.ParseUint(port, 16, 16)
			if err != nil || !ports[int(p)] {
				continue
			}
			a, ok := procAddr(host)
			if !ok {
				continue
			}
			ino, _ := strconv.ParseUint(fs[9], 10, 64)
			if a.Is4In6() {
				a = a.Unmap()
			}
			out = append(out, Socket{Addr: a.String(), Port: int(p), Inode: ino})
		}
	}
	return out
}

// canBind says whether the box can bind an address now: it's on an interface, not tentative and
// not link-local, or ip-nonlocal-bind is on for its family.
func canBind(a netip.Addr) bool {
	sysctl := "/proc/sys/net/ipv4/ip_nonlocal_bind"
	if a.Is6() && !a.Is4In6() {
		sysctl = "/proc/sys/net/ipv6/ip_nonlocal_bind"
	}
	if b, err := os.ReadFile(sysctl); err == nil && strings.TrimSpace(string(b)) == "1" {
		return true
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return true // can't tell: leave it to sshd, as before
	}
	for _, ifc := range ifs {
		for _, have := range kernelAddrs(ifc.Name) {
			if have == a.Unmap() {
				return true
			}
		}
	}
	return false
}

// procAddr reads /proc/net's hex address: 4 bytes for IPv4, 16 for IPv6, each 32-bit word in
// host order, which on every platform here is little-endian.
func procAddr(h string) (netip.Addr, bool) {
	b := make([]byte, len(h)/2)
	for i := range b {
		v, err := strconv.ParseUint(h[2*i:2*i+2], 16, 8)
		if err != nil {
			return netip.Addr{}, false
		}
		b[i] = byte(v)
	}
	for w := 0; w+4 <= len(b); w += 4 {
		b[w], b[w+1], b[w+2], b[w+3] = b[w+3], b[w+2], b[w+1], b[w]
	}
	return netip.AddrFromSlice(b)
}
