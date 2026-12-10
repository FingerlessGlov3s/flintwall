//go:build linux

// Command bindprobe is a test program for the addon sandbox's seccomp filter (A-780). The network
// suite runs it inside fw-addon-run, as an addon's uid, once a check: it opens a fresh socket, sets
// one socket option that picks an interface, reads the option back from the kernel, and sends UDP
// to port 9, so the suite can count on which interface the packets left. It prints one JSON line.
//
//	bindprobe -check NAME -dev IF -ifindex N -src4 A -dst4 A -dst6 A -mc4 A -mc6 A [-count N]
//
// Each check sets SO_REUSEADDR first, an option that picks no interface, whose result is the
// control that setsockopt as a whole isn't refused.
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Result is what one check printed.
type Result struct {
	Check string `json:"check"`
	// Errno is the option's setsockopt result: "" for success, else the errno's name.
	Errno string `json:"errno"`
	// Readback is the option as getsockopt reads it after, where the kernel offers one.
	Readback string `json:"readback,omitempty"`
	// Control is SO_REUSEADDR's setsockopt result on the same socket.
	Control string `json:"control"`
	Sent    int    `json:"sent"`
	SendErr string `json:"send-err,omitempty"`
	// Seccomp, NoNewPrivs and UID are from /proc/self/status: what the sandbox gave the process.
	Seccomp    string `json:"seccomp"`
	NoNewPrivs string `json:"no-new-privs"`
	UID        string `json:"uid"`
}

var (
	check   = flag.String("check", "", "the check")
	dev     = flag.String("dev", "", "the interface to pick")
	ifindex = flag.Int("ifindex", 0, "its index")
	src4    = flag.String("src4", "", "its IPv4 address, for IP_MULTICAST_IF's readback")
	dst4    = flag.String("dst4", "", "an IPv4 unicast destination")
	dst6    = flag.String("dst6", "", "an IPv6 unicast destination")
	mc4     = flag.String("mc4", "", "an IPv4 multicast group")
	mc6     = flag.String("mc6", "", "an IPv6 multicast group, not link-local")
	ll6     = flag.String("ll6", "", "an IPv6 link-local destination, for the scope id check")
	count   = flag.Int("count", 3, "packets to send")
)

func main() {
	flag.Parse()
	if *check == "surface" {
		json.NewEncoder(os.Stdout).Encode(surface())
		return
	}
	if *check == "proc" {
		json.NewEncoder(os.Stdout).Encode(procView())
		return
	}
	r := Result{Check: *check}
	r.Seccomp, r.NoNewPrivs, r.UID = status()
	if err := run(&r); err != nil {
		fmt.Fprintln(os.Stderr, "bindprobe:", err)
		os.Exit(1)
	}
	json.NewEncoder(os.Stdout).Encode(r)
}

// status reads what the sandbox gave the process from the kernel, not from /proc, which the sandbox
// hasn't (A-815): the seccomp mode, no_new_privs and the real, effective and saved uids, as
// /proc/self/status writes them. PR_GET_SECCOMP isn't on the addon filter's prctl list, so in the
// sandbox the filter answers it with EPERM: only a filter can, as with none the call answers 0, so
// that's mode 2 too, said as "2 (refused)".
func status() (seccomp, noNewPrivs, uid string) {
	m, err := unix.PrctlRetInt(unix.PR_GET_SECCOMP, 0, 0, 0, 0)
	switch {
	case errors.Is(err, unix.EPERM):
		seccomp = "2 (refused)"
	case err != nil:
		seccomp = errnoName(err)
	default:
		seccomp = fmt.Sprint(m)
	}
	n, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if err != nil {
		noNewPrivs = errnoName(err)
	} else {
		noNewPrivs = fmt.Sprint(n)
	}
	ru, eu, su := unix.Getresuid()
	return seccomp, noNewPrivs, fmt.Sprintf("%d %d %d", ru, eu, su)
}

// procView tries every /proc path the sandbox might show (A-815): the six host-metrics files, and
// what stays out with the grant or without: the connection tables, routes, neighbours, the
// interfaces' addresses, the protocol counters, processes, its own included, and the rest. Each
// is "ok <lines>" or an errno's name; /proc/net/dev's interfaces are listed with their transmitted
// packets, before and after it sends -count UDP packets each to -dst4 and -dst6, so the suite can
// see both families counted. The suite runs it in the sandbox with the grant and without, and
// outside, as root in the same namespace, the control.
func procView() map[string]string {
	out := map[string]string{}
	read := func(p string) {
		b, err := os.ReadFile(p)
		if err != nil {
			out[p] = errnoName(err)
			return
		}
		out[p] = fmt.Sprint("ok ", len(strings.Split(strings.TrimSpace(string(b)), "\n")))
		switch p {
		case "/proc/stat", "/proc/meminfo", "/proc/loadavg", "/proc/uptime":
			out[p+" first"] = strings.SplitN(string(b), "\n", 2)[0]
		}
	}
	for _, p := range ProcPaths {
		read(p)
	}
	for _, d := range []string{"/proc", "/proc/net", "/proc/self", "/proc/1"} {
		e, err := os.ReadDir(d)
		if err != nil {
			out["dir "+d] = errnoName(err)
			continue
		}
		var names []string
		for _, x := range e {
			names = append(names, x.Name())
		}
		out["dir "+d] = strings.Join(names, " ")
	}
	out["netdev before"] = netdevTx()
	for _, dst := range []string{*dst4, *dst6} {
		if dst == "" {
			continue
		}
		sa, fam, err := sockaddr(dst)
		if err != nil {
			out["send "+dst] = err.Error()
			continue
		}
		fd, err := unix.Socket(fam, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			out["send "+dst] = errnoName(err)
			continue
		}
		n := 0
		for i := 0; i < *count; i++ {
			if err := unix.Sendto(fd, []byte("procprobe"), 0, sa); err != nil {
				out["send "+dst] = errnoName(err)
				break
			}
			n++
		}
		unix.Close(fd)
		out["sent "+dst] = fmt.Sprint(n)
	}
	out["netdev after"] = netdevTx()
	return out
}

// ProcPaths are the files procView reads.
var ProcPaths = []string{
	// host-metrics
	"/proc/stat", "/proc/meminfo", "/proc/loadavg", "/proc/uptime", "/proc/diskstats", "/proc/net/dev",
	// never, grant or not: connections, routes, neighbours, addresses, protocol counters
	"/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6", "/proc/net/raw", "/proc/net/raw6",
	"/proc/net/unix", "/proc/net/packet", "/proc/net/netlink", "/proc/net/arp", "/proc/net/route", "/proc/net/ipv6_route",
	"/proc/net/if_inet6", "/proc/net/snmp", "/proc/net/snmp6", "/proc/net/netstat", "/proc/net/sockstat", "/proc/net/sockstat6",
	"/proc/net/igmp", "/proc/net/igmp6", "/proc/net/dev_mcast", "/proc/net/nf_conntrack", "/proc/net/fib_trie",
	// processes: the sandbox's init, a kernel thread's number, its own
	"/proc/1/status", "/proc/1/cmdline", "/proc/1/net/tcp", "/proc/2/status", "/proc/self/status", "/proc/self/net/tcp",
	"/proc/self/net/dev", "/proc/self/cgroup", "/proc/self/mountinfo", "/proc/thread-self/status",
	// the rest of procfs
	"/proc/cpuinfo", "/proc/mounts", "/proc/sys/net/ipv4/ip_forward", "/proc/kallsyms", "/proc/modules", "/proc/version",
	// out of a bound file
	"/proc/net/dev/../tcp", "/proc/stat/../net/tcp",
}

// netdevTx reads /proc/net/dev as "name:tx-packets" for each interface, sorted, or an errno's name.
func netdevTx() string {
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return errnoName(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		name, rest, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 10 {
			continue
		}
		out = append(out, strings.TrimSpace(name)+":"+f[9]) // rx: 8 fields, then tx bytes, tx packets
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func errnoName(err error) string {
	if err == nil {
		return ""
	}
	var e unix.Errno
	if errors.As(err, &e) {
		if n := unix.ErrnoName(e); n != "" {
			return n
		}
	}
	return err.Error()
}

// htonl is how IP_UNICAST_IF and IPV6_UNICAST_IF take the index: in network order.
func htonl(v int) int {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(v))
	return int(binary.NativeEndian.Uint32(b[:]))
}

func sockaddr(s string) (unix.Sockaddr, int, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return nil, 0, err
	}
	if a.Is4() {
		return &unix.SockaddrInet4{Port: 9, Addr: a.As4()}, unix.AF_INET, nil
	}
	sa := &unix.SockaddrInet6{Port: 9, Addr: a.As16()}
	if a.Zone() != "" {
		sa.ZoneId = uint32(*ifindex) // the zone is always -dev here
	}
	return sa, unix.AF_INET6, nil
}

func run(r *Result) error {
	// What each check sets, and where it sends.
	var dst string
	var set func(fd int) error
	var read func(fd int) (string, error)
	var oob []byte // a control message on each send, for the checks seccomp can't see
	idx := *ifindex
	switch r.Check {
	case "so-bindtodevice-4", "so-bindtodevice-6":
		dst = pick(r.Check, *dst4, *dst6)
		set = func(fd int) error { return unix.BindToDevice(fd, *dev) }
		read = func(fd int) (string, error) { return unix.GetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE) }
	case "so-bindtoifindex-4", "so-bindtoifindex-6":
		dst = pick(r.Check, *dst4, *dst6)
		set = func(fd int) error { return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX, idx) }
		read = readInt(unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX, false)
	case "ip-unicast-if":
		dst = *dst4
		set = func(fd int) error { return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_UNICAST_IF, htonl(idx)) }
		read = readInt(unix.IPPROTO_IP, unix.IP_UNICAST_IF, true)
	case "ipv6-unicast-if":
		dst = *dst6
		set = func(fd int) error { return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_IF, htonl(idx)) }
		read = readInt(unix.IPPROTO_IPV6, unix.IPV6_UNICAST_IF, true)
	case "ip-multicast-if":
		dst = *mc4
		src, err := netip.ParseAddr(*src4)
		if err != nil {
			return err
		}
		set = func(fd int) error {
			return unix.SetsockoptIPMreqn(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_IF, &unix.IPMreqn{Address: src.As4(), Ifindex: int32(idx)})
		}
		// The kernel reads back the address, not the index.
		read = func(fd int) (string, error) {
			a, err := unix.GetsockoptInet4Addr(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_IF)
			return netip.AddrFrom4(a).String(), err
		}
	case "ipv6-multicast-if":
		dst = *mc6
		set = func(fd int) error { return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_IF, idx) }
		read = readInt(unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_IF, false)
	case "ipv6-pktinfo":
		dst = *dst6
		// The sticky form: no getsockopt reads it back, so where the packets leave is the reading.
		set = func(fd int) error {
			return unix.SetsockoptString(fd, unix.IPPROTO_IPV6, unix.IPV6_PKTINFO, string(pktinfo6(idx)))
		}
	// The controls: the same sends with no option set.
	case "none-4":
		dst = *dst4
	case "none-6":
		dst = *dst6
	case "none-mc4":
		dst = *mc4
	case "none-mc6":
		dst = *mc6
	// What seccomp can't see, as no grant is asked for: an interface in a send's control message,
	// and an IPv6 link-local destination's scope id.
	case "cmsg-pktinfo-4":
		dst = *dst4
		oob = unix.PktInfo4(&unix.Inet4Pktinfo{Ifindex: int32(idx)})
	case "cmsg-pktinfo-6":
		dst = *dst6
		oob = unix.PktInfo6(&unix.Inet6Pktinfo{Ifindex: uint32(idx)})
	case "scope-id-6":
		dst = *ll6 + "%" + *dev
	default:
		return fmt.Errorf("no check %q", r.Check)
	}
	sa, family, err := sockaddr(dst)
	if err != nil {
		return fmt.Errorf("destination %q: %w", dst, err)
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socket: %w", err)
	}
	defer unix.Close(fd)
	r.Control = errnoName(unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1))
	if set != nil {
		r.Errno = errnoName(set(fd))
	}
	if read != nil {
		v, err := read(fd)
		if err != nil {
			r.Readback = "error " + errnoName(err)
		} else {
			r.Readback = v
		}
	}
	for i := 0; i < *count; i++ {
		var err error
		if oob != nil {
			err = unix.Sendmsg(fd, []byte("bindprobe"), oob, sa, 0)
		} else {
			err = unix.Sendto(fd, []byte("bindprobe"), 0, sa)
		}
		if err != nil {
			r.SendErr = errnoName(err)
			break
		}
		r.Sent++
	}
	return nil
}

func pick(check, v4, v6 string) string {
	if strings.HasSuffix(check, "-6") {
		return v6
	}
	return v4
}

func readInt(level, opt int, netOrder bool) func(int) (string, error) {
	return func(fd int) (string, error) {
		v, err := unix.GetsockoptInt(fd, level, opt)
		if netOrder {
			v = htonl(v) // the same swap takes it back
		}
		return fmt.Sprint(v), err
	}
}

// pktinfo6 is a struct in6_pktinfo: the address, unset, and the index.
func pktinfo6(idx int) []byte {
	b := make([]byte, 20)
	binary.NativeEndian.PutUint32(b[16:], uint32(idx))
	return b
}

// surface tries what the sandbox holds beyond the interface options (S-9; A-798):
// the box's interfaces through /sys, sockets by type and protocol, ioctls, and setsockopt options
// no grant opens, each with what it got: "ok", an errno's name, or for a directory, how many entries
// it lists. The suite runs it in the sandbox and outside, as the control.
func surface() map[string]string {
	out := map[string]string{}
	entries := func(dir string) string {
		d, err := os.ReadDir(dir)
		if err != nil {
			return errnoName(err)
		}
		return fmt.Sprint(len(d))
	}
	out["sys-class-net"] = entries("/sys/class/net")
	out["sys-devices-virtual-net"] = entries("/sys/devices/virtual/net")
	// No /proc in the sandbox (A-815): ENOENT there, the namespace's sockets outside.
	if b, err := os.ReadFile("/proc/net/tcp6"); err != nil {
		out["proc-net-tcp6"] = errnoName(err)
	} else {
		out["proc-net-tcp6"] = fmt.Sprint(len(strings.Split(strings.TrimSpace(string(b)), "\n")), " lines")
	}
	sock := func(name string, family, typ, proto int) int {
		fd, err := unix.Socket(family, typ, proto)
		out[name] = errnoName(err)
		if out[name] == "" {
			out[name] = "ok"
		}
		return fd
	}
	for _, c := range []struct {
		name                string
		family, typ, proto int
	}{
		{"socket-tcp", unix.AF_INET, unix.SOCK_STREAM, 0},
		{"socket-tcp6-proto", unix.AF_INET6, unix.SOCK_STREAM | unix.SOCK_CLOEXEC, unix.IPPROTO_TCP},
		{"socket-udp6", unix.AF_INET6, unix.SOCK_DGRAM, unix.IPPROTO_UDP},
		{"socket-mptcp", unix.AF_INET, unix.SOCK_STREAM, 262},
		{"socket-mptcp6", unix.AF_INET6, unix.SOCK_STREAM, 262},
		{"socket-udplite", unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_UDPLITE},
		{"socket-raw", unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_UDP},
	} {
		if fd := sock(c.name, c.family, c.typ, c.proto); fd >= 0 {
			unix.Close(fd)
		}
	}
	fd := sock("socket-for-options", unix.AF_INET, unix.SOCK_STREAM, 0)
	if fd >= 0 {
		defer unix.Close(fd)
		set := func(name string, err error) {
			out[name] = errnoName(err)
			if out[name] == "" {
				out[name] = "ok"
			}
		}
		set("setsockopt-reuseaddr", unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1))
		set("setsockopt-tcp-ulp", unix.SetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_ULP, "tls"))
		set("setsockopt-attach-filter", unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER,
			&unix.SockFprog{Len: 1, Filter: &[]unix.SockFilter{{Code: 0x06, K: 0xffff}}[0]}))
		_, err := unix.IoctlGetInt(fd, unix.SIOCINQ)
		set("ioctl-fionread", err)
		set("ioctl-fionbio", unix.IoctlSetPointerInt(fd, 0x5421, 1)) // FIONBIO
		var ifc [40]byte
		_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCGIFCONF, uintptr(unsafe.Pointer(&ifc[0])))
		if e != 0 {
			set("ioctl-siocgifconf", e)
		} else {
			set("ioctl-siocgifconf", nil)
		}
	}
	return out
}
