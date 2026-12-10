//go:build linux

package nettest

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The routing share of the read-back debt, part B (A-2470): set-prepend of a filter row, read from the AS path the
// neighbour receives, and the netlink receive buffer of a table, read from the socket BIRD holds.

// TestEveryFilterPrepend reads set-prepend: a chain that is a peer's out-filter prepends the box's own AS that many times
// to the path of the routes the box announces, read from the neighbour's account of what it received. The chain with
// no prepend is the control (the same path, the same chain, only the setting differs), and IPv4 and IPv6 both.
func TestEveryFilterPrepend(t *testing.T) {
	e := newBGPLab(t)
	read := frrRoute(bgpNet4, bgpNet6, "aspath", "string")
	want := func(label, path string) {
		t.Helper()
		for _, f := range both {
			if !poll(60*time.Second, func() bool { return read(e, f) == path }) {
				t.Errorf("%s, %s: the neighbour's AS path is %q, want %q", label, f.name, read(e, f), path)
			}
		}
	}
	want("no out-filter", "64512")
	x := e.b.Begin()
	row := x.Add("/routing/filter", obj{"chain": "pp", "action": "accept"})
	for _, f := range both {
		x.Set("/routing/bgp/peer", e.peers[f.name], obj{"out-filter": "pp"})
	}
	x.Commit()
	// The chain with nothing set: the control for the read.
	want("chain without set-prepend", "64512")
	for _, n := range []int{2, 4} {
		x = e.b.Begin()
		x.Set("/routing/filter", row, obj{"set-prepend": n})
		x.Commit()
		want(fmt.Sprintf("set-prepend %d", n), strings.TrimSpace(strings.Repeat("64512 ", n+1)))
	}
	// Back to nothing, the path is the control's again.
	x = e.b.Begin()
	x.Set("/routing/filter", row, obj{"set-prepend": nil})
	x.Commit()
	want("set-prepend taken away", "64512")
}

// birdNetlinkBuffers are the receive buffer sizes of the route-netlink sockets a process holds, from SO_RCVBUF read on
// duplicates of its own descriptors (pidfd_getfd). The kernel reports twice what was asked for.
func birdNetlinkBuffers(t *testing.T, pid int) []int {
	t.Helper()
	pfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		t.Fatalf("pidfd_open %d: %v", pid, err)
	}
	defer unix.Close(pfd)
	ents, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		t.Fatal(err)
	}
	var out []int
	for _, en := range ents {
		link, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, en.Name()))
		if err != nil || !strings.HasPrefix(link, "socket:[") {
			continue
		}
		n, _ := strconv.Atoi(en.Name())
		fd, err := unix.PidfdGetfd(pfd, n, 0)
		if err != nil {
			t.Fatalf("pidfd_getfd %d of %d: %v", n, pid, err)
		}
		dom, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DOMAIN)
		proto, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PROTOCOL)
		if dom == unix.AF_NETLINK && proto == unix.NETLINK_ROUTE {
			v, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
			out = append(out, v)
		}
		unix.Close(fd)
	}
	sort.Ints(out)
	return out
}

// birdPID is the pid of the box's BIRD, from its pid file.
func (l *bfdLab) birdPID() int {
	raw, err := os.ReadFile(filepath.Join(l.b.dir, "bird-run", "bird.pid"))
	if err != nil {
		l.t.Fatalf("no pid file for the box's BIRD: %v", err)
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	return n
}

// TestEveryTableNetlinkBuffer reads netlink-rx-buffer of a table: BIRD's kernel protocols for the table hold route
// netlink sockets whose receive buffer is the setting (doubled, as the kernel reports it). The box's namespace is given a
// large rmem_max first, so the kernel does not cap what BIRD asks for. The default size is the control.
func TestEveryTableNetlinkBuffer(t *testing.T) {
	// rmem_max is the kernel's, not the namespace's: raised for this test and put back.
	old, _ := exec.Command("sysctl", "-n", "net.core.rmem_max").Output()
	run(t, "sysctl", "-w", "net.core.rmem_max=268435456")
	t.Cleanup(func() { exec.Command("sysctl", "-w", "net.core.rmem_max="+strings.TrimSpace(string(old))).Run() })
	l := newBFDLab(t)
	x := l.b.Begin()
	alt := x.Add("/routing/table", obj{"name": "alt"})
	x.Set("/routing/bgp/template", l.tmpl, obj{"routing-table": alt})
	x.Commit()
	time.Sleep(3 * time.Second)
	// BIRD keeps one asynchronous route-netlink socket for all its kernel protocols, sized by the setting; with the peers on
	// the alt table it is the alt table's protocols that size it, and the others (BIRD's own scan sockets) keep the
	// kernel's default.
	biggest := func() int {
		bufs := birdNetlinkBuffers(t, l.birdPID())
		if len(bufs) == 0 {
			return 0
		}
		return bufs[len(bufs)-1]
	}
	t.Logf("the buffers at the default: %v", birdNetlinkBuffers(t, l.birdPID()))
	if got := biggest(); got != 2*(8<<20) {
		t.Fatalf("at the default the largest netlink buffer is %d, want %d (twice the default of 8M): the control cannot read", got, 2*(8<<20))
	}
	for _, c := range []struct {
		value string
		bytes int
	}{{"2M", 2 << 20}, {"32M", 32 << 20}} {
		x = l.b.Begin()
		x.Set("/routing/table", alt, obj{"netlink-rx-buffer": c.value})
		x.Commit()
		if !poll(30*time.Second, func() bool { return biggest() == 2*c.bytes }) {
			t.Errorf("netlink-rx-buffer %s: the largest netlink buffer is %d, want %d: %v", c.value, biggest(), 2*c.bytes, birdNetlinkBuffers(t, l.birdPID()))
		}
	}
}

// inNetns runs f on a thread that is in the namespace, and puts the thread back.
func inNetns(t *testing.T, ns *NS, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		orig, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Error(err)
			return
		}
		defer unix.Close(orig)
		target, err := unix.Open("/run/netns/"+ns.Name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Error(err)
			return
		}
		defer unix.Close(target)
		if err := unix.Setns(target, unix.CLONE_NEWNET); err != nil {
			t.Error(err)
			return
		}
		defer func() {
			if err := unix.Setns(orig, unix.CLONE_NEWNET); err != nil {
				// A thread left in another namespace must not be reused.
				t.Errorf("returning to the namespace: %v", err)
				runtime.LockOSThread()
			}
		}()
		f()
	}()
	<-done
}

// bfdPacket6 is a BFD control packet in a UDP datagram for IPv6, sent from the namespace as a raw datagram with a hop
// limit of 255, its UDP checksum right or zero (RFC 6936).
func bfdPacket6(t *testing.T, ns *NS, src, dst string, myDisc uint32, zeroChecksum bool) {
	t.Helper()
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	bfd := make([]byte, 24)
	bfd[0] = 1 << 5 // version 1, no diagnostic
	bfd[1] = 1 << 6 // state Down
	bfd[2] = 3      // detect multiplier
	bfd[3] = 24     // length
	binary.BigEndian.PutUint32(bfd[4:], myDisc)
	binary.BigEndian.PutUint32(bfd[12:], 1000000) // desired min tx, microseconds
	binary.BigEndian.PutUint32(bfd[16:], 300000)  // required min rx
	udp := make([]byte, 8, 8+len(bfd))
	binary.BigEndian.PutUint16(udp[0:], 49200)
	binary.BigEndian.PutUint16(udp[2:], 3784)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(bfd)))
	udp = append(udp, bfd...)
	if !zeroChecksum {
		pseudo := append(append(append([]byte{}, s[:]...), d[:]...), 0, 0, byte(len(udp)>>8), byte(len(udp)), 0, 0, 0, 17)
		sum := uint32(0)
		for _, b := range [][]byte{pseudo, udp} {
			for i := 0; i+1 < len(b); i += 2 {
				sum += uint32(b[i])<<8 | uint32(b[i+1])
			}
		}
		for sum>>16 != 0 {
			sum = sum&0xffff + sum>>16
		}
		binary.BigEndian.PutUint16(udp[6:], ^uint16(sum))
	}
	inNetns(t, ns, func() {
		fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_UDP)
		if err != nil {
			t.Errorf("raw socket: %v", err)
			return
		}
		defer unix.Close(fd)
		unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, 255)
		if err := unix.Bind(fd, &unix.SockaddrInet6{Addr: s}); err != nil {
			t.Errorf("bind: %v", err)
			return
		}
		if err := unix.Sendto(fd, udp, 0, &unix.SockaddrInet6{Addr: d}); err != nil {
			t.Errorf("sending: %v", err)
		}
	})
}

// remoteDisc is the remote discriminator of the box's BFD session with an address, as BIRD prints it ("none" when the
// box has no session with it).
func (l *bfdLab) remoteDisc(addr string) string {
	in := false
	for _, ln := range strings.Split(l.boxBFD(), "\n") {
		s := strings.TrimSpace(birdCode.ReplaceAllString(ln, ""))
		switch {
		case strings.HasPrefix(s, "Address:"):
			in = strings.TrimSpace(strings.TrimPrefix(s, "Address:")) == addr
		case in && strings.HasPrefix(s, "Remote discriminator:"):
			return strings.TrimSpace(strings.TrimPrefix(s, "Remote discriminator:"))
		}
	}
	return "none"
}

// TestEveryBirdZeroUDP6Checksum reads bfd-zero-udp6-checksum-rx: a BFD control packet over IPv6 whose UDP checksum is
// zero is taken by the box's BFD (its session learns the sender's discriminator) only with the setting on. The same
// packet with a right checksum is the control, taken either way. IPv6 only, as the setting is.
func TestEveryBirdZeroUDP6Checksum(t *testing.T) {
	l := newBFDLab(t)
	x := l.b.Begin()
	l.blk = x.Add("/routing/bfd", obj{"name": "wan", "scope": "interface", "interfaces": []string{"wan0"}})
	x.Add("/routing/bfd", obj{"name": "n6", "scope": "neighbor", "neighbor-address": bfdFar6, "neighbor-interface": "wan0"})
	x.Commit()
	const disc = 287454020 // 0x11223344
	read := func(zero bool) string {
		bfdPacket6(t, l.isp, bfdFar6, bfdBox6, 0x11223344, zero)
		time.Sleep(1500 * time.Millisecond)
		return l.remoteDisc(bfdFar6)
	}
	if !poll(30*time.Second, func() bool { return l.remoteDisc(bfdFar6) == "0" }) {
		t.Fatalf("the box has no BFD session with %s: %s", bfdFar6, l.boxBFD())
	}
	// Off: the zero-checksum packet is dropped, and the packet with a checksum is taken (the control).
	if got := read(true); got != "0" {
		t.Errorf("off: the zero-checksum packet was taken: remote discriminator %s", got)
	}
	if got := read(false); got != strconv.Itoa(disc) {
		t.Errorf("off: the packet with a right checksum was not taken (the control cannot read): remote discriminator %s\n%s", got, l.boxBFD())
	}
	// On: the daemon-wide setting; BIRD's BFD sockets are made again, and the zero-checksum packet is taken.
	x = l.b.Begin()
	x.Set("/routing/bird", "", obj{"bfd-zero-udp6-checksum-rx": true})
	x.Commit()
	if !poll(60*time.Second, func() bool { return l.remoteDisc(bfdFar6) == "0" }) {
		t.Fatalf("after the change the box has no fresh BFD session with %s: %s", bfdFar6, l.boxBFD())
	}
	if got := read(true); got != strconv.Itoa(disc) {
		t.Errorf("on: the zero-checksum packet was not taken: remote discriminator %s\n%s", got, l.boxBFD())
	}
}

// birdWaitTimer is the wait BIRD's show status prints while it is in graceful restart recovery ("Wait timer is 3/30": the
// seconds gone and the wait), or "none" when it is not.
func (l *bfdLab) birdWaitTimer() string {
	for _, ln := range strings.Split(l.birdc("show status"), "\n") {
		s := strings.TrimSpace(birdCode.ReplaceAllString(ln, ""))
		if v, ok := strings.CutPrefix(s, "Wait timer is "); ok {
			_, wait, _ := strings.Cut(strings.TrimSpace(v), "/")
			return wait
		}
	}
	return "none"
}

// TestEveryBirdGracefulRestartWait reads graceful-restart-wait: BIRD killed and started again by the core with graceful
// restart recovery counts the wait it was given (its show status prints the timer against the wait), the default's 240
// first and the setting's after. The sessions are never up here, so the recovery lasts the whole wait.
func TestEveryBirdGracefulRestartWait(t *testing.T) {
	l := newBFDLab(t)
	killBird := func() {
		pid := l.birdPID()
		raw, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if !strings.Contains(string(raw), "bird") {
			t.Fatalf("pid %d is not BIRD: %q", pid, raw)
		}
		if err := unix.Kill(pid, unix.SIGKILL); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		set  any
		want string
	}{{nil, "240"}, {30, "30"}} {
		if c.set != nil {
			x := l.b.Begin()
			x.Set("/routing/bird", "", obj{"graceful-restart-wait": c.set})
			x.Commit()
			time.Sleep(3 * time.Second)
		}
		killBird()
		got := "none"
		poll(120*time.Second, func() bool { got = l.birdWaitTimer(); return got != "none" })
		if got != c.want {
			t.Errorf("graceful-restart-wait %v: BIRD's wait after a restart is %q, want %q\n%s", c.set, got, c.want, l.birdc("show status"))
		}
	}
}

// TestEveryBirdWatchdogWarning reads watchdog-warning: BIRD logs "I/O loop cycle took N ms" when one pass of its loop
// takes longer than the warning, and a BIRD held stopped for a few seconds takes that long. The same stall with the
// default (5 s) is the control, and a value longer than the stall is another.
func TestEveryBirdWatchdogWarning(t *testing.T) {
	l := newBFDLab(t)
	stall := func() string {
		pid := l.birdPID()
		raw, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if !strings.Contains(string(raw), "bird") {
			t.Fatalf("pid %d is not BIRD: %q", pid, raw)
		}
		out, _ := exec.Command("sh", "-c", "wc -l < /var/log/messages").Output()
		start, _ := strconv.Atoi(strings.TrimSpace(string(out)))
		unix.Kill(pid, unix.SIGSTOP)
		time.Sleep(3 * time.Second)
		unix.Kill(pid, unix.SIGCONT)
		time.Sleep(3 * time.Second)
		out, _ = exec.Command("sh", "-c", fmt.Sprintf("tail -n +%d /var/log/messages | grep -c -F -- 'I/O loop cycle took'", start+1)).Output()
		if n, _ := strconv.Atoi(strings.TrimSpace(string(out))); n > 0 {
			return "warned"
		}
		return "silent"
	}
	set := func(v any) {
		x := l.b.Begin()
		x.Set("/routing/bird", "", obj{"watchdog-warning": v})
		x.Commit()
		time.Sleep(4 * time.Second)
	}
	if got := stall(); got != "silent" {
		t.Fatalf("a 3 second stall at the default warning of 5 s reads %q, so there is no control", got)
	}
	for _, c := range []struct {
		value string
		want  string
	}{{"1s", "warned"}, {"2s", "warned"}, {"10s", "silent"}} {
		set(c.value)
		if got := stall(); got != c.want {
			t.Errorf("watchdog-warning %s with a 3 second stall: %q, want %q", c.value, got, c.want)
		}
	}
}

// TestEveryBGPTemplateInherits reads remote-as and disabled of a template (TEMPLATE-1): peers that set no remote-as take
// the template's, which BIRD shows as the neighbour AS of the session that comes up; and a template set disabled shuts
// the sessions of the peers that name it, on BIRD's account and the neighbour's, while the peers' own rows are
// untouched. The peers with their own remote-as and an enabled template are the controls.
func TestEveryBGPTemplateInherits(t *testing.T) {
	e := newBGPLab(t)
	state := func(f family) string { return label(e.block(f), "BGP state") }
	// remote-as on the template alone: the peers' own taken away, the sessions come up as AS 64500.
	x := e.b.Begin()
	x.Set("/routing/bgp/template", e.tmpl, obj{"remote-as": 64500})
	for _, f := range both {
		x.Set("/routing/bgp/peer", e.peers[f.name], obj{"remote-as": nil})
	}
	x.Commit()
	if !e.up(t, 90*time.Second) {
		t.Fatalf("the sessions did not come up with remote-as on the template alone: %s %s", state(ipv4), state(ipv6))
	}
	for _, f := range both {
		if got := label(e.block(f), "Neighbor AS"); got != "64500" {
			t.Errorf("%s: neighbour AS %q from the template's remote-as, want 64500", f.name, got)
		}
	}
	// The template's remote-as is a different AS: the peers follow it, and the sessions are refused (the control: the value
	// is read from the template and not from somewhere else).
	x = e.b.Begin()
	x.Set("/routing/bgp/template", e.tmpl, obj{"remote-as": 64999})
	x.Commit()
	for _, f := range both {
		if !poll(60*time.Second, func() bool { return label(e.block(f), "Neighbor AS") == "64999" && state(f) != "Established" }) {
			t.Errorf("%s: with remote-as 64999 on the template the session reads AS %q, state %q", f.name, label(e.block(f), "Neighbor AS"), state(f))
		}
	}
	x = e.b.Begin()
	x.Set("/routing/bgp/template", e.tmpl, obj{"remote-as": 64500})
	x.Commit()
	if !e.up(t, 90*time.Second) {
		t.Fatalf("the sessions did not come back with remote-as 64500")
	}
	// disabled on the template.
	x = e.b.Begin()
	x.Set("/routing/bgp/template", e.tmpl, obj{"disabled": true})
	x.Commit()
	for _, f := range both {
		if !poll(60*time.Second, func() bool { return state(f) != "Established" && jpath(e.frrNeighbour(f), "bgpState") != "Established" }) {
			t.Errorf("%s: a disabled template left the session %q (the neighbour says %q)", f.name, state(f), jpath(e.frrNeighbour(f), "bgpState"))
		}
	}
	// The control: enabled again, the sessions return.
	x = e.b.Begin()
	x.Set("/routing/bgp/template", e.tmpl, obj{"disabled": nil})
	x.Commit()
	if !e.up(t, 90*time.Second) {
		t.Errorf("the sessions did not return when the template was enabled again")
	}
}

// TestEveryFilterKernelOrigin reads match-kernel-origin: a static route the box's core put in the kernel (a blackhole
// route row) is announced to the neighbour through a peer's out-filter chain, and is not when the chain rejects the static origin (it is when
// the chain rejects other origins only), read from the neighbour's account of what it received. With no chain the same route
// is announced, which is the control for the redistribution itself.
func TestEveryFilterKernelOrigin(t *testing.T) {
	e := newBGPLab(t)
	const pfx4, pfx6 = "192.0.2.128/25", "2001:db8:300:1::/64"
	read := frrRoute(pfx4, pfx6)
	want := func(label, v string) {
		t.Helper()
		for _, f := range both {
			if !poll(60*time.Second, func() bool { return read(e, f) == v }) {
				t.Errorf("%s, %s: the neighbour has %q, want %q\n%s\n%s\n%s", label, f.name, read(e, f), v, e.birdc("show route "+f.pick(pfx4, pfx6)+" all"), e.b.NS.IP(f.flag, "route", "show", f.pick(pfx4, pfx6)), e.diag())
			}
		}
	}
	x := e.b.Begin()
	x.Add("/ip/route", obj{"dst-address": pfx4, "type": "blackhole"})
	x.Add("/ipv6/route", obj{"dst-address": pfx6, "type": "blackhole"})
	for _, f := range both {
		x.Set("/routing/bgp/peer", e.peers[f.name], obj{"redistribute": []string{"static"}})
	}
	x.Commit()
	want("redistribute static, no chain", "present")
	// A chain's rows reject what they match among the routes the peer announces (its default only decides the routes the
	// peer does not already announce), so the rows reject by origin: another origin leaves the route, its own takes it out.
	x = e.b.Begin()
	chain := x.Add("/routing/filter", obj{"chain": "ko", "default-action": "accept", "action": "reject", "match-kernel-origin": []string{"dhcp", "ppp"}})
	for _, f := range both {
		x.Set("/routing/bgp/peer", e.peers[f.name], obj{"out-filter": "ko"})
	}
	x.Commit()
	want("chain rejecting the dhcp and ppp origins", "present")
	x = e.b.Begin()
	x.Set("/routing/filter", chain, obj{"match-kernel-origin": []string{"static", "addon"}})
	x.Commit()
	want("chain rejecting the static origin", "absent")
	x = e.b.Begin()
	x.Set("/routing/filter", chain, obj{"match-kernel-origin": []string{"slaac"}})
	x.Commit()
	want("chain rejecting the slaac origin", "present")
}
