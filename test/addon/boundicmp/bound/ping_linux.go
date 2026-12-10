//go:build linux

package bound

import (
	"errors"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Probe is one echo request.
type Probe struct {
	Dev     string // bound with SO_BINDTODEVICE; empty leaves the socket unbound
	Dst     netip.Addr
	TTL     int // the hop limit; 0 leaves the kernel's
	Seq     int
	Payload []byte
	Timeout time.Duration
}

func errnoName(err error) string {
	var e syscall.Errno
	if errors.As(err, &e) {
		if n := unix.ErrnoName(e); n != "" {
			return n
		}
	}
	return err.Error()
}

// Ping sends one echo request from a ping socket and waits for its reply or an error about it. The
// socket is a datagram ICMP socket, which needs the caller's group in net.ipv4.ping_group_range and
// no capability, as an addon allowed to ping has. SO_BINDTODEVICE is set before anything binds the
// socket, which the kernel lets an unprivileged process do.
func Ping(p Probe) Result {
	r := Result{Dev: p.Dev, Dst: p.Dst.String(), TTL: p.TTL, Seq: p.Seq}
	v6 := p.Dst.Is6() && !p.Dst.Is4In6()
	fam, proto := unix.AF_INET, unix.IPPROTO_ICMP
	if v6 {
		fam, proto = unix.AF_INET6, unix.IPPROTO_ICMPV6
	}
	fd, err := unix.Socket(fam, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, proto)
	if err != nil {
		r.Outcome, r.Errno = "socket-error", "socket: "+errnoName(err)
		return r
	}
	defer unix.Close(fd)
	if p.Dev != "" {
		if err := unix.BindToDevice(fd, p.Dev); err != nil {
			r.Outcome, r.Errno = "socket-error", "SO_BINDTODEVICE: "+errnoName(err)
			return r
		}
	}
	if v6 {
		err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVERR, 1)
		if err == nil && p.TTL > 0 {
			err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, p.TTL)
		}
	} else {
		err = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_RECVERR, 1)
		if err == nil && p.TTL > 0 {
			err = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, p.TTL)
		}
	}
	if err != nil {
		r.Outcome, r.Errno = "socket-error", "setsockopt: "+errnoName(err)
		return r
	}
	var sa unix.Sockaddr
	if v6 {
		s := &unix.SockaddrInet6{Addr: p.Dst.As16()}
		sa = s
	} else {
		sa = &unix.SockaddrInet4{Addr: p.Dst.Unmap().As4()}
	}
	start := time.Now()
	if err := unix.Sendto(fd, BuildEcho(v6, p.Seq, p.Payload), 0, sa); err != nil {
		r.Outcome, r.Errno = "send-error", errnoName(err)
		return r
	}
	deadline := start.Add(p.Timeout)
	buf := make([]byte, 2048)
	oob := make([]byte, 512)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			r.Outcome = "timeout"
			return r
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, int(left/time.Millisecond)+1)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			r.Outcome, r.Errno = "socket-error", "poll: "+errnoName(err)
			return r
		}
		if n == 0 {
			continue
		}
		if fds[0].Revents&unix.POLLERR != 0 {
			if done := readErr(fd, v6, p.Seq, buf, oob, &r); done {
				r.RTTms = ms(time.Since(start))
				return r
			}
			continue
		}
		if fds[0].Revents&unix.POLLIN != 0 {
			n, from, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				continue
			}
			seq, ok := ParseEcho(v6, buf[:n])
			if !ok || seq != p.Seq {
				continue
			}
			r.Outcome, r.RTTms = "reply", ms(time.Since(start))
			switch a := from.(type) {
			case *unix.SockaddrInet4:
				r.From = netip.AddrFrom4(a.Addr).String()
			case *unix.SockaddrInet6:
				r.From = netip.AddrFrom16(a.Addr).String()
			}
			return r
		}
	}
}

// readErr takes one error off the socket's queue. It's this probe's if it quotes this sequence
// number, or quotes nothing (a local error has no packet to quote).
func readErr(fd int, v6 bool, seq int, buf, oob []byte, r *Result) bool {
	n, oobn, _, _, err := unix.Recvmsg(fd, buf, oob, unix.MSG_ERRQUEUE)
	if err != nil {
		return false
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return false
	}
	for _, m := range msgs {
		if !(m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_RECVERR) &&
			!(m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_RECVERR) {
			continue
		}
		e, ok := ParseExtErr(m.Data)
		if !ok {
			continue
		}
		if q, ok := QuotedSeq(v6, buf[:n]); ok && q != seq {
			return false
		}
		r.Outcome = "icmp-error"
		r.Errno = errnoName(syscall.Errno(e.Errno))
		r.Origin = e.OriginName()
		r.ICMPType, r.ICMPCode = int(e.Type), int(e.Code)
		if e.Offender.IsValid() {
			r.From = e.Offender.String()
		}
		return true
	}
	return false
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// Trace probes with hop limits 1 to max, one probe each, and stops at the first reply or at an
// error that isn't a hop limit running out.
func Trace(p Probe, max int) []Result {
	var out []Result
	for ttl := 1; ttl <= max; ttl++ {
		q := p
		q.TTL, q.Seq = ttl, p.Seq+ttl
		r := Ping(q)
		out = append(out, r)
		if r.Outcome == "reply" || (r.Outcome == "icmp-error" && !TimeExceeded(r)) || r.Outcome == "send-error" || r.Outcome == "socket-error" {
			break
		}
	}
	return out
}
