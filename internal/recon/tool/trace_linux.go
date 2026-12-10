//go:build linux

package tool

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/recon/netdev"
)

func probeFor(sp traceSpec) (prober, error) { return linuxProbe, nil }

// runID tells this daemon's probes from anyone else's ICMP echo.
var runID = uint16(rand.Uint32())

// control is the probes' socket setup: the health checks' (the interface, the mark, the class and
// the hop limit), and the don't-fragment bit.
func (sp traceSpec) control(ttl int) func(network, address string, c syscall.RawConn) error {
	base := netdev.ProbeControl(netdev.CheckSpec{SourceIface: sp.Iface, Mark: sp.Mark, DSCP: sp.DSCP, TTL: ttl})
	return func(network, address string, c syscall.RawConn) error {
		if err := base(network, address, c); err != nil {
			return err
		}
		if !sp.DF {
			return nil
		}
		var serr error
		v6 := sp.Target.Is6()
		if err := c.Control(func(fd uintptr) {
			if v6 {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
			} else {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
			}
		}); err != nil {
			return err
		}
		return serr
	}
}

func (sp traceSpec) ipAddr() *net.IPAddr {
	a := &net.IPAddr{IP: net.IP(sp.Target.AsSlice())}
	if sp.Target.IsLinkLocalUnicast() && sp.Iface != "" {
		a.Zone = sp.Iface
	}
	return a
}

func (sp traceSpec) local() string {
	if sp.Src.IsValid() {
		return sp.Src.String()
	}
	return ""
}

func (sp traceSpec) payload(header int) []byte {
	n := sp.Size - header
	if sp.Target.Is4() {
		n -= 20
	} else {
		n -= 40
	}
	return make([]byte, max(n, 0))
}

var counter atomic.Uint32

// idCounter numbers the echo identifiers: see probeID.
var idCounter atomic.Uint32

// probeID is the echo identifier of one probe. Connection tracking follows an echo by its identifier, so
// probes sent at once with one identifier are one new connection arriving several times, and the kernel
// drops the ones that lose the race to create it (the send fails with "operation not permitted", or the
// probe is lost). It is the first trace after the tracking has forgotten the path that meets it. A
// identifier of its own for each probe makes each a connection of its own.
func probeID() uint16 { return runID + uint16(idCounter.Add(1)) }

func rawNetwork(v6 bool) string {
	if v6 {
		return "ip6:ipv6-icmp"
	}
	return "ip4:icmp"
}

func addrOf(a net.Addr) netip.Addr {
	if ip, ok := a.(*net.IPAddr); ok {
		x, _ := netip.AddrFromSlice(ip.IP)
		return x.Unmap()
	}
	return netip.Addr{}
}

func linuxProbe(ctx context.Context, sp traceSpec, ttl, n int) probeResult {
	ctx, cancel := context.WithTimeout(ctx, sp.Timeout)
	defer cancel()
	var r probeResult
	var err error
	start := time.Now()
	switch sp.Proto {
	case "udp":
		r, err = probeUDP(ctx, sp, ttl, n)
	case "tcp":
		r, err = probeTCPHop(ctx, sp, ttl)
	default:
		r, err = probeICMPHop(ctx, sp, ttl, n)
	}
	if err != nil {
		return failedProbe(ctx, err)
	}
	if !r.Addr.IsValid() {
		return probeResult{Status: "timeout"}
	}
	r.RTT = time.Since(start)
	return r
}

func probeICMPHop(ctx context.Context, sp traceSpec, ttl, n int) (probeResult, error) {
	v6 := sp.Target.Is6()
	reqType, repType := byte(8), byte(0)
	if v6 {
		reqType, repType = 128, 129
	}
	lc := net.ListenConfig{Control: sp.control(ttl)}
	pc, err := lc.ListenPacket(ctx, rawNetwork(v6), sp.local())
	if err != nil {
		return probeResult{}, err
	}
	defer pc.Close()
	seq := uint16(counter.Add(1)) ^ uint16(n)<<8
	id := probeID()
	pl := sp.payload(8)
	msg := make([]byte, 8+len(pl))
	msg[0] = reqType
	binary.BigEndian.PutUint16(msg[4:], id)
	binary.BigEndian.PutUint16(msg[6:], seq)
	if !v6 {
		binary.BigEndian.PutUint16(msg[2:], netdev.ICMPSum(msg))
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = pc.SetDeadline(dl)
	}
	go func() { <-ctx.Done(); _ = pc.SetDeadline(time.Now()) }()
	if _, err := pc.WriteTo(msg, sp.ipAddr()); err != nil {
		return probeResult{}, err
	}
	buf := make([]byte, 1500)
	for {
		k, from, err := pc.ReadFrom(buf)
		if err != nil {
			return probeResult{}, err
		}
		src := addrOf(from)
		b := buf[:k]
		if len(b) >= 8 && b[0] == repType && src == sp.Target {
			if binary.BigEndian.Uint16(b[4:]) == id && binary.BigEndian.Uint16(b[6:]) == seq {
				return probeResult{Addr: src, Status: "reached", Reached: true}, nil
			}
			continue
		}
		e, ok := parseICMPError(v6, b)
		if !ok || len(e.transport) < 8 || e.transport[0] != reqType {
			continue
		}
		if binary.BigEndian.Uint16(e.transport[4:]) == id && binary.BigEndian.Uint16(e.transport[6:]) == seq {
			return classify(v6, e, src, sp.Target), nil
		}
	}
}

func probeUDP(ctx context.Context, sp traceSpec, ttl, n int) (probeResult, error) {
	v6 := sp.Target.Is6()
	network := "udp4"
	if v6 {
		network = "udp6"
	}
	lc := net.ListenConfig{Control: sp.control(ttl)}
	local := net.JoinHostPort(sp.local(), strconv.Itoa(sp.SPort))
	if sp.local() == "" {
		local = ":" + strconv.Itoa(sp.SPort)
	}
	pc, err := lc.ListenPacket(ctx, network, local)
	if err != nil {
		return probeResult{}, err
	}
	defer pc.Close()
	raw, err := net.ListenPacket(rawNetwork(v6), "")
	if err != nil {
		return probeResult{}, err
	}
	defer raw.Close()
	lport := pc.LocalAddr().(*net.UDPAddr).Port
	dport := sp.Port + n
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	go func() { <-ctx.Done(); _ = raw.SetDeadline(time.Now()) }()
	dst := &net.UDPAddr{IP: net.IP(sp.Target.AsSlice()), Port: dport}
	if sp.Target.IsLinkLocalUnicast() {
		dst.Zone = sp.Iface
	}
	if _, err := pc.WriteTo(sp.payload(8), dst); err != nil {
		return probeResult{}, err
	}
	buf := make([]byte, 1500)
	for {
		k, from, err := raw.ReadFrom(buf)
		if err != nil {
			return probeResult{}, err
		}
		e, ok := parseICMPError(v6, buf[:k])
		if !ok || len(e.transport) < 4 {
			continue
		}
		if int(binary.BigEndian.Uint16(e.transport[0:])) == lport && int(binary.BigEndian.Uint16(e.transport[2:])) == dport {
			return classify(v6, e, addrOf(from), sp.Target), nil
		}
	}
}

// probeTCPHop sends one SYN with this TTL: the target's SYN-ACK or reset ends the path, and a router's
// ICMP error, quoting the SYN's ports, is a hop.
func probeTCPHop(ctx context.Context, sp traceSpec, ttl int) (probeResult, error) {
	v6 := sp.Target.Is6()
	raw, err := net.ListenPacket(rawNetwork(v6), "")
	if err != nil {
		return probeResult{}, err
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	var lport atomic.Int32
	base := sp.control(ttl)
	d := net.Dialer{Control: func(network, address string, c syscall.RawConn) error {
		if err := base(network, address, c); err != nil {
			return err
		}
		var serr error
		if err := c.Control(func(fd uintptr) {
			var sa unix.Sockaddr
			if v6 {
				s := &unix.SockaddrInet6{Port: sp.SPort}
				if sp.Src.IsValid() {
					s.Addr = sp.Src.As16()
				}
				sa = s
			} else {
				s := &unix.SockaddrInet4{Port: sp.SPort}
				if sp.Src.IsValid() {
					s.Addr = sp.Src.As4()
				}
				sa = s
			}
			if serr = unix.Bind(int(fd), sa); serr != nil {
				return
			}
			got, err := unix.Getsockname(int(fd))
			if err != nil {
				serr = err
				return
			}
			switch g := got.(type) {
			case *unix.SockaddrInet4:
				lport.Store(int32(g.Port))
			case *unix.SockaddrInet6:
				lport.Store(int32(g.Port))
			}
		}); err != nil {
			return err
		}
		return serr
	}}
	dialed := make(chan error, 1)
	dctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		c, err := d.DialContext(dctx, "tcp", net.JoinHostPort(sp.Target.String(), strconv.Itoa(sp.Port)))
		if c != nil {
			c.Close()
		}
		dialed <- err
	}()
	found := make(chan probeResult, 1)
	go func() {
		buf := make([]byte, 1500)
		for {
			k, from, err := raw.ReadFrom(buf)
			if err != nil {
				return
			}
			e, ok := parseICMPError(v6, buf[:k])
			if !ok || len(e.transport) < 4 || lport.Load() == 0 {
				continue
			}
			if int32(binary.BigEndian.Uint16(e.transport[0:])) == lport.Load() && int(binary.BigEndian.Uint16(e.transport[2:])) == sp.Port {
				found <- classify(v6, e, addrOf(from), sp.Target)
				return
			}
		}
	}()
	select {
	case r := <-found:
		return r, nil
	case err := <-dialed:
		if err == nil || errors.Is(err, unix.ECONNREFUSED) {
			return probeResult{Addr: sp.Target, Status: "reached", Reached: true}, nil
		}
		// Give an ICMP error that is on its way a moment to be read.
		select {
		case r := <-found:
			return r, nil
		case <-time.After(50 * time.Millisecond):
		}
		return probeResult{}, err
	case <-ctx.Done():
		return probeResult{}, ctx.Err()
	}
}
