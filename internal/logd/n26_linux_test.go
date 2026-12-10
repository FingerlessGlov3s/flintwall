//go:build linux

package logd

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// T-LOGD-8, the large datagram on the real /dev/log socket, against the built logd.
// logd reads /dev/log into a 256 KiB buffer, so a datagram of about 70 KiB, which the old 64 KiB
// buffer cut, arrives whole and is not counted; one of 300 KiB, which only a sender that raised its
// send buffer can make, is cut by the kernel, counted in syslog-truncated and marked in its message.
// The 70 KiB one is the control for the 300 KiB one, and the counter is read before and after each.
// A unix datagram socket has no address family, so IPv4 and IPv6 don't apply here.
func TestDevLogLargeDatagrams(t *testing.T) {
	needRoot(t)
	p := newProc(t)
	p.start()
	cl := p.client()

	send := func(prefix string, size int, force bool) {
		t.Helper()
		s, err := net.Dial("unixgram", p.devlog)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if force {
			raw, err := s.(*net.UnixConn).SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			var serr error
			if err := raw.Control(func(fd uintptr) { serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, 4<<20) }); err != nil || serr != nil {
				t.Fatalf("raising the send buffer: %v %v", err, serr)
			}
		}
		head := "<38>Nov 11 12:00:00 sshd[1]: " + prefix + " "
		if n, err := s.Write([]byte(head + strings.Repeat("x", size-len(head)))); err != nil || n != size {
			t.Fatalf("sending %d bytes: wrote %d: %v", size, n, err)
		}
	}
	find := func(prefix string) *Entry {
		t.Helper()
		var found *Entry
		waitFor(t, prefix+" in logd's memory", 10*time.Second, func() bool {
			es, err := cl.Read(context.Background(), Filter{Text: prefix})
			if err != nil || len(es) != 1 {
				return false
			}
			found = &es[0]
			return true
		})
		return found
	}

	if st := p.status(); st.SyslogTruncated != 0 {
		t.Fatalf("a fresh logd has already cut %d datagrams", st.SyslogTruncated)
	}
	const mark = " [cut: longer than flintwall-logd reads]"

	// About 70 KiB: whole, not counted.
	m70 := marker()
	send(m70, 70*1024, false)
	e := find(m70)
	if !strings.HasSuffix(e.Message, strings.Repeat("x", 1024)) || strings.HasSuffix(e.Message, mark) || len(e.Message) < 70*1024-100 {
		t.Errorf("the 70 KiB datagram: %d bytes, ends %q", len(e.Message), e.Message[max(0, len(e.Message)-60):])
	}
	if n := p.status().SyslogTruncated; n != 0 {
		t.Errorf("a 70 KiB datagram was counted as cut: syslog-truncated %d", n)
	}

	// 300 KiB, past the buffer: cut, counted once, marked.
	m300 := marker()
	send(m300, 300*1024, true)
	e = find(m300)
	if !strings.HasSuffix(e.Message, mark) || len(e.Message) > 256*1024+len(mark) || len(e.Message) < 200*1024 {
		t.Errorf("the 300 KiB datagram: %d bytes, ends %q", len(e.Message), e.Message[max(0, len(e.Message)-60):])
	}
	if n := p.status().SyslogTruncated; n != 1 {
		t.Errorf("syslog-truncated after one cut datagram: %d, want 1", n)
	}

	// And the 70 KiB one after it is still whole and the counter stays at 1: the cut one didn't
	// leave the reader in a state that marks what follows.
	m70b := marker()
	send(m70b, 70*1024, false)
	e = find(m70b)
	if strings.HasSuffix(e.Message, mark) || p.status().SyslogTruncated != 1 {
		t.Errorf("a datagram after the cut one: %d bytes, truncated=%d", len(e.Message), p.status().SyslogTruncated)
	}
}

// T-LOGD-9 (IPv6 only: the walk of extension headers has no IPv4 counterpart): the firewall's
// log line for an IPv6 TCP SYN reads its ports and flags through an authentication header, and through
// destination options and an authentication header, as it does for the plain SYN. The packets are sent
// raw from the namespace, and the line is read as logd made it from what the kernel handed over. The
// control is the plain SYN's line; a packet whose authentication header is cut short gets no ports,
// which neither parser may invent. The same walker serves the connection log's helper, which a unit
// test holds to this one; end to end that helper's use of it is visible only through TCP rules, which
// nftables never matches behind an authentication header (see TestConnectionLogIPv6AuthHeader).
func TestNflogIPv6AuthHeader(t *testing.T) {
	if !inNetns(t) {
		return
	}
	netSetup(t)
	nft(t, `table inet logdtest {
	chain out {
		type filter hook output priority 0;
		ip6 daddr 2001:db8:1::7 log group 7 prefix "fw:self>wan:log-v6 " drop
	}
}`)
	p := newProc(t)
	p.start()
	p.setConfig(memoryConfig(7))
	time.Sleep(500 * time.Millisecond)

	tcp := make([]byte, 24)
	tcp[0], tcp[1] = 0xc9, 0x3b // 51515
	tcp[2], tcp[3] = 0x01, 0xbb // 443
	tcp[12] = 6 << 4
	tcp[13] = 0x02 // SYN
	tcp[20], tcp[21], tcp[22], tcp[23] = 2, 4, 0x05, 0x78
	ah := func(next byte) []byte {
		return append([]byte{next, 4, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1}, make([]byte, 12)...)
	}
	dst := &unix.SockaddrInet6{Addr: [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 1, 15: 7}}
	send := func(proto int, payload []byte) {
		t.Helper()
		fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW, proto)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		// The rule drops what it logs, which the sender is told as EPERM: expected, as sendUDP's.
		if err := unix.Sendto(fd, payload, 0, dst); err != nil && !errors.Is(err, unix.EPERM) {
			t.Fatalf("sending protocol %d: %v", proto, err)
		}
	}
	send(unix.IPPROTO_TCP, tcp)
	send(unix.IPPROTO_AH, append(ah(6), tcp...))
	send(unix.IPPROTO_DSTOPTS, append(append([]byte{51, 0, 1, 4, 0, 0, 0, 0}, ah(6)...), tcp...))
	send(unix.IPPROTO_AH, ah(6)[:12]) // an authentication header that claims 24 bytes and has 12

	var es []Entry
	waitFor(t, "four firewall lines", 5*time.Second, func() bool {
		es = p.read(Filter{Actions: []string{"m"}, Topics: []string{"firewall"}})
		return len(es) >= 4
	})
	var full, cut int
	for _, e := range es {
		t.Logf("%s", e.Text())
		f := e.Fields
		switch {
		case f.Get("spt") == "51515" && f.Get("dpt") == "443" && f.Get("proto") == "tcp" && strings.Contains(f.Get("flags"), "SYN"):
			full++
		case f.Get("spt") == "" && f.Get("dpt") == "":
			cut++
		default:
			t.Errorf("a line that is neither the SYN nor the cut header: %s", e.Text())
		}
	}
	if full != 3 || cut != 1 {
		t.Errorf("%d lines read the SYN through to its ports (plain, AH, destination options and AH), %d had none: want 3 and 1", full, cut)
	}
}
