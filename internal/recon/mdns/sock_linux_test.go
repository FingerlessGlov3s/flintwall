//go:build linux

package mdns

import (
	"encoding/binary"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The TTL and hop limit are read from the control messages, beside the interface. A missing one is
// -1, which the core drops. Controls: both families with 255, and the interface read alongside.
func TestControlInfo(t *testing.T) {
	msg := func(level, typ int32, data []byte) []byte {
		b := make([]byte, unix.CmsgSpace(len(data)))
		h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
		h.Level, h.Type = level, typ
		h.SetLen(unix.CmsgLen(len(data)))
		copy(b[unix.CmsgLen(0):], data)
		return b
	}
	i32 := func(v int32) []byte { return binary.NativeEndian.AppendUint32(nil, uint32(v)) }
	pi4 := make([]byte, unix.SizeofInet4Pktinfo)
	binary.NativeEndian.PutUint32(pi4, 7)
	pi6 := make([]byte, unix.SizeofInet6Pktinfo)
	binary.NativeEndian.PutUint32(pi6[16:], 9)
	cat := func(parts ...[]byte) []byte {
		var o []byte
		for _, p := range parts {
			o = append(o, p...)
		}
		return o
	}
	for _, c := range []struct {
		name     string
		oob      []byte
		idx, ttl int
	}{
		{"v4 255", cat(msg(unix.IPPROTO_IP, unix.IP_PKTINFO, pi4), msg(unix.IPPROTO_IP, unix.IP_TTL, i32(255))), 7, 255},
		{"v4 64", cat(msg(unix.IPPROTO_IP, unix.IP_PKTINFO, pi4), msg(unix.IPPROTO_IP, unix.IP_TTL, i32(64))), 7, 64},
		{"v6 255", cat(msg(unix.IPPROTO_IPV6, unix.IPV6_PKTINFO, pi6), msg(unix.IPPROTO_IPV6, unix.IPV6_HOPLIMIT, i32(255))), 9, 255},
		{"v6 1", cat(msg(unix.IPPROTO_IPV6, unix.IPV6_PKTINFO, pi6), msg(unix.IPPROTO_IPV6, unix.IPV6_HOPLIMIT, i32(1))), 9, 1},
		{"no ttl", msg(unix.IPPROTO_IP, unix.IP_PKTINFO, pi4), 7, -1},
		{"short ttl", cat(msg(unix.IPPROTO_IP, unix.IP_PKTINFO, pi4), msg(unix.IPPROTO_IP, unix.IP_TTL, []byte{255})), 7, -1},
		{"nothing", nil, 0, -1},
	} {
		idx, ttl := controlInfo(c.oob)
		if idx != c.idx || ttl != c.ttl {
			t.Errorf("%s: idx %d ttl %d, want %d %d", c.name, idx, ttl, c.idx, c.ttl)
		}
	}
}

// The kernel's own control messages, on loopback in both families, read back as the TTL and hop
// limit the sender set (not hand-built bytes).
func TestControlInfoFromTheKernel(t *testing.T) {
	for _, fam := range []int{4, 6} {
		domain, lo := unix.AF_INET, "127.0.0.1"
		if fam == 6 {
			domain, lo = unix.AF_INET6, "::1"
		}
		rx, err := unix.Socket(domain, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Skip(err)
		}
		defer unix.Close(rx)
		var to unix.Sockaddr
		if fam == 4 {
			if err := unix.SetsockoptInt(rx, unix.IPPROTO_IP, unix.IP_RECVTTL, 1); err != nil {
				t.Fatal(err)
			}
			unix.SetsockoptInt(rx, unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
			unix.Bind(rx, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}})
			to, _ = unix.Getsockname(rx)
		} else {
			if err := unix.SetsockoptInt(rx, unix.IPPROTO_IPV6, unix.IPV6_RECVHOPLIMIT, 1); err != nil {
				t.Fatal(err)
			}
			unix.SetsockoptInt(rx, unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
			if err := unix.Bind(rx, &unix.SockaddrInet6{Addr: [16]byte{15: 1}}); err != nil {
				t.Skip("no IPv6 loopback: ", err)
			}
			to, _ = unix.Getsockname(rx)
		}
		unix.SetsockoptTimeval(rx, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2})
		for _, want := range []int{255, 17} {
			tx, _ := unix.Socket(domain, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
			if fam == 4 {
				unix.SetsockoptInt(tx, unix.IPPROTO_IP, unix.IP_TTL, want)
			} else {
				unix.SetsockoptInt(tx, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, want)
			}
			if err := unix.Sendto(tx, []byte("x"), 0, to); err != nil {
				t.Fatalf("v%d send: %v (%s)", fam, err, lo)
			}
			unix.Close(tx)
			buf, oob := make([]byte, 16), make([]byte, 256)
			_, oobn, _, _, err := unix.Recvmsg(rx, buf, oob, 0)
			if err != nil {
				t.Fatalf("v%d recv: %v", fam, err)
			}
			if _, ttl := controlInfo(oob[:oobn]); ttl != want {
				t.Errorf("v%d: read ttl %d, sent %d", fam, ttl, want)
			}
		}
	}
}
