//go:build linux

package ppp

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"golang.org/x/sys/unix"
)

// PPPoE discovery tags, RFC 2516 and RFC 4638.
const (
	tagEnd        = 0x0000
	tagService    = 0x0101
	tagACName     = 0x0102
	tagHostUniq   = 0x0103
	tagCookie     = 0x0104
	tagRelay      = 0x0110
	tagMaxPayload = 0x0120
	codePADI      = 0x09
	codePADO      = 0x07
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// padiFrame is the discovery request, from the interface's hardware address. An interface with no
// six-byte address carries no PPPoE.
func padiFrame(hw net.HardwareAddr, uniq []byte) ([]byte, error) {
	if len(hw) != 6 {
		return nil, recon.Refused("E-PPP-12", "it has no Ethernet address, so it carries no PPPoE discovery")
	}
	frame := make([]byte, 0, 64)
	frame = append(frame, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	frame = append(frame, hw...)
	frame = append(frame, 0x88, 0x63, 0x11, codePADI, 0, 0, 0, 0)
	// The Max-Payload tag asks for 1500, so the offer says what the concentrator would give.
	tags := []byte{0x01, 0x01, 0, 0, 0x01, 0x20, 0, 2, 0x05, 0xdc, 0x01, 0x03, 0, 8}
	tags = append(tags, uniq...)
	binary.BigEndian.PutUint16(frame[18:], uint16(len(tags)))
	return append(frame, tags...), nil
}

// Scan sends one PADI and lists the PADOs answering it, with its own Host-Uniq, so it's safe
// beside a live session. No PADR is sent, so nothing is made.
// The offers are one for each source address and at most maxOffers; more says others were left out.
func Scan(ctx context.Context, ifname string, timeout time.Duration) (offers []map[string]any, more bool, err error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, false, recon.Refused("E-PPP-12", "interface %s isn't there: %v", ifname, err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(ethPPPoED)))
	if err != nil {
		return nil, false, err
	}
	defer unix.Close(fd)
	sa := &unix.SockaddrLinklayer{Protocol: htons(ethPPPoED), Ifindex: ifi.Index}
	if err := unix.Bind(fd, sa); err != nil {
		return nil, false, err
	}
	uniq := make([]byte, 8)
	rand.Read(uniq)
	frame, err := padiFrame(ifi.HardwareAddr, uniq)
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", ifi.Name, err)
	}
	dst := &unix.SockaddrLinklayer{Protocol: htons(ethPPPoED), Ifindex: ifi.Index, Halen: 6, Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}
	if err := unix.Sendto(fd, frame, 0, dst); err != nil {
		return nil, false, err
	}
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 1600)
	var set offerSet
	for time.Now().Before(deadline) && ctx.Err() == nil {
		left := time.Until(deadline)
		tv := unix.NsecToTimeval(left.Nanoseconds())
		unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return set.offers(), set.More, err
		}
		if o := parsePADO(buf[:n], uniq); o != nil {
			set.add(o)
		}
	}
	return set.offers(), set.More, nil
}

func parsePADO(f []byte, uniq []byte) map[string]any {
	if len(f) < 20 || f[12] != 0x88 || f[13] != 0x63 || f[15] != codePADO {
		return nil
	}
	l := int(binary.BigEndian.Uint16(f[18:]))
	body := f[20:]
	if l > len(body) {
		l = len(body)
	}
	body = body[:l]
	o := map[string]any{"mac-address": net.HardwareAddr(f[6:12]).String(), "service": []string{}, "ac-name": "", "ppp-max-payload": "none", "cookie": false, "relay-id": false}
	mine := false
	var svc []string
	for len(body) >= 4 {
		t, tl := binary.BigEndian.Uint16(body), int(binary.BigEndian.Uint16(body[2:]))
		if 4+tl > len(body) {
			break
		}
		v := body[4 : 4+tl]
		switch t {
		case tagService:
			svc = append(svc, string(v))
		case tagACName:
			o["ac-name"] = string(v)
		case tagHostUniq:
			mine = hex.EncodeToString(v) == hex.EncodeToString(uniq)
		case tagCookie:
			o["cookie"] = true
		case tagRelay:
			o["relay-id"] = true
		case tagMaxPayload:
			if len(v) == 2 {
				o["ppp-max-payload"] = fmt.Sprint(binary.BigEndian.Uint16(v))
			}
		}
		if t == tagEnd {
			break
		}
		body = body[4+tl:]
	}
	if !mine {
		return nil
	}
	if svc != nil {
		o["service"] = svc
	}
	return o
}

// TestMTU sends ICMP echoes with do-not-fragment across the session, and finds the largest
// IP packet that gets an answer, between 576 and the session's MRU, as RFC 4638 recommends.
func TestMTU(ctx context.Context, ifname, dst string, mru int) (map[string]any, error) {
	host, zone, _ := strings.Cut(dst, "%")
	a, err := netip.ParseAddr(host)
	if err != nil {
		return nil, fmt.Errorf("the peer's address %q: %w", dst, err)
	}
	v6 := a.Is6()
	fam, proto, hdr := unix.AF_INET, unix.IPPROTO_ICMP, 28
	if v6 {
		fam, proto, hdr = unix.AF_INET6, unix.IPPROTO_ICMPV6, 48
	}
	fd, err := unix.Socket(fam, unix.SOCK_RAW, proto)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err := unix.BindToDevice(fd, ifname); err != nil {
		return nil, err
	}
	if v6 {
		unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE)
	} else {
		unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
	}
	var to unix.Sockaddr
	if v6 {
		sa := &unix.SockaddrInet6{Addr: a.As16()}
		if zone != "" {
			if ifi, err := net.InterfaceByName(zone); err == nil {
				sa.ZoneId = uint32(ifi.Index)
			}
		}
		to = sa
	} else {
		to = &unix.SockaddrInet4{Addr: a.As4()}
	}
	id := uint16(time.Now().UnixNano())
	seq := uint16(0)
	try := func(size int) bool {
		seq++
		msg := make([]byte, size-hdr+8)
		if v6 {
			msg[0] = 128
		} else {
			msg[0] = 8
		}
		binary.BigEndian.PutUint16(msg[4:], id)
		binary.BigEndian.PutUint16(msg[6:], seq)
		if !v6 {
			binary.BigEndian.PutUint16(msg[2:], icmpSum(msg))
		}
		for attempt := 0; attempt < 2; attempt++ {
			if err := unix.Sendto(fd, msg, 0, to); err != nil {
				return false
			}
			deadline := time.Now().Add(time.Second)
			buf := make([]byte, 65536)
			for time.Now().Before(deadline) {
				tv := unix.NsecToTimeval(time.Until(deadline).Nanoseconds())
				unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
				n, _, err := unix.Recvfrom(fd, buf, 0)
				if err != nil {
					break
				}
				r := buf[:n]
				if !v6 && n > 20 {
					r = buf[int(buf[0]&0xf)*4 : n]
				}
				want := byte(0)
				if v6 {
					want = 129
				}
				if len(r) >= 8 && r[0] == want && binary.BigEndian.Uint16(r[4:]) == id && binary.BigEndian.Uint16(r[6:]) == seq {
					return true
				}
			}
		}
		return false
	}
	lo, hi := 576, mru
	if v6 {
		lo = 1280
	}
	tried := []string{}
	if !try(lo) {
		return map[string]any{"largest": 0, "tried": []string{fmt.Sprintf("%d: no answer", lo)}, "mru": mru}, nil
	}
	tried = append(tried, fmt.Sprintf("%d: answered", lo))
	best := lo
	for lo <= hi && ctx.Err() == nil {
		mid := (lo + hi) / 2
		if mid <= best {
			mid = best + 1
			if mid > hi {
				break
			}
		}
		if try(mid) {
			best, lo = mid, mid+1
			tried = append(tried, fmt.Sprintf("%d: answered", mid))
		} else {
			hi = mid - 1
			tried = append(tried, fmt.Sprintf("%d: no answer", mid))
		}
	}
	return map[string]any{"largest": best, "mru": mru, "full-size": best >= mru, "tried": tried, "family": map[bool]string{false: "ipv4", true: "ipv6"}[v6]}, nil
}

func icmpSum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}
