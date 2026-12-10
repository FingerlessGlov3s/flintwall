//go:build linux

package proc

import (
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
)

// UDPSockets reads the kernel's UDP socket tables for sockets bound to these ports: what a daemon
// really has open, which may differ from its config when an address couldn't be bound.
func UDPSockets(ports map[int]bool) []string {
	out := []string{}
	for _, f := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(data), "\n")[1:] {
			fs := strings.Fields(l)
			if len(fs) < 4 {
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
			if a.Is6() && !a.Is4In6() {
				out = append(out, fmt.Sprintf("[%s]:%d", a, p))
			} else {
				out = append(out, fmt.Sprintf("%s:%d", a.Unmap(), p))
			}
		}
	}
	sort.Strings(out)
	return out
}

// procAddr reads /proc/net's hex address: 4 bytes for IPv4, 16 for IPv6, each 32-bit word in host
// order, which on every platform here is little-endian.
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
