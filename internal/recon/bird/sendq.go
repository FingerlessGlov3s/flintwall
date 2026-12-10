package bird

import (
	"encoding/hex"
	"os"
	"strconv"
	"strings"

	"net/netip"
)

// procSendQueue is the bytes in the kernel's send queue (unsent and not yet acknowledged) of the TCP connections whose
// far end is a neighbour's address on the BGP port, from /proc/net/tcp and tcp6, summed. Either end may hold the port,
// as the session may have been opened from either side.
func procSendQueue(nb netip.Addr) int64 {
	return sendQueueIn(nb, "/proc/net/tcp", "/proc/net/tcp6")
}

func sendQueueIn(nb netip.Addr, files ...string) int64 { return sendQueuesIn(files...)[nb] }

// sendQueuesIn reads the socket tables once and sums the send queues by the far end's address.
func sendQueuesIn(files ...string) map[netip.Addr]int64 {
	totals := map[netip.Addr]int64{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for i, ln := range strings.Split(string(data), "\n") {
			fs := strings.Fields(ln)
			if i == 0 || len(fs) < 5 {
				continue
			}
			_, lport, ok1 := procAddr(fs[1])
			remote, rport, ok2 := procAddr(fs[2])
			if !ok1 || !ok2 || (lport != 179 && rport != 179) || fs[3] != "01" {
				continue
			}
			if tx, _, ok := strings.Cut(fs[4], ":"); ok {
				if n, err := strconv.ParseInt(tx, 16, 64); err == nil {
					totals[remote] += n
				}
			}
		}
	}
	return totals
}

// procAddr reads an address:port of /proc/net/tcp, whose address is each 32-bit word written in the host's byte order (the
// little-endian machines this runs on write them reversed).
func procAddr(s string) (netip.Addr, int, bool) {
	a, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	port, err := strconv.ParseInt(p, 16, 32)
	b, err2 := hex.DecodeString(a)
	if err != nil || err2 != nil || (len(b) != 4 && len(b) != 16) {
		return netip.Addr{}, 0, false
	}
	for w := 0; w < len(b); w += 4 {
		b[w], b[w+1], b[w+2], b[w+3] = b[w+3], b[w+2], b[w+1], b[w]
	}
	addr, _ := netip.AddrFromSlice(b)
	return addr.Unmap(), int(port), true
}
