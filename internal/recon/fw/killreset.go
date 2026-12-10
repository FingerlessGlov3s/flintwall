package fw

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/netguard"
	"flintwall.org/flintwall/internal/recon"
)

// A kill with reset=yes ends a TCP connection, not only its entry (A-4423). Removing the entry alone
// leaves both ends open, and the next packet of a flow the rules accept makes a new one
// (nf_conntrack_tcp_loose): the old kill forgot a flow and the flow went on. With reset:
//
//   - The box's own sockets are destroyed through sock_diag, which sends the far end a reset and
//     gives the local program an error (the kernel's tcp_abort).
//   - A forwarded connection gets a rule, in a table of its own, that answers every packet of that
//     entry, either way, with a TCP reset built by the kernel from the packet itself, so its
//     sequence number is right. Each end is then sent one bare SYN, at the link layer past the
//     box's own rules; an open TCP socket answers it with an ACK that says where it is (RFC 5961's
//     challenge ACK, or an older stack's ACK), and that ACK meets the rule. So an end that is idle
//     is reset as well as one that is sending.
//   - The rule's set counts, by entry and direction, what it answered: that is what the result
//     says was reset, as the kernel counted it, not what was meant.
//   - Then the entries are deleted and the table removed, on every path.
//
// UDP and other protocols have nothing to reset: they are removed, and the result says so. An
// offloaded entry's packets skip the rules, so it is removed only, and the result says that too.

// resetTable is the table a kill with reset=yes loads while it runs (A-4424).
const resetTable = "flintwall_reset"

const (
	// resetElementTimeout is how long the kernel keeps each of the set's elements: if the core stops
	// in the middle, the rule matches nothing after this, before any reconcile removes the table.
	resetElementTimeout = 10 * time.Second
	// resetWait is the longest a kill waits for the ends to answer. Most answer within a round trip.
	resetWait = 2 * time.Second
	// resetPoll is how often the set's counters are read meanwhile.
	resetPoll = 50 * time.Millisecond
	// resetMax is the most connections one kill resets. Past it they are removed only, and said so.
	resetMax = 4096
)

// Why a matched connection was removed without a reset. The words are the result's.
const (
	whyNotTCP     = "not-tcp"
	whyOffloaded  = "offloaded"
	whyNotOpen    = "not-open"
	whyOverLimit  = "over-limit"
	whyNoAnswer   = "no-answer"
	whyBoxSocket  = "box-socket-not-found"
	whyProbeError = "probe-not-sent"
)

// whyText is each reason as the note says it.
var whyText = map[string]string{
	whyNotTCP:     "not TCP (UDP and other protocols can only be removed)",
	whyOffloaded:  "offloaded, so their packets skip the rules",
	whyNotOpen:    "not open (a handshake not answered yet, or already closing)",
	whyOverLimit:  fmt.Sprintf("past the %d one kill resets", resetMax),
	whyNoAnswer:   "no packet came from either end in time",
	whyBoxSocket:  "the box's own, with no open socket left to destroy",
	whyProbeError: "no packet could be sent to either end, and none came",
}

// resetClass is "" for a connection a reset can end, or why it can only be removed.
func resetClass(c *Conn) string {
	switch {
	case c.ProtoNum != 6:
		return whyNotTCP
	case c.Offload || c.HWOffload:
		return whyOffloaded
	}
	switch c.TCPState {
	case "established", "syn-recv", "fin-wait", "close-wait", "last-ack":
		return ""
	}
	return whyNotOpen
}

// connKey is a connection by its original tuple and zone, so a walk the kernel interrupted and
// walked again holds each once.
type connKey struct {
	t    tuple
	zone uint16
}

func keyOf(c *Conn) connKey {
	return connKey{tuple{src: c.Src, dst: c.Dst, proto: c.ProtoNum, sp: c.SrcPort, dp: c.DstPort}, c.Zone}
}

// resetScript is the table that answers the connections ids name with a TCP reset, either way, and
// counts what it answered. Each element goes by itself after resetElementTimeout. It replaces any
// table of the name, so a stray one is not added to.
func resetScript(ids []uint32) string {
	var b strings.Builder
	fmt.Fprintf(&b, "add table %[1]s %[2]s\ndelete table %[1]s %[2]s\ntable %[1]s %[2]s {\n", nft.Family, resetTable)
	fmt.Fprintf(&b, "\tset kill {\n\t\ttypeof ct id . ct direction\n\t\tflags timeout\n\t\tcounter\n\t\ttimeout %ds\n", int(resetElementTimeout/time.Second))
	if len(ids) > 0 {
		var el []string
		for _, id := range ids {
			el = append(el, fmt.Sprintf("%d . original, %d . reply", id, id))
		}
		b.WriteString("\t\telements = { " + strings.Join(el, ", ") + " }\n")
	}
	b.WriteString("\t}\n")
	// Ahead of every chain of the firewall's on forward, so a flow is answered before a later chain
	// could offload it.
	b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority -200; policy accept;\n")
	b.WriteString("\t\tmeta l4proto tcp ct id . ct direction @kill reject with tcp reset\n\t}\n}\n")
	return b.String()
}

// resetCounts is what the set's counters say it answered: for each id, a packet from the original
// side (whose sender was reset) and from the reply side.
type resetCounts map[uint32][2]bool

// parseResetCounts reads `nft -j list set` of the reset table's set.
func parseResetCounts(text string) (resetCounts, error) {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []struct {
					Elem struct {
						Val struct {
							Concat []json.RawMessage `json:"concat"`
						} `json:"val"`
						Counter struct {
							Packets uint64 `json:"packets"`
						} `json:"counter"`
					} `json:"elem"`
				} `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return nil, fmt.Errorf("reading the reset's counters: %w", err)
	}
	out := resetCounts{}
	for _, x := range doc.Nftables {
		if x.Set == nil {
			continue
		}
		for _, e := range x.Set.Elem {
			if len(e.Elem.Val.Concat) != 2 {
				continue
			}
			var id uint32
			var dir string
			if json.Unmarshal(e.Elem.Val.Concat[0], &id) != nil || json.Unmarshal(e.Elem.Val.Concat[1], &dir) != nil {
				continue
			}
			got := out[id]
			if e.Elem.Counter.Packets > 0 {
				switch dir {
				case "original":
					got[0] = true
				case "reply":
					got[1] = true
				}
			}
			out[id] = got
		}
	}
	return out, nil
}

// boxSocket is where a connection's socket on the box would be, local end first, and whether the
// connection has one: the box made it (its original source is the box's) or took it (its reply
// source is).
func boxSocket(c *Conn, local func(netip.Addr) bool) (l, r netip.AddrPort, ok bool) {
	switch {
	case local(c.Src):
		return netip.AddrPortFrom(c.Src, c.SrcPort), netip.AddrPortFrom(c.Dst, c.DstPort), true
	case local(c.ReplySrc):
		return netip.AddrPortFrom(c.ReplySrc, c.ReplySrcPort), netip.AddrPortFrom(c.ReplyDst, c.ReplyDstPort), true
	}
	return netip.AddrPort{}, netip.AddrPort{}, false
}

// probeEnds are the two SYNs a forwarded connection is sent, as each end sees its peer: to the
// original source from the address it sent to, and to the reply source from the address it answers.
func probeEnds(c *Conn) [2][2]netip.AddrPort {
	return [2][2]netip.AddrPort{
		{netip.AddrPortFrom(c.Dst, c.DstPort), netip.AddrPortFrom(c.Src, c.SrcPort)},
		{netip.AddrPortFrom(c.ReplyDst, c.ReplyDstPort), netip.AddrPortFrom(c.ReplySrc, c.ReplySrcPort)},
	}
}

// probePacket is a bare SYN from src to dst, IP header and all, with its checksums.
func probePacket(src, dst netip.AddrPort, seq uint32) []byte {
	s, d := src.Addr().Unmap(), dst.Addr().Unmap()
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:], src.Port())
	binary.BigEndian.PutUint16(tcp[2:], dst.Port())
	binary.BigEndian.PutUint32(tcp[4:], seq)
	tcp[12] = 5 << 4
	tcp[13] = 0x02 // SYN
	binary.BigEndian.PutUint16(tcp[14:], 1024)
	pseudo := append(append([]byte{}, s.AsSlice()...), d.AsSlice()...)
	if s.Is4() {
		pseudo = append(pseudo, 0, 6, 0, 20)
	} else {
		pseudo = append(pseudo, 0, 0, 0, 20, 0, 0, 0, 6)
	}
	binary.BigEndian.PutUint16(tcp[16:], inetChecksum(pseudo, tcp))
	if s.Is4() {
		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], 40)
		binary.BigEndian.PutUint16(ip[4:], uint16(rand.Uint32()))
		ip[6] = 0x40 // don't fragment
		ip[8] = 64
		ip[9] = 6
		copy(ip[12:16], s.AsSlice())
		copy(ip[16:20], d.AsSlice())
		binary.BigEndian.PutUint16(ip[10:], inetChecksum(ip))
		return append(ip, tcp...)
	}
	ip := make([]byte, 40)
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:], 20)
	ip[6] = 6
	ip[7] = 64
	copy(ip[8:24], s.AsSlice())
	copy(ip[24:40], d.AsSlice())
	return append(ip, tcp...)
}

// inetChecksum is the Internet checksum of the parts, end to end.
func inetChecksum(parts ...[]byte) uint16 {
	var sum uint32
	var odd []byte
	for _, p := range parts {
		p = append(odd, p...)
		odd = nil
		for len(p) >= 2 {
			sum += uint32(p[0])<<8 | uint32(p[1])
			p = p[2:]
		}
		if len(p) == 1 {
			odd = []byte{p[0]}
		}
	}
	if len(odd) == 1 {
		sum += uint32(odd[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// boxAddresses is the test of whether an address is one of the box's own; tests replace it.
// A failed read is the kill's error: without it a box socket would be taken for a forwarded one.
var boxAddresses = func() (func(netip.Addr) bool, error) {
	addrs, err := netguard.OwnAddrs()
	if err != nil {
		return nil, err
	}
	own := map[netip.Addr]bool{}
	for _, a := range addrs {
		own[a.Unmap().WithZone("")] = true
	}
	return func(a netip.Addr) bool { return own[a.Unmap().WithZone("")] }, nil
}

// killReset is kill with reset=yes, on the connections match says (A-4423).
func (s *Firewall) killReset(ctx context.Context, match func(*Conn) bool) (map[string]any, error) {
	// The table has one name, so a second reset, or a reconcile's removal of a stray one, would take
	// the first one's away.
	if !s.resetting.CompareAndSwap(false, true) {
		return nil, recon.Refused("E-FW-95", "a kill with reset is already running, and a second would remove its rule; try again in a few seconds")
	}
	defer s.resetting.Store(false)
	local, err := boxAddresses()
	if err != nil {
		return nil, fmt.Errorf("reading the box's addresses: %w", err)
	}
	why := map[string]int{}
	seen := map[connKey]bool{}
	var cands []Conn
	// One walk: what can be reset is held, and the rest is removed as the walk goes, as a plain kill
	// removes it.
	_, removed, err := killWalk(func(c *Conn) bool {
		if !match(c) {
			return false
		}
		k := keyOf(c)
		if seen[k] {
			return false // walked again after an interrupted walk; already held
		}
		w := resetClass(c)
		if w == "" && len(cands) >= resetMax {
			w = whyOverLimit
		}
		if w == "" {
			seen[k] = true
			cands = append(cands, *c)
			return false
		}
		why[w]++
		return true
	})
	if err != nil {
		return nil, fmt.Errorf("%d connections that could not be reset were removed before this: %w", removed, err)
	}
	var fwd []Conn
	boxReset := 0
	var leave []Conn // reset or not, these entries are deleted at the end
	for i := range cands {
		c := &cands[i]
		l, r, mine := boxSocket(c, local)
		if !mine {
			fwd = append(fwd, *c)
			continue
		}
		leave = append(leave, *c)
		ok, derr := destroySocket(l, r)
		switch {
		case ok:
			boxReset++
		case derr != nil:
			s.log.Warn("a kill with reset could not destroy the box's socket", "local", l.String(), "remote", r.String(), "err", derr)
			why[whyBoxSocket]++
		default:
			why[whyBoxSocket]++
		}
	}
	bothEnds, oneEnd, probeFails := 0, 0, 0
	var probeErr error
	if len(fwd) > 0 {
		ids := make([]uint32, len(fwd))
		for i := range fwd {
			ids[i] = fwd[i].ID
		}
		// Whatever happens next, the table goes: on an error, on a cancelled request, and after the
		// wait. If the core stops before this runs, each element lapses by itself, and the next
		// reconcile removes the table (A-4424).
		defer func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := s.run(cleanup, "add table "+nft.Family+" "+resetTable+"\ndelete table "+nft.Family+" "+resetTable+"\n", "-f", "-"); err != nil {
				s.log.Warn("a kill with reset could not remove its table; the next reconcile removes it", "err", err)
			}
		}()
		if _, err := s.run(ctx, resetScript(ids), "-f", "-"); err != nil {
			// Fail closed: the TCP connections are left as they were, not removed without the reset that
			// was asked for.
			removedBox, _ := deleteConns(leave)
			return nil, fmt.Errorf("the reset rule could not be loaded, so the %d forwarded TCP connections were left as they were (%d others removed): %w", len(fwd), removed+removedBox, err)
		}
		for i := range fwd {
			for _, e := range probeEnds(&fwd[i]) {
				if err := sendProbe(e[0], e[1]); err != nil {
					probeFails++
					if probeErr == nil {
						probeErr = err
					}
				}
			}
		}
		var got resetCounts
		deadline := s.o.Now().Add(resetWait)
		for {
			text, err := s.run(ctx, "", "-j", "list", "set", nft.Family, resetTable, "kill")
			if err == nil {
				got, err = parseResetCounts(text)
			}
			if err != nil {
				s.log.Warn("a kill with reset could not read its counters", "err", err)
			}
			if allAnswered(got, fwd) || !s.o.Now().Before(deadline) || ctx.Err() != nil {
				break
			}
			sleepCtx(ctx, resetPoll)
		}
		for i := range fwd {
			g := got[fwd[i].ID]
			switch {
			case g[0] && g[1]:
				bothEnds++
			case g[0] || g[1]:
				oneEnd++
			case probeFails == 2*len(fwd):
				why[whyProbeError]++
			default:
				why[whyNoAnswer]++
			}
		}
		leave = append(leave, fwd...)
	}
	n, derr := deleteConns(leave)
	if derr != nil {
		return nil, fmt.Errorf("%d removed, and deleting the rest failed: %w", removed+n, derr)
	}
	out := map[string]any{"killed": removed + n, "reset": bothEnds + boxReset, "reset-one-end": oneEnd}
	only := 0
	for _, v := range why {
		only += v
	}
	out["removed-only"] = only
	if only > 0 {
		out["removed-only-why"] = why
	}
	if probeFails > 0 {
		out["probes-not-sent"] = probeFails
		out["probe-error"] = probeErr.Error()
	}
	out["note"] = resetNote(bothEnds, boxReset, oneEnd, why)
	return out, nil
}

// allAnswered is whether every forwarded connection has been answered from both ends.
func allAnswered(got resetCounts, fwd []Conn) bool {
	for i := range fwd {
		if g := got[fwd[i].ID]; !g[0] || !g[1] {
			return false
		}
	}
	return true
}

// resetNote says in a sentence what a kill with reset did.
func resetNote(both, box, one int, why map[string]int) string {
	var parts []string
	if both > 0 {
		parts = append(parts, fmt.Sprintf("%d forwarded TCP connections reset at both ends", both))
	}
	if box > 0 {
		parts = append(parts, fmt.Sprintf("%d of the box's own TCP connections reset", box))
	}
	if one > 0 {
		parts = append(parts, fmt.Sprintf("%d reset at one end only (the other sent nothing in time)", one))
	}
	var whys []string
	for k := range why {
		whys = append(whys, k)
	}
	sort.Strings(whys)
	for _, k := range whys {
		parts = append(parts, fmt.Sprintf("%d removed only: %s", why[k], whyText[k]))
	}
	if len(parts) == 0 {
		return "nothing matched"
	}
	return strings.Join(parts, "; ")
}
