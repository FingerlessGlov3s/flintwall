package fw

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
)

var (
	ap = netip.MustParseAddrPort
	ad = netip.MustParseAddr
)

// conn is a made-up entry: orig from src to dst, the reply from rsrc to rdst.
func kconn(proto uint8, state string, id uint32, src, dst, rsrc, rdst string) Conn {
	s, d, rs, rd := ap(src), ap(dst), ap(rsrc), ap(rdst)
	return Conn{ProtoNum: proto, Protocol: protoWord(proto), TCPState: state, ID: id,
		Src: s.Addr(), SrcPort: s.Port(), Dst: d.Addr(), DstPort: d.Port(),
		ReplySrc: rs.Addr(), ReplySrcPort: rs.Port(), ReplyDst: rd.Addr(), ReplyDstPort: rd.Port()}
}

// A-4423: what a reset can end is an open TCP connection the rules see. The controls: UDP, an
// offloaded entry, and one closing or not yet answered are each removal only, with their reason.
func TestResetClassPicksOpenTCPOnly(t *testing.T) {
	tcp := kconn(6, "established", 1, "192.0.2.10:40000", "198.51.100.2:443", "198.51.100.2:443", "192.0.2.10:40000")
	cases := []struct {
		what string
		c    Conn
		want string
	}{
		{"established", tcp, ""},
		{"close-wait", func() Conn { c := tcp; c.TCPState = "close-wait"; return c }(), ""},
		{"udp", func() Conn { c := tcp; c.ProtoNum = 17; return c }(), whyNotTCP},
		{"offloaded", func() Conn { c := tcp; c.Offload = true; return c }(), whyOffloaded},
		{"hardware offloaded", func() Conn { c := tcp; c.HWOffload = true; return c }(), whyOffloaded},
		{"time-wait", func() Conn { c := tcp; c.TCPState = "time-wait"; return c }(), whyNotOpen},
		{"syn-sent", func() Conn { c := tcp; c.TCPState = "syn-sent"; return c }(), whyNotOpen},
		{"icmpv6", func() Conn { c := tcp; c.ProtoNum = 58; c.TCPState = ""; return c }(), whyNotTCP},
	}
	for _, c := range cases {
		if got := resetClass(&c.c); got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
}

// The rule answers exactly the ids given, both ways, after a fresh table of its own, and each
// element lapses by itself. The control: an id not given is not in it, and with none there are no
// elements.
func TestResetScriptNamesOnlyItsConnections(t *testing.T) {
	s := resetScript([]uint32{7, 4000000000})
	for _, want := range []string{
		"add table inet flintwall_reset\ndelete table inet flintwall_reset\ntable inet flintwall_reset {",
		"typeof ct id . ct direction", "flags timeout", "counter", "timeout 10s",
		"7 . original, 7 . reply", "4000000000 . original, 4000000000 . reply",
		"type filter hook forward priority -200; policy accept;",
		"meta l4proto tcp ct id . ct direction @kill reject with tcp reset",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the script lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, " 8 . ") || strings.Contains(s, "drop") || strings.Contains(s, "accept\n") {
		t.Errorf("the script names something it wasn't given:\n%s", s)
	}
	if strings.Contains(resetScript(nil), "elements") {
		t.Errorf("no ids, and elements: %s", resetScript(nil))
	}
}

// The counters as nft gives them (copied from nft 1.1.6): an element counts for its own id and
// direction only. The control: an element with no packets reads false.
func TestParseResetCountsReadsEachDirection(t *testing.T) {
	text := `{"nftables": [{"metainfo": {"version": "1.1.6", "release_name": "Commodore Bullmoose #7", "json_schema_version": 1}}, {"set": {"family": "inet", "name": "kill", "table": "flintwall_reset", "type": {"typeof": {"concat": [{"ct": {"key": "id"}}, {"ct": {"key": "direction"}}]}}, "handle": 2, "flags": ["timeout"], "timeout": 10, "elem": [{"elem": {"val": {"concat": [7, "original"]}, "expires": 9, "counter": {"packets": 2, "bytes": 104}}}, {"elem": {"val": {"concat": [2551989693, "original"]}, "expires": 9, "counter": {"packets": 0, "bytes": 0}}}, {"elem": {"val": {"concat": [2551989693, "reply"]}, "expires": 9, "counter": {"packets": 1, "bytes": 52}}}, {"elem": {"val": {"concat": [7, "reply"]}, "expires": 9, "counter": {"packets": 0, "bytes": 0}}}], "stmt": [{"counter": null}]}}]}`
	got, err := parseResetCounts(text)
	if err != nil {
		t.Fatal(err)
	}
	if got[7] != [2]bool{true, false} || got[2551989693] != [2]bool{false, true} {
		t.Errorf("counts: %v", got)
	}
	if _, ok := got[8]; ok {
		t.Errorf("an id nobody gave: %v", got)
	}
	if _, err := parseResetCounts("not json"); err == nil {
		t.Error("a listing that isn't JSON read as no counts")
	}
}

// sum16 is the one's complement sum, as a receiver checks a checksum: 0xffff when it is right.
func sum16(parts ...[]byte) uint16 {
	return ^inetChecksum(parts...)
}

// The probe is a bare SYN from the peer to the end, with checksums a receiver accepts, on both
// families. The control: a byte changed and the check fails.
func TestProbePacketIsAValidSYN(t *testing.T) {
	for _, c := range []struct{ src, dst string }{{"198.51.100.2:443", "192.0.2.10:40000"}, {"[2001:db8:b::2]:443", "[2001:db8:a::10]:40000"}} {
		src, dst := ap(c.src), ap(c.dst)
		p := probePacket(src, dst, 0x01020304)
		var hdr, tcp, pseudo []byte
		if src.Addr().Is4() {
			hdr, tcp = p[:20], p[20:]
			if len(p) != 40 || p[0] != 0x45 || p[9] != 6 || p[8] != 64 || binary.BigEndian.Uint16(p[2:]) != 40 {
				t.Fatalf("%s: IPv4 header: % x", c.src, hdr)
			}
			if sum16(hdr) != 0xffff {
				t.Errorf("%s: the IPv4 header checksum is wrong", c.src)
			}
			if netip.AddrFrom4([4]byte(p[12:16])) != src.Addr() || netip.AddrFrom4([4]byte(p[16:20])) != dst.Addr() {
				t.Errorf("%s: addresses % x", c.src, p[12:20])
			}
			pseudo = append(append(append([]byte{}, p[12:16]...), p[16:20]...), 0, 6, 0, 20)
		} else {
			hdr, tcp = p[:40], p[40:]
			if len(p) != 60 || p[0]>>4 != 6 || p[6] != 6 || p[7] != 64 || binary.BigEndian.Uint16(p[4:]) != 20 {
				t.Fatalf("%s: IPv6 header: % x", c.src, hdr)
			}
			if netip.AddrFrom16([16]byte(p[8:24])) != src.Addr() || netip.AddrFrom16([16]byte(p[24:40])) != dst.Addr() {
				t.Errorf("%s: addresses", c.src)
			}
			pseudo = append(append(append([]byte{}, p[8:24]...), p[24:40]...), 0, 0, 0, 20, 0, 0, 0, 6)
		}
		if binary.BigEndian.Uint16(tcp[0:]) != src.Port() || binary.BigEndian.Uint16(tcp[2:]) != dst.Port() || binary.BigEndian.Uint32(tcp[4:]) != 0x01020304 {
			t.Errorf("%s: ports or sequence: % x", c.src, tcp[:8])
		}
		if tcp[13] != 0x02 || tcp[12] != 0x50 {
			t.Errorf("%s: flags %#x, offset %#x: want a bare SYN", c.src, tcp[13], tcp[12])
		}
		if sum16(pseudo, tcp) != 0xffff {
			t.Errorf("%s: the TCP checksum is wrong", c.src)
		}
		tcp[15] ^= 1
		if sum16(pseudo, tcp) == 0xffff {
			t.Errorf("%s: the control: a changed byte still checks", c.src)
		}
	}
}

// A connection's socket on the box is the end whose address is the box's: its original source when
// the box made it, its reply source when the box took it. The control: a forwarded one has none.
func TestBoxSocketIsTheBoxsEnd(t *testing.T) {
	own := func(a netip.Addr) bool { return a == ad("192.0.2.1") || a == ad("2001:db8::1") }
	out := kconn(6, "established", 1, "192.0.2.1:40000", "198.51.100.2:443", "198.51.100.2:443", "192.0.2.1:40000")
	in := kconn(6, "established", 2, "[2001:db8:c::5]:50000", "[2001:db8:113::10]:22", "[2001:db8::1]:22", "[2001:db8:c::5]:50000")
	fwd := kconn(6, "established", 3, "192.0.2.10:40000", "198.51.100.2:443", "198.51.100.2:443", "203.0.113.1:61000")
	if l, r, ok := boxSocket(&out, own); !ok || l != ap("192.0.2.1:40000") || r != ap("198.51.100.2:443") {
		t.Errorf("made by the box: %v %v %v", l, r, ok)
	}
	if l, r, ok := boxSocket(&in, own); !ok || l != ap("[2001:db8::1]:22") || r != ap("[2001:db8:c::5]:50000") {
		t.Errorf("taken by the box, through a destination NAT: %v %v %v", l, r, ok)
	}
	if _, _, ok := boxSocket(&fwd, own); ok {
		t.Error("a forwarded connection has no socket on the box")
	}
	// Each end of a forwarded one is sent a SYN from the peer it sees: through a source NAT the
	// server sees the box's public address.
	e := probeEnds(&fwd)
	if e[0] != [2]netip.AddrPort{ap("198.51.100.2:443"), ap("192.0.2.10:40000")} || e[1] != [2]netip.AddrPort{ap("203.0.113.1:61000"), ap("198.51.100.2:443")} {
		t.Errorf("probe ends: %v", e)
	}
}

// resetLab is a firewall whose kill walks table, with the kernel's side faked and recorded.
type resetLab struct {
	f        *Firewall
	table    []Conn
	deleted  []uint32
	probes   [][2]netip.AddrPort
	scripts  []string
	answered map[uint32][2]bool
	loadErr  error
	destroy  map[netip.AddrPort]bool
}

func newResetLab(t *testing.T, table []Conn) *resetLab {
	t.Helper()
	l := &resetLab{f: connViewFirewall(t, 0), table: table, answered: map[uint32][2]bool{}, destroy: map[netip.AddrPort]bool{}}
	savedWalk, savedKill, savedDel, savedProbe, savedDestroy, savedOwn := connWalk, killWalk, deleteConns, sendProbe, destroySocket, boxAddresses
	t.Cleanup(func() {
		connWalk, killWalk, deleteConns, sendProbe, destroySocket, boxAddresses = savedWalk, savedKill, savedDel, savedProbe, savedDestroy, savedOwn
	})
	connWalk = func(fn func(*Conn) bool) (map[tuple]string, error) {
		for i := range l.table {
			c := l.table[i]
			fn(&c)
		}
		return map[tuple]string{}, nil
	}
	killWalk = func(match func(*Conn) bool) (int, int, error) {
		m := 0
		for i := range l.table {
			c := l.table[i]
			if match(&c) {
				m++
				l.deleted = append(l.deleted, c.ID)
			}
		}
		return m, m, nil
	}
	deleteConns = func(cs []Conn) (int, error) {
		for _, c := range cs {
			l.deleted = append(l.deleted, c.ID)
		}
		return len(cs), nil
	}
	sendProbe = func(src, dst netip.AddrPort) error {
		l.probes = append(l.probes, [2]netip.AddrPort{src, dst})
		return nil
	}
	destroySocket = func(local, remote netip.AddrPort) (bool, error) { return l.destroy[local], nil }
	boxAddresses = func() (func(netip.Addr) bool, error) {
		return func(a netip.Addr) bool { return a == ad("192.0.2.1") || a == ad("2001:db8::1") }, nil
	}
	l.f.fakeNft = func(stdin string, args []string) (string, error) {
		if stdin != "" {
			l.scripts = append(l.scripts, stdin)
			if strings.Contains(stdin, "table inet flintwall_reset {") {
				return "", l.loadErr
			}
			return "", nil
		}
		if strings.Join(args, " ") == "-j list set inet flintwall_reset kill" {
			var el []string
			for id, g := range l.answered {
				for i, dir := range []string{"original", "reply"} {
					n := 0
					if g[i] {
						n = 1
					}
					el = append(el, fmt.Sprintf(`{"elem": {"val": {"concat": [%d, %q]}, "counter": {"packets": %d, "bytes": 0}}}`, id, dir, n))
				}
			}
			return `{"nftables": [{"set": {"name": "kill", "elem": [` + strings.Join(el, ",") + `]}}]}`, nil
		}
		return "", nil
	}
	return l
}

func (l *resetLab) wasDeleted(id uint32) bool {
	for _, d := range l.deleted {
		if d == id {
			return true
		}
	}
	return false
}

// resetTable is a table of both families: a forwarded TCP connection answered from both ends (1),
// one answered from one end (2), one from neither (3), a UDP flow (4), an offloaded TCP one (5), the
// box's own (6), and, outside the match, an unrelated TCP connection (9), the control.
func resetTableOf() []Conn {
	off := kconn(6, "established", 5, "192.0.2.15:40005", "198.51.100.2:443", "198.51.100.2:443", "192.0.2.15:40005")
	off.Offload = true
	return []Conn{
		kconn(6, "established", 1, "192.0.2.10:40001", "198.51.100.2:443", "198.51.100.2:443", "203.0.113.1:61001"),
		kconn(6, "established", 2, "[2001:db8:a::10]:40002", "[2001:db8:b::2]:443", "[2001:db8:b::2]:443", "[2001:db8:a::10]:40002"),
		kconn(6, "established", 3, "192.0.2.13:40003", "198.51.100.2:443", "198.51.100.2:443", "192.0.2.13:40003"),
		kconn(17, "", 4, "192.0.2.14:40004", "198.51.100.2:443", "198.51.100.2:443", "192.0.2.14:40004"),
		off,
		kconn(6, "established", 6, "[2001:db8::1]:40006", "[2001:db8:b::2]:443", "[2001:db8:b::2]:443", "[2001:db8::1]:40006"),
		kconn(6, "established", 9, "192.0.2.19:40009", "198.51.100.9:22", "198.51.100.9:22", "192.0.2.19:40009"),
	}
}

// A-4423: kill reset=yes resets what it can, says what it did by the kernel's counters, removes
// every matched entry, sends nothing to and deletes nothing of an unmatched one, and always takes
// its table away. The controls: the unmatched connection (9), and the UDP and offloaded ones, which
// get no probe and no element.
func TestKillResetSaysWhatItDid(t *testing.T) {
	l := newResetLab(t, resetTableOf())
	l.answered[1] = [2]bool{true, true}
	l.answered[2] = [2]bool{false, true}
	l.destroy[ap("[2001:db8::1]:40006")] = true
	// The count first: what would go, and of it what a reset could end.
	pre, err := l.f.connAction(t.Context(), "kill", map[string]any{"dst-port": 443, "reset": true})
	if err != nil || pre["would-kill"] != 6 || pre["would-reset"] != 4 || len(l.deleted)+len(l.scripts)+len(l.probes) != 0 {
		t.Fatalf("the count: %v, %v, and acted: %v %v %v", pre, err, l.deleted, l.scripts, l.probes)
	}
	out, err := l.f.connAction(t.Context(), "kill", map[string]any{"dst-port": 443, "reset": true, "confirm": true})
	if err != nil {
		t.Fatal(err)
	}
	if out["killed"] != 6 || out["reset"] != 2 || out["reset-one-end"] != 1 || out["removed-only"] != 3 {
		t.Errorf("counts: %v", out)
	}
	why, _ := out["removed-only-why"].(map[string]int)
	if why[whyNotTCP] != 1 || why[whyOffloaded] != 1 || why[whyNoAnswer] != 1 || len(why) != 3 {
		t.Errorf("why: %v", out["removed-only-why"])
	}
	note := fmt.Sprint(out["note"])
	for _, w := range []string{"1 forwarded TCP connections reset at both ends", "1 of the box's own", "1 reset at one end only", "UDP and other protocols can only be removed"} {
		if !strings.Contains(note, w) {
			t.Errorf("the note lacks %q: %s", w, note)
		}
	}
	for _, id := range []uint32{1, 2, 3, 4, 5, 6} {
		if !l.wasDeleted(id) {
			t.Errorf("connection %d matched and was left", id)
		}
	}
	if l.wasDeleted(9) {
		t.Error("the control: an unmatched connection was deleted")
	}
	// Probes go to the forwarded three only, two each, from the peer each end sees.
	if len(l.probes) != 6 {
		t.Errorf("probes: %v", l.probes)
	}
	for _, p := range l.probes {
		if p[1].Port() == 22 || p[1].Port() == 40004 || p[1].Port() == 40005 || p[1].Port() == 40006 {
			t.Errorf("a probe to a connection that isn't reset this way: %v", p)
		}
	}
	if l.probes[0] != [2]netip.AddrPort{ap("198.51.100.2:443"), ap("192.0.2.10:40001")} || l.probes[1] != [2]netip.AddrPort{ap("203.0.113.1:61001"), ap("198.51.100.2:443")} {
		t.Errorf("the first connection's probes: %v", l.probes[:2])
	}
	load := l.scripts[0]
	for _, id := range []string{"1 . original", "2 . original", "3 . original"} {
		if !strings.Contains(load, id) {
			t.Errorf("the rule lacks %s:\n%s", id, load)
		}
	}
	for _, id := range []string{" 4 . ", " 5 . ", " 6 . ", " 9 . "} {
		if strings.Contains(load, id) {
			t.Errorf("the rule names %q, which isn't reset by it:\n%s", id, load)
		}
	}
	if last := l.scripts[len(l.scripts)-1]; last != "add table inet flintwall_reset\ndelete table inet flintwall_reset\n" {
		t.Errorf("the table was not removed at the end: %q", last)
	}
	if l.f.resetting.Load() {
		t.Error("the flag stayed set")
	}
}

// Fail closed: a rule that can't be loaded leaves the forwarded TCP connections as they were, not
// removed without the reset asked for, says so, and still removes the table. The control: the UDP
// one, which needs no rule, is removed.
func TestKillResetFailsClosedWithoutItsRule(t *testing.T) {
	l := newResetLab(t, resetTableOf())
	l.loadErr = errors.New("Error: Could not process rule: No such file or directory")
	_, err := l.f.connAction(t.Context(), "kill", map[string]any{"dst-port": 443, "reset": true, "confirm": true})
	if err == nil || !strings.Contains(err.Error(), "left as they were") {
		t.Fatalf("a failed load: %v", err)
	}
	for _, id := range []uint32{1, 2, 3} {
		if l.wasDeleted(id) {
			t.Errorf("connection %d was removed without its reset", id)
		}
	}
	if !l.wasDeleted(4) {
		t.Error("the control: the UDP flow is removed as a plain kill removes it")
	}
	if len(l.probes) != 0 {
		t.Errorf("probes with no rule to answer them: %v", l.probes)
	}
	if last := l.scripts[len(l.scripts)-1]; !strings.HasPrefix(last, "add table inet flintwall_reset\ndelete table") || strings.Contains(last, "{") {
		t.Errorf("the table was not removed after the failure: %q", last)
	}
}

// A cancelled request still removes the table, and the entries it held are still removed: the
// reset ends early, and says what it got. The control is the run above, which waits for answers.
func TestKillResetCancelledStillCleansUp(t *testing.T) {
	l := newResetLab(t, resetTableOf())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	out, err := l.f.connAction(ctx, "kill", map[string]any{"dst-port": 443, "reset": true, "confirm": true})
	if err != nil {
		t.Fatal(err)
	}
	if out["reset"] != 0 || !l.wasDeleted(1) {
		t.Errorf("cancelled: %v, deleted %v", out, l.deleted)
	}
	if last := l.scripts[len(l.scripts)-1]; !strings.Contains(last, "delete table inet flintwall_reset") || strings.Contains(last, "{") {
		t.Errorf("the table stayed: %q", last)
	}
}

// E-FW-95: a second reset while one runs is refused, as it would remove the first one's table. The
// control: once the first is done, it runs. And reset is not a filter: a kill with it and a match
// is not refused with E-FW-77.
func TestKillResetOneAtATime(t *testing.T) {
	l := newResetLab(t, resetTableOf())
	l.f.resetting.Store(true)
	_, err := l.f.connAction(t.Context(), "kill", map[string]any{"dst-port": 443, "reset": true, "confirm": true})
	if len(l.deleted) != 0 {
		t.Fatalf("a second reset deleted %v", l.deleted)
	}
	wantState(t, err, "E-FW-95")
	l.f.resetting.Store(false)
	if _, err := l.f.connAction(t.Context(), "kill", map[string]any{"dst-port": 443, "reset": true, "confirm": true}); err != nil {
		t.Errorf("the control: %v", err)
	}
	// Without reset the kill is as it was: no rule, no probe.
	l2 := newResetLab(t, resetTableOf())
	out, err := l2.f.connAction(t.Context(), "kill", map[string]any{"dst-port": 443, "confirm": true})
	if err != nil || out["killed"] != 6 || len(l2.scripts) != 0 || len(l2.probes) != 0 || out["reset"] != nil {
		t.Errorf("a plain kill: %v, %v, scripts %v, probes %v", out, err, l2.scripts, l2.probes)
	}
}

// A-4424: a reset's table that no kill owns, left by a core that stopped during one, is removed by
// the next apply; one that a kill holds is not. Mirrors the trace's table.
func TestAnApplyRemovesAStrayResetTableOnly(t *testing.T) {
	run := func(resetting bool) (script string) {
		s, err := New(Options{Root: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		s.fakeNft = func(stdin string, args []string) (string, error) {
			if strings.Contains(stdin, resetTable) && strings.Contains(stdin, "delete table") {
				script = stdin
			}
			return `{"nftables":[]}`, nil
		}
		s.resetting.Store(resetting)
		data := &opData{d: &Desired{Out: &nft.Output{}}, strayReset: true}
		if err := s.Apply(context.Background(), []recon.Op{{Data: data}}); err != nil {
			t.Logf("apply: %v", err)
		}
		return script
	}
	if script := run(true); script != "" {
		t.Errorf("a kill held its table, and the apply deleted it:\n%s", script)
	}
	if script := run(false); !strings.Contains(script, "delete table inet flintwall_reset") {
		t.Errorf("the control: a stray table is removed: %q", script)
	}
	// And the plan says so.
	s, _ := New(Options{Root: t.TempDir()})
	ops := s.Plan(&Desired{Out: &nft.Output{}}, &Actual{StrayReset: true, Chains: map[string]tableBlock{}, Sets: map[string]tableBlock{}, Counters: map[string]bool{}})
	found := false
	for _, o := range ops {
		if o.Object == "table "+resetTable && o.Kind == "remove" {
			found = true
		}
	}
	if !found {
		t.Errorf("the plan has no removal of the stray table: %v", ops)
	}
}
