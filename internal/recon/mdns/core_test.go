package mdns

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// A message written out by hand, byte by byte, from RFC 1035's layout: the codec has to read what
// it didn't write, including a label with a dot and a compression pointer.
func TestParseReadsWhatItDidntWrite(t *testing.T) {
	var b []byte
	b = append(b, 0, 0, 0x84, 0, 0, 0, 0, 2, 0, 0, 0, 0) // response, 2 answers
	// PTR _ipp._tcp.local -> "Mr. Smith's Printer"._ipp._tcp.local
	ptrOwner := len(b)
	b = append(b, 4, '_', 'i', 'p', 'p', 4, '_', 't', 'c', 'p', 5, 'l', 'o', 'c', 'a', 'l', 0)
	b = append(b, 0, 12, 0, 1, 0, 0, 0x11, 0x94)
	inst := []byte("Mr. Smith's Printer")
	b = append(b, 0, byte(1+len(inst)+2))
	b = append(b, byte(len(inst)))
	b = append(b, inst...)
	b = append(b, 0xc0, byte(ptrOwner))
	// A printer.local 192.0.2.7, cache flush
	b = append(b, 7, 'p', 'r', 'i', 'n', 't', 'e', 'r', 0xc0, byte(ptrOwner+10))
	b = append(b, 0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 0, 2, 7)
	m, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Answers) != 2 || !m.Response() {
		t.Fatalf("%+v", m)
	}
	if got := m.Answers[0].Target; len(got) != 4 || got[0] != "Mr. Smith's Printer" || got.String() != `Mr\. Smith's Printer._ipp._tcp.local.` {
		t.Errorf("PTR target read as %q", got.String())
	}
	a := m.Answers[1]
	if a.Name.String() != "printer.local." || !a.Flush || a.Class != 1 || a.TTL != 120 || a.Addr != netip.MustParseAddr("192.0.2.7") {
		t.Errorf("A read as %+v", a)
	}
	// And back: what it writes, it reads the same.
	out, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	m2, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if m2.Answers[0].Target.Key() != m.Answers[0].Target.Key() || m2.Answers[1].Addr != a.Addr || !m2.Answers[1].Flush {
		t.Errorf("round trip: %+v", m2)
	}
	// A pointer forward, which could make a loop, is refused.
	bad := slices.Clone(b)
	bad[len(bad)-16] = 0xc0
	bad[len(bad)-15] = 0xff
	if _, err := Parse(bad); err == nil {
		t.Error("a forward pointer was followed")
	}
}

var (
	iot4  = netip.MustParseAddrPort("198.51.100.20:5353")
	lan4  = netip.MustParseAddrPort("192.0.2.30:5353")
	lan6  = netip.MustParseAddrPort("[2001:db8:1::30]:5353")
	boxV4 = netip.MustParseAddr("192.0.2.1")
)

func newTestCore(rules ...Rule) *Core {
	c := NewCore(func(a netip.Addr) bool { return a == boxV4 })
	c.SetRules(rules)
	return c
}

func castRule() Rule {
	return Rule{ID: "r1", Name: "cast", From: []string{"iot"}, To: []string{"lan"}, Services: []string{"_googlecast._tcp"}, V4: true, V6: true, Rate: 1000}
}

func n(s string) Name { return ParseName(s) }

func announcement(inst, host string, addrs ...string) *Msg {
	m := &Msg{Flags: 0x8400}
	m.Answers = append(m.Answers,
		RR{Name: n("_googlecast._tcp.local"), Type: TypePTR, Class: 1, TTL: 4500, Target: n(inst + "._googlecast._tcp.local")},
		RR{Name: n(inst + "._googlecast._tcp.local"), Type: TypeSRV, Class: 1, Flush: true, TTL: 120, Port: 8009, Target: n(host + ".local")},
		RR{Name: n(inst + "._googlecast._tcp.local"), Type: TypeTXT, Class: 1, Flush: true, TTL: 4500, Data: []byte("\x05fn=TV")},
		RR{Name: n("_ssh._tcp.local"), Type: TypePTR, Class: 1, TTL: 4500, Target: n(inst + "._ssh._tcp.local")},
	)
	for _, a := range addrs {
		ad := netip.MustParseAddr(a)
		typ := TypeA
		if ad.Is6() {
			typ = TypeAAAA
		}
		m.Additional = append(m.Additional, RR{Name: n(host + ".local"), Type: typ, Class: 1, Flush: true, TTL: 120, Addr: ad})
	}
	return m
}

func pack(t *testing.T, m *Msg) []byte {
	t.Helper()
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parseOut(t *testing.T, o Out) *Msg {
	t.Helper()
	m, err := Parse(o.Data)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func names(m *Msg) []string {
	var out []string
	for _, rr := range append(slices.Clone(m.Answers), m.Additional...) {
		s := rr.Name.String()
		if rr.Type == TypeA || rr.Type == TypeAAAA {
			s += " " + rr.Addr.String()
		}
		if rr.Type == TypePTR {
			s += " -> " + rr.Target.String()
		}
		out = append(out, s)
	}
	return out
}

// settle marks every name as asked about on a link, with the wait over, so answers go out at once.
func settle(c *Core, now time.Time, k *Msg, ifname string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.checked[ifname] == nil {
		c.checked[ifname] = map[string]time.Time{}
	}
	for _, rr := range append(slices.Clone(k.Answers), k.Additional...) {
		c.checked[ifname][rr.Name.Key()] = now.Add(-CheckWait)
		if rr.Type == TypePTR {
			c.checked[ifname][rr.Target.Key()] = now.Add(-CheckWait)
		}
	}
}

func TestAnswersAreCutToTheListedType(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newTestCore(castRule())
	m := announcement("Hall TV", "hall-tv", "198.51.100.20", "fe80::1", "2001:db8:2::20", "169.254.3.4")
	settle(c, now, m, "lan")
	out := c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, m)})
	if len(out) != 1 || out[0].If != "lan" {
		t.Fatalf("out: %+v", out)
	}
	got := strings.Join(names(parseOut(t, out[0])), "\n")
	for _, want := range []string{"_googlecast._tcp.local. -> Hall TV._googlecast._tcp.local.", "hall-tv.local. 198.51.100.20", "hall-tv.local. 2001:db8:2::20"} {
		if !strings.Contains(got, want) {
			t.Errorf("relayed is missing %q:\n%s", want, got)
		}
	}
	for _, not := range []string{"_ssh", "fe80::1", "169.254.3.4"} {
		if strings.Contains(got, not) {
			t.Errorf("relayed %q:\n%s", not, got)
		}
	}
	st, _ := c.Stats("r1", now)
	if st.Dropped[DropNotListed] != 1 || st.Dropped[DropLinkLocal] != 2 || st.Answers["ipv4"] != 1 {
		t.Errorf("counters: %+v", st)
	}
	if len(st.Seen) != 1 || st.Seen[0].Name != "Hall TV" || st.Seen[0].Host != "hall-tv.local." || st.Seen[0].Port != 8009 ||
		!slices.Equal(st.Seen[0].Addresses, []string{"198.51.100.20", "2001:db8:2::20"}) {
		t.Errorf("seen: %+v", st.Seen)
	}
	// The control: with any, _ssh goes too.
	r := castRule()
	r.Services = []string{"any"}
	c2 := newTestCore(r)
	settle(c2, now, m, "lan")
	out = c2.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, m)})
	if len(out) != 1 || !strings.Contains(strings.Join(names(parseOut(t, out[0])), "\n"), "_ssh._tcp.local.") {
		t.Errorf("with any, _ssh wasn't relayed: %+v", out)
	}
}

func TestNothingFromTheClientsSideGoesBack(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newTestCore(castRule())
	m := announcement("Lounge", "lounge", "192.0.2.40")
	settle(c, now, m, "iot")
	if out := c.Handle(now, Packet{TTL: 255, Fam: 4, If: "lan", Src: lan4, Data: pack(t, m)}); len(out) != 0 {
		t.Errorf("a LAN announcement went to the IoT side: %+v", out)
	}
	// The control: with direction=both it does.
	r := castRule()
	r.Both = true
	c2 := newTestCore(r)
	settle(c2, now, m, "iot")
	if out := c2.Handle(now, Packet{TTL: 255, Fam: 4, If: "lan", Src: lan4, Data: pack(t, m)}); len(out) != 1 || out[0].If != "iot" {
		t.Errorf("with both, it wasn't relayed: %+v", out)
	}
	// One way, a query from the IoT side isn't relayed to the LAN either.
	q := &Msg{Questions: []Question{{Name: n("_googlecast._tcp.local"), Type: TypePTR, Class: 1}}}
	if out := c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, q)}); len(out) != 0 {
		t.Errorf("an IoT query went to the LAN: %+v", out)
	}
}

func TestQueriesLoseWhatTheyKnowAndTheirUnicastBit(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newTestCore(castRule())
	q := &Msg{
		Questions: []Question{
			{Name: n("_googlecast._tcp.local"), Type: TypePTR, Class: 1, QU: true},
			{Name: n("_printer._sub._googlecast._tcp.local"), Type: TypePTR, Class: 1},
			{Name: n("Hall TV._googlecast._tcp.local"), Type: TypeSRV, Class: 1},
			{Name: n("_services._dns-sd._udp.local"), Type: TypePTR, Class: 1},
			{Name: n("_ssh._tcp.local"), Type: TypePTR, Class: 1},
			{Name: n("desk.local"), Type: TypeA, Class: 1},
		},
		Answers:   []RR{{Name: n("_googlecast._tcp.local"), Type: TypePTR, Class: 1, TTL: 4500, Target: n("Kitchen._googlecast._tcp.local")}},
		Authority: []RR{{Name: n("desk.local"), Type: TypeA, Class: 1, TTL: 120, Addr: netip.MustParseAddr("192.0.2.30")}},
	}
	out := c.Handle(now, Packet{TTL: 255, Fam: 6, If: "lan", Src: lan6, Data: pack(t, q)})
	if len(out) != 1 || out[0].If != "iot" || out[0].Fam != 6 {
		t.Fatalf("out: %+v", out)
	}
	m := parseOut(t, out[0])
	if len(m.Answers)+len(m.Authority)+len(m.Additional) != 0 {
		t.Errorf("known answers or authority went out: %+v", m)
	}
	var qs []string
	for _, q := range m.Questions {
		if q.QU {
			t.Errorf("%s kept its unicast bit", q.Name)
		}
		qs = append(qs, q.Name.String())
	}
	want := []string{"_googlecast._tcp.local.", "_printer._sub._googlecast._tcp.local.", "Hall TV._googlecast._tcp.local.", "_services._dns-sd._udp.local."}
	if !slices.Equal(qs, want) {
		t.Errorf("questions %v, want %v", qs, want)
	}
	st, _ := c.Stats("r1", now)
	if st.Dropped[DropNotListed] != 2 || st.Queries["ipv6"] != 1 {
		t.Errorf("counters: %+v", st)
	}
	// Enumeration's answer is cut to the listed types.
	en := &Msg{Flags: 0x8400, Answers: []RR{
		{Name: n("_services._dns-sd._udp.local"), Type: TypePTR, Class: 1, TTL: 4500, Target: n("_googlecast._tcp.local")},
		{Name: n("_services._dns-sd._udp.local"), Type: TypePTR, Class: 1, TTL: 4500, Target: n("_ssh._tcp.local")},
	}}
	settle(c, now, en, "lan")
	out = c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, en)})
	if len(out) != 1 || strings.Join(names(parseOut(t, out[0])), ",") != "_services._dns-sd._udp.local. -> _googlecast._tcp.local." {
		t.Errorf("enumeration relayed as %+v", out)
	}
}

func TestFollowUpAddressQueries(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newTestCore(castRule())
	a := &Msg{Questions: []Question{{Name: n("hall-tv.local"), Type: TypeA, Class: 1}}}
	if out := c.Handle(now, Packet{TTL: 255, Fam: 4, If: "lan", Src: lan4, Data: pack(t, a)}); len(out) != 0 {
		t.Fatalf("a host nobody's relayed was asked for: %+v", out)
	}
	m := announcement("Hall TV", "hall-tv", "198.51.100.20")
	settle(c, now, m, "lan")
	c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, m)})
	later := now.Add(119 * time.Second)
	if out := c.Handle(later, Packet{TTL: 255, Fam: 4, If: "lan", Src: lan4, Data: pack(t, a)}); len(out) != 1 {
		t.Errorf("the SRV's target couldn't be asked for while it lives: %+v", out)
	}
	// And the answer, an A record alone, comes back.
	ans := &Msg{Flags: 0x8400, Answers: []RR{{Name: n("hall-tv.local"), Type: TypeA, Class: 1, Flush: true, TTL: 120, Addr: netip.MustParseAddr("198.51.100.20")}}}
	if out := c.Handle(later, Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, ans)}); len(out) != 1 {
		t.Errorf("the answer to a follow-up wasn't relayed: %+v", out)
	}
	if out := c.Handle(now.Add(121*time.Second), Packet{TTL: 255, Fam: 4, If: "lan", Src: lan4, Data: pack(t, a)}); len(out) != 0 {
		t.Errorf("asked for after the SRV ran out: %+v", out)
	}
}

func TestOwnAndLegacyPacketsAreNotRelayed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newTestCore(castRule())
	m := announcement("Hall TV", "hall-tv", "198.51.100.20")
	settle(c, now, m, "lan")
	if out := c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: netip.AddrPortFrom(boxV4, 5353), Data: pack(t, m)}); len(out) != 0 {
		t.Errorf("the box's own packet was relayed: %+v", out)
	}
	if out := c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: netip.MustParseAddrPort("198.51.100.20:40000"), Data: pack(t, m)}); len(out) != 0 {
		t.Errorf("a legacy unicast packet was relayed: %+v", out)
	}
	st, _ := c.Stats("r1", now)
	if st.Dropped[DropOwnPacket] != 1 || st.Dropped[DropLegacyUnicast] != 1 {
		t.Errorf("%+v", st.Dropped)
	}
	// The control.
	if out := c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, m)}); len(out) != 1 {
		t.Errorf("the same from the device wasn't relayed: %+v", out)
	}
}

func TestFiltersAndRateLimit(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	r := castRule()
	r.FromAddr = []netip.Prefix{netip.MustParsePrefix("198.51.100.20/32")}
	r.Instance = []string{"hall*"}
	r.Rate = 3
	c := newTestCore(r)
	m := announcement("Hall TV", "hall-tv", "198.51.100.20")
	settle(c, now, m, "lan")
	if out := c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: netip.MustParseAddrPort("198.51.100.21:5353"), Data: pack(t, m)}); len(out) != 0 {
		t.Errorf("from another address: %+v", out)
	}
	other := announcement("Kitchen", "kitchen", "198.51.100.20")
	settle(c, now, other, "lan")
	if out := c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, other)}); len(out) != 0 {
		t.Errorf("another instance name: %+v", out)
	}
	sent := 0
	for i := 0; i < 10; i++ {
		sent += len(c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, m)}))
	}
	if sent != 3 {
		t.Errorf("rate-limit=3 let %d of 10 through at once", sent)
	}
	if out := c.Handle(now.Add(time.Second), Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, m)}); len(out) != 1 {
		t.Errorf("a second later, the bucket hadn't refilled: %+v", out)
	}
	st, _ := c.Stats("r1", now)
	if st.Dropped[DropNotFromAddr] != 1 || st.Dropped[DropNotInstance] < 2 || st.Dropped[DropRateLimit] != 7 {
		t.Errorf("%+v", st.Dropped)
	}
}

func TestGoodbyesAreRelayedAndCounted(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newTestCore(castRule())
	m := announcement("Hall TV", "hall-tv", "198.51.100.20")
	settle(c, now, m, "lan")
	c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, m)})
	bye := announcement("Hall TV", "hall-tv", "198.51.100.20")
	for _, sec := range [][]RR{bye.Answers, bye.Additional} {
		for i := range sec {
			sec[i].TTL = 0
		}
	}
	out := c.Handle(now.Add(time.Second), Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, bye)})
	if len(out) != 1 {
		t.Fatalf("a goodbye wasn't relayed: %+v", out)
	}
	st, _ := c.Stats("r1", now)
	if st.Goodbyes["ipv4"] != 4 || len(st.Seen) != 0 {
		t.Errorf("goodbyes %+v, seen %+v", st.Goodbyes, st.Seen)
	}
}

func TestNamesClaimedOnTheOtherSideStayOut(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newTestCore(castRule())
	// A LAN host already announced printer.local, before anything was relayed.
	lanHost := &Msg{Flags: 0x8400, Answers: []RR{{Name: n("printer.local"), Type: TypeA, Class: 1, Flush: true, TTL: 120, Addr: netip.MustParseAddr("192.0.2.30")}}}
	c.Handle(now, Packet{TTL: 255, Fam: 4, If: "lan", Src: lan4, Data: pack(t, lanHost)})
	m := announcement("Hall TV", "printer", "198.51.100.20")
	out := c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, m)})
	// Names it hasn't asked lan about are asked about first, and nothing else goes yet.
	if len(out) != 1 || parseOut(t, out[0]).Response() {
		t.Fatalf("expected one question to lan: %+v", out)
	}
	asked := parseOut(t, out[0])
	var qs []string
	for _, q := range asked.Questions {
		qs = append(qs, q.Name.String())
	}
	if !slices.Contains(qs, "Hall TV._googlecast._tcp.local.") || slices.Contains(qs, "printer.local.") {
		t.Errorf("asked about %v: the instance, and not the name already claimed", qs)
	}
	if out := c.Tick(now.Add(CheckWait - time.Millisecond)); len(out) != 0 {
		t.Errorf("sent before the wait was up: %+v", out)
	}
	out = c.Tick(now.Add(CheckWait))
	if len(out) != 0 {
		t.Errorf("the instance pointing at a claimed host was relayed: %v", names(parseOut(t, out[0])))
	}
	st, _ := c.Stats("r1", now)
	if st.Dropped[DropNameConflict] == 0 || len(st.Conflicts) == 0 {
		t.Fatalf("no conflict recorded: %+v", st)
	}
	var cf *Conflict
	for i := range st.Conflicts {
		if st.Conflicts[i].Name == "printer.local." {
			cf = &st.Conflicts[i]
		}
	}
	if cf == nil || cf.ClaimedBy != "192.0.2.30" || cf.FromAddress != "198.51.100.20" || cf.ToInterface != "lan" || cf.FromInterface != "iot" {
		t.Errorf("conflicts: %+v", st.Conflicts)
	}
	// The control: a host whose name nobody on lan claims goes, once asked about.
	m2 := announcement("Kitchen", "kitchen", "198.51.100.20")
	c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, m2)})
	out = c.Tick(now.Add(CheckWait))
	if len(out) != 1 || !strings.Contains(strings.Join(names(parseOut(t, out[0])), ","), "kitchen.local. 198.51.100.20") {
		t.Errorf("kitchen wasn't relayed: %+v", out)
	}
	// The other family's copy of an announcement, a moment after the first, waits for the same
	// question's answer rather than going at once.
	t2 := now.Add(time.Hour)
	m3 := announcement("Porch", "porch", "198.51.100.20")
	first := c.Handle(t2, Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, m3)})
	if len(first) != 1 || parseOut(t, first[0]).Response() {
		t.Fatalf("the first copy: %+v", first)
	}
	if out := c.Handle(t2.Add(50*time.Millisecond), Packet{TTL: 255, Fam: 6, If: "iot", Src: netip.MustParseAddrPort("[2001:db8:2::20]:5353"), Data: pack(t, m3)}); len(out) != 0 {
		t.Errorf("the second copy overtook the question: %v", names(parseOut(t, out[0])))
	}
	claim := &Msg{Flags: 0x8400, Answers: []RR{{Name: n("porch.local"), Type: TypeA, Class: 1, Flush: true, TTL: 120, Addr: netip.MustParseAddr("192.0.2.33")}}}
	c.Handle(t2.Add(100*time.Millisecond), Packet{TTL: 255, Fam: 4, If: "lan", Src: netip.MustParseAddrPort("192.0.2.33:5353"), Data: pack(t, claim)})
	if out := c.Tick(t2.Add(time.Second)); len(out) != 0 {
		t.Errorf("relayed once the LAN claimed porch: %v", names(parseOut(t, out[0])))
	}
	// A probe on lan for a name claims it too, as the host wants it.
	probe := &Msg{Questions: []Question{{Name: n("garage.local"), Type: TypeANY, Class: 1}},
		Authority: []RR{{Name: n("garage.local"), Type: TypeA, Class: 1, TTL: 120, Addr: netip.MustParseAddr("192.0.2.31")}}}
	c.Handle(now, Packet{TTL: 255, Fam: 4, If: "lan", Src: netip.MustParseAddrPort("192.0.2.31:5353"), Data: pack(t, probe)})
	if _, ok := c.claimed(now, "lan", n("garage.local")); !ok {
		t.Error("a probe's name isn't counted as claimed")
	}
}

func TestRulesDontChain(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a := Rule{ID: "a", Name: "a", From: []string{"lan1"}, To: []string{"lan2"}, Both: true, Services: []string{"_googlecast._tcp"}, V4: true, Rate: 100}
	b := Rule{ID: "b", Name: "b", From: []string{"lan2"}, To: []string{"lan3"}, Services: []string{"_googlecast._tcp"}, V4: true, Rate: 100}
	c := newTestCore(a, b)
	m := announcement("One", "one", "198.51.100.20")
	settle(c, now, m, "lan2")
	settle(c, now, m, "lan3")
	out := c.Handle(now, Packet{TTL: 255, Fam: 4, If: "lan1", Src: iot4, Data: pack(t, m)})
	if len(out) != 1 || out[0].If != "lan2" {
		t.Fatalf("lan1's device: %+v", out)
	}
	// What rule a sent into lan2 comes back to the box from its own address, and stops there.
	if again := c.Handle(now, Packet{TTL: 255, Fam: 4, If: "lan2", Src: netip.AddrPortFrom(boxV4, 5353), Data: out[0].Data}); len(again) != 0 {
		t.Errorf("rule b passed on what rule a relayed: %+v", again)
	}
	// The control: lan2's own device goes to lan3 and lan1.
	two := announcement("Two", "two", "192.0.2.50")
	settle(c, now, two, "lan1")
	got := c.Handle(now, Packet{TTL: 255, Fam: 4, If: "lan2", Src: lan4, Data: pack(t, two)})
	var to []string
	for _, o := range got {
		to = append(to, o.If)
	}
	slices.Sort(to)
	if !slices.Equal(to, []string{"lan1", "lan3"}) {
		t.Errorf("lan2's device went to %v", to)
	}
}

func TestOneRuleNeverRelaysWithinASide(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	r := Rule{ID: "r", Name: "r", From: []string{"iot"}, To: []string{"lan1", "lan2", "lan3"}, Both: true, Services: []string{"_googlecast._tcp"}, V4: true, Rate: 100}
	c := newTestCore(r)
	m := announcement("Hall", "hall", "198.51.100.20")
	for _, i := range []string{"lan1", "lan2", "lan3", "iot"} {
		settle(c, now, m, i)
	}
	out := c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, m)})
	if len(out) != 3 {
		t.Errorf("one to three: %+v", out)
	}
	// A different host: the same names would be claimed on iot already.
	l1 := announcement("Desk", "desk", "192.0.2.30")
	settle(c, now, l1, "iot")
	out = c.Handle(now, Packet{TTL: 255, Fam: 4, If: "lan1", Src: lan4, Data: pack(t, l1)})
	if len(out) != 1 || out[0].If != "iot" {
		t.Errorf("lan1's went to %+v, not iot alone", out)
	}
}

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		p, s string
		ok   bool
	}{{"living room*", "living room tv", true}, {"*tv", "hall tv", true}, {"*", "", true}, {"a*b*c", "axxbyyc", true},
		{"a*b*c", "axxbyy", false}, {"hall", "hall tv", false}, {"*room*", "living room tv", true}} {
		if glob(c.p, c.s) != c.ok {
			t.Errorf("glob(%q, %q) = %v", c.p, c.s, !c.ok)
		}
	}
}

func TestPackRefusesALabelTooLong(t *testing.T) {
	m := &Msg{Questions: []Question{{Name: Name{strings.Repeat("x", 64), "local"}, Type: TypeA, Class: 1}}}
	if _, err := m.Pack(); err == nil {
		t.Error("a 64-byte label was written")
	}
	b, _ := (&Msg{Questions: []Question{{Name: n("a.local"), Type: TypeA, Class: 1}}}).Pack()
	if !bytes.Contains(b, []byte{1, 'a', 5, 'l', 'o', 'c', 'a', 'l', 0}) {
		t.Errorf("%x", b)
	}
}

func anyRule() Rule {
	return Rule{ID: "r1", Name: "all", From: []string{"iot"}, To: []string{"lan"}, Services: []string{"any"}, V4: true, V6: true, Rate: 1 << 30}
}

// flood sends packets of 20 SRV records each, all of whose instance and host names are new, from src.
func flood(t *testing.T, c *Core, start time.Time, src netip.AddrPort, tag string, packets int, hook func(i int, now time.Time)) {
	t.Helper()
	for i := 0; i < packets; i++ {
		now := start.Add(time.Duration(i) * time.Millisecond)
		m := &Msg{Flags: 0x8400}
		for j := 0; j < 20; j++ {
			inst, host := fmt.Sprintf("%s-%d-%d", tag, i, j), fmt.Sprintf("h%s-%d-%d", tag, i, j)
			m.Answers = append(m.Answers, RR{Name: n(inst + "._x._tcp.local"), Type: TypeSRV, Class: 1, TTL: 4500, Port: 1, Target: n(host + ".local")})
		}
		settle(c, now, m, "lan")
		c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: src, Data: pack(t, m)})
		if hook != nil {
			hook(i, now)
		}
	}
}

func sizes(c *Core) (seen, hosts, conflicts int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.rules {
		return len(s.seen), len(s.hosts), len(s.conflicts)
	}
	return
}

// A device on the From side announcing 100,000 distinct instances and hosts (5,000 packets of
// 20) leaves a rule's seen and hosts at most 2048 each (A-1093), one source at most 128 of them, and
// the real device that keeps announcing stays listed. Controls: before the flood the real device is
// listed, and a flood under the bounds keeps every entry.
func TestRelayStateBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	bad := netip.MustParseAddrPort("198.51.100.66:5353")
	// Control: 5 packets of 20 are all kept.
	c := newTestCore(anyRule())
	flood(t, c, now, bad, "ok", 5, nil)
	if s, h, _ := sizes(c); s != 100 || h != 100 {
		t.Fatalf("under the bounds seen=%d hosts=%d, want 100 and 100", s, h)
	}
	// The flood.
	c = newTestCore(anyRule())
	real := announcement("Hall TV", "hall-tv", "198.51.100.20")
	announce := func(at time.Time) {
		settle(c, at, real, "lan")
		c.Handle(at, Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, real)})
	}
	announce(now)
	listed := func() bool {
		st, _ := c.Stats("r1", now)
		for _, s := range st.Seen {
			if s.Name == "Hall TV" {
				return true
			}
		}
		return false
	}
	if !listed() {
		t.Fatal("the real device isn't listed before the flood")
	}
	flood(t, c, now, bad, "bad", 5000, func(i int, at time.Time) {
		if i%100 == 0 {
			announce(at)
		}
	})
	s, h, _ := sizes(c)
	if s > 2048 || h > 2048 {
		t.Errorf("after 100,000 forged names seen=%d hosts=%d, want at most 2048", s, h)
	}
	st, _ := c.Stats("r1", now)
	fromBad := 0
	for _, e := range st.Seen {
		if e.Source == bad.Addr().String() {
			fromBad++
		}
	}
	if fromBad > 128 {
		t.Errorf("one source holds %d entries, want at most 128", fromBad)
	}
	if !listed() {
		t.Error("the real device was pushed out by the flood")
	}
	// Many sources: still bounded.
	c = newTestCore(anyRule())
	for i := 0; i < 300; i++ {
		src := netip.AddrPortFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(i >> 8), byte(i)}), 5353)
		flood(t, c, now.Add(time.Duration(i)*time.Second), src, fmt.Sprintf("s%d", i), 1, nil)
	}
	if s, h, _ := sizes(c); s > 2048 || h > 2048 {
		t.Errorf("300 sources: seen=%d hosts=%d, want at most 2048", s, h)
	}
}

// Tick drops what has run out: a record's TTL is its life, so a service whose last announcement was
// longer ago than that stops being listed (A-1093). Control: one inside its TTL stays.
func TestRelayStateExpires(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newTestCore(anyRule())
	flood(t, c, now, iot4, "e", 1, nil)
	c.Tick(now.Add(4000 * time.Second))
	if s, h, _ := sizes(c); s != 20 || h != 20 {
		t.Errorf("inside the TTL seen=%d hosts=%d, want 20 and 20", s, h)
	}
	c.Tick(now.Add(4600 * time.Second))
	if s, h, _ := sizes(c); s != 0 || h != 0 {
		t.Errorf("past the TTL seen=%d hosts=%d, want 0 and 0", s, h)
	}
}

// Name conflicts are bounded too, at 256, and the newest stay.
func TestConflictsBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newTestCore(anyRule())
	c.mu.Lock()
	c.claims["lan"] = map[string]claim{}
	for i := 0; i < 100000; i++ {
		c.claims["lan"][n(fmt.Sprintf("bad-%d-%d._x._tcp.local", i/20, i%20)).Key()] = claim{until: now.Add(time.Hour), by: netip.MustParseAddr("198.51.100.99")}
	}
	c.mu.Unlock()
	flood(t, c, now, netip.MustParseAddrPort("198.51.100.66:5353"), "bad", 5000, nil)
	if _, _, k := sizes(c); k == 0 || k > 256 {
		t.Errorf("conflicts=%d after 100,000 clashing names, want between 1 (the control: they are recorded) and 256", k)
	}
	st, _ := c.Stats("r1", now)
	if len(st.Conflicts) == 0 || len(st.Conflicts) > 256 {
		t.Errorf("Stats lists %d conflicts", len(st.Conflicts))
	}
	// Conflicts older than an hour are dropped by Tick.
	c.Tick(now.Add(2 * time.Hour))
	if _, _, k := sizes(c); k != 0 {
		t.Errorf("%d conflicts an hour on, want 0", k)
	}
}

// A panic while relaying one packet ends that packet only: the next is relayed (the control is that
// the same engine relays normally once the panic source is gone).
func TestEngineContainsPacketPanic(t *testing.T) {
	e := NewEngine(slog.New(slog.NewTextHandler(io.Discard, nil)))
	boom := true
	e.core = NewCore(func(netip.Addr) bool {
		if boom {
			panic("boom")
		}
		return false
	})
	e.core.SetRules([]Rule{anyRule()})
	p := Packet{TTL: 255, Fam: 4, If: "iot", Src: iot4, Data: pack(t, announcement("Hall TV", "hall-tv", "198.51.100.20"))}
	e.handle(p) // must return
	boom = false
	e.handle(p)
	e.tick(time.Now())
}

// floodClaims sends response packets whose records all carry the cache-flush bit, a TTL of 2^32-1
// and a new random-looking name: what a hostile host on a relayed link can send.
func floodClaims(t *testing.T, c *Core, start time.Time, fam int, src func(i int) netip.AddrPort, packets int) {
	t.Helper()
	for i := 0; i < packets; i++ {
		now := start.Add(time.Duration(i) * 10 * time.Millisecond)
		m := &Msg{Flags: 0x8400}
		for j := 0; j < 50; j++ {
			m.Answers = append(m.Answers, RR{Name: n(fmt.Sprintf("x%d-%d.local", i, j)), Type: TypeA, Class: 1, Flush: true, TTL: 0xffffffff, Addr: netip.MustParseAddr("198.51.100.66")})
		}
		c.Handle(now, Packet{TTL: 255, Fam: fam, If: "iot", Src: src(i), Data: pack(t, m)})
	}
}

func claimCount(c *Core, ifname string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.claims[ifname])
}

// T-MDNS-4: the claim table is bounded however many names a host claims and however long it says
// they last. One source holds at most MaxClaimsPerSource, an interface MaxClaimsPerInterface, the
// refusals are counted in the rule's dropped, and no claim outlives MaxClaimTTL. Controls: a real
// host's claim is learned (a clash is recorded) before the flood and a small number of claims is all
// kept. IPv4 from one source, and IPv6 from a source per packet.
func TestClaimTableBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	// Control: a few claims are all kept.
	c := newTestCore(anyRule())
	floodClaims(t, c, now, 4, func(int) netip.AddrPort { return iot4 }, 2)
	if got := claimCount(c, "iot"); got != 100 {
		t.Fatalf("under the bounds %d claims, want 100", got)
	}
	st, _ := c.Stats("r1", now)
	if st.Dropped[DropClaimLimit] != 0 {
		t.Errorf("control dropped %d", st.Dropped[DropClaimLimit])
	}
	// v4, one source.
	c = newTestCore(anyRule())
	floodClaims(t, c, now, 4, func(int) netip.AddrPort { return iot4 }, 10000)
	if got := claimCount(c, "iot"); got == 0 || got > MaxClaimsPerSource {
		t.Errorf("v4: %d claims from one source, want 1 to %d", got, MaxClaimsPerSource)
	}
	if st, _ := c.Stats("r1", now); st.Dropped[DropClaimLimit] == 0 {
		t.Errorf("v4: refusals not counted: %v", st.Dropped)
	}
	// The lifetime is clamped.
	c.Tick(now.Add(200 * time.Second).Add(MaxClaimTTL + time.Minute))
	if got := claimCount(c, "iot"); got != 0 {
		t.Errorf("v4: %d claims outlived the clamp", got)
	}
	// v6, a new source address every packet.
	c = newTestCore(anyRule())
	floodClaims(t, c, now, 6, func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.MustParseAddr(fmt.Sprintf("2001:db8:1::%x", i+1)), 5353)
	}, 10000)
	if got := claimCount(c, "iot"); got == 0 || got > MaxClaimsPerInterface {
		t.Errorf("v6: %d claims, want 1 to %d", got, MaxClaimsPerInterface)
	}
	if st, _ := c.Stats("r1", now); st.Dropped[DropClaimLimit] == 0 {
		t.Errorf("v6: refusals not counted: %v", st.Dropped)
	}
	c.Tick(now.Add(200 * time.Second).Add(MaxClaimTTL + time.Minute))
	if got := claimCount(c, "iot"); got != 0 {
		t.Errorf("v6: %d claims outlived the clamp", got)
	}
}
