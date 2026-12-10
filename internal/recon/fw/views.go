package fw

import (
	"container/heap"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/paging"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
)

// Conn is one live connection, as the kernel has it.
type Conn struct {
	Protocol                            string
	ProtoNum                            uint8
	Src, Dst, ReplySrc, ReplyDst        netip.Addr
	SrcPort, DstPort                    uint16
	ReplySrcPort, ReplyDstPort          uint16
	SrcNAT, DstNAT                      bool
	Timeout                             uint32
	Age                                 int64
	OrigBytes, OrigPackets              uint64
	ReplyBytes, ReplyPackets            uint64
	Mark                                uint32
	Zone                                uint16
	TCPState                            string
	Assured, SeenReply, Confirmed       bool
	Dying, Expected, Offload, HWOffload bool
	Flags                               string
	ID                                  uint32
	ICMPType, ICMPCode                  uint8
	ICMPID                              uint16
	// Helper is the kernel's helper tracking this connection, and MasterHelper, for an expected
	// one, the helper of its master: what let it in, and what connection-type matches.
	Helper, MasterHelper string
	// master is an expected connection's master's tuple, until MasterHelper is resolved from it
	master tuple
}

// Expectation is one of conntrack's expectations: a connection a helper is waiting for.
type Expectation struct {
	Helper           string
	Protocol         string
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	Timeout          uint32
	Master           string
}

func (x Expectation) String() string {
	return fmt.Sprintf("%s %s -> %s, %ds left, for %s", x.Protocol, netip.AddrPortFrom(x.Src, x.SrcPort), netip.AddrPortFrom(x.Dst, x.DstPort), x.Timeout, x.Master)
}

func (s *Firewall) zoneNameOf(c *schema.Config, num uint32) string {
	if num == 0 {
		return ""
	}
	if num == fwschema.SelfZone {
		return "self"
	}
	return s.zoneByNumber(c)[num]
}

// zoneByNumber maps a zone's number back to its name.
func (s *Firewall) zoneByNumber(c *schema.Config) map[uint32]string {
	eff := s.lastEffective(c)
	out := map[uint32]string{}
	for _, r := range c.Rows(fwschema.ZonePath) {
		if id, ok := eff.ID(schema.PoolZone, r.ID); ok {
			out[id] = r.Get("name").Str()
		}
	}
	return out
}

func (s *Firewall) lastEffective(c *schema.Config) *schema.Effective {
	if env := s.environment(context.Background()); env != nil {
		return env.Running()
	}
	return &schema.Effective{Config: c}
}

// connRow writes a connection with every field /firewall/connection declares.
func (s *Firewall) connRow(c *schema.Config, zones map[uint32]string, svc map[uint32]string, joins *Joins, x Conn, prev map[uint32]rateSample, now time.Time, acct bool) map[string]any {
	from := (x.Mark & fwschema.CTZonesMask) >> fwschema.CTFromShift & 0x3f
	to := (x.Mark & fwschema.CTZonesMask) >> fwschema.CTToShift & 0x3f
	row := map[string]any{
		"protocol": x.Protocol, "src-address": x.Src.String(), "src-port": x.SrcPort, "dst-address": x.Dst.String(), "dst-port": x.DstPort,
		"reply-src-address": x.ReplySrc.String(), "reply-src-port": x.ReplySrcPort, "reply-dst-address": x.ReplyDst.String(), "reply-dst-port": x.ReplyDstPort,
		"srcnat": x.SrcNAT, "dstnat": x.DstNAT, "timeout": x.Timeout,
		"service": "", "in-interface": "", "out-interface": "", "src-country": "", "src-as": "", "dst-country": "", "dst-as": "", "src-host": "", "dst-host": "",
		"connection-mark": "", "mark-raw": x.Mark, "return-interface": "", "ct-zone": x.Zone, "from-zone": zoneName(zones, from), "to-zone": zoneName(zones, to),
		"rule": "unknown", "src-nat-rule": "", "dst-nat-rule": "", "assured": x.Assured, "seen-reply": x.SeenReply, "confirmed": x.Confirmed,
		"dying": x.Dying, "expected": x.Expected, "uses-helper": x.Helper, "connection-type": x.MasterHelper, "flags": x.Flags, "offload": x.Offload, "hw-offload": x.HWOffload,
		"icmp-type": x.ICMPType, "icmp-code": x.ICMPCode, "icmp-id": x.ICMPID, "connection-id": x.ID,
	}
	// A value that is not known is left out, not sent as 0 or "": the age without timestamp on, the
	// state of a connection that is not TCP, a rate before there are two reads to measure it from.
	if x.Age >= 0 {
		row["age"] = x.Age
	}
	if x.TCPState != "" {
		row["tcp-state"] = x.TCPState
	}
	// The four counters, their total and the rates made from them are left out while accounting is off: the
	// kernel counts nothing then, and zeroes would say that nothing was sent (A-3616).
	if acct {
		row["orig-bytes"], row["orig-packets"], row["repl-bytes"], row["repl-packets"] = x.OrigBytes, x.OrigPackets, x.ReplyBytes, x.ReplyPackets
		row["total-bytes"] = x.OrigBytes + x.ReplyBytes
	}
	if p, ok := prev[x.ID]; ok && acct {
		if d := now.Sub(p.at).Seconds(); d > 0 {
			row["orig-rate"] = int64(float64(x.OrigBytes-p.origB) * 8 / d)
			row["repl-rate"] = int64(float64(x.ReplyBytes-p.replB) * 8 / d)
			row["orig-packet-rate"] = int64(float64(x.OrigPackets-p.origP) / d)
			row["repl-packet-rate"] = int64(float64(x.ReplyPackets-p.replP) / d)
		}
	}
	if n, ok := svc[uint32(x.ProtoNum)<<16|uint32(x.DstPort)]; ok {
		row["service"] = n
	}
	if slot := (x.Mark & fwschema.CTReturnMask) >> fwschema.CTReturnShift; slot != 0 {
		row["return-interface"] = s.returnName(slot)
	}
	if r, ok := joins.Joined(x.ID); ok {
		row["rule"], row["src-nat-rule"], row["dst-nat-rule"] = r.Rule, r.SrcNATRule, r.DstNATRule
		row["in-interface"], row["out-interface"] = r.InInterface, r.OutInterface
	}
	info := func(a netip.Addr, cty, as string) {
		m := s.Aliases.db.Info(a)
		if v, ok := m["country"].(string); ok {
			row[cty] = v
		}
		if v, ok := m["as-number"]; ok {
			row[as] = fmt.Sprintf("AS%v", v)
		}
	}
	info(x.Src, "src-country", "src-as")
	info(x.Dst, "dst-country", "dst-as")
	if id := x.Mark & fwschema.CTConnMask; id != 0 {
		row["connection-mark"] = s.markName(schema.PoolConnMark, id)
	}
	return row
}

type rateSample struct {
	at           time.Time
	origB, replB uint64
	origP, replP uint64
}

func (s *Firewall) returnName(slot uint32) string {
	if s.o.Return == nil {
		return ""
	}
	env := s.environment(context.Background())
	if env == nil {
		return ""
	}
	for _, r := range s.o.Return(env.Running()) {
		if r.Slot == slot {
			return r.Iface
		}
	}
	return ""
}

func (s *Firewall) markName(pool schema.PoolName, id uint32) string {
	env := s.environment(context.Background())
	if env == nil {
		return strconv.Itoa(int(id))
	}
	e := env.Running()
	for owner, n := range e.IDs[pool] {
		if n == id {
			return strings.TrimPrefix(owner, "name:")
		}
	}
	return strconv.Itoa(int(id))
}

// acctProc is the switch for the byte and packet counts of the connection table.
var acctProc = ctProc + "nf_conntrack_acct"

// connAccounting reads nf_conntrack_acct, once for a listing. A value that can't be read counts as off: the
// counters are left out rather than shown from a source that can't be checked (A-3616, A-1697).
func connAccounting() bool {
	b, err := os.ReadFile(acctProc)
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// ViewPaths implements recon.ViewSource.
func (s *Firewall) ViewPaths() []string {
	return []string{fwschema.ConnPath, fwschema.LogPath, fwschema.ListenerPath}
}

// View implements recon.ViewSource.
func (s *Firewall) View(ctx context.Context, path string, q map[string]string) ([]map[string]any, error) {
	if path == fwschema.ListenerPath {
		return s.listeners(ctx, q)
	}
	if path == fwschema.LogPath {
		if q["newest"] != "" {
			return s.historyView(q)
		}
		since, _ := strconv.ParseUint(q["since"], 10, 64)
		limit, _ := strconv.Atoi(q["limit"])
		recs := s.Conns.Records(Filter{Since: since, Src: q["src"], Dst: q["dst"], Rule: q["rule"], Event: q["event"], From: q["from-zone"], To: q["to-zone"], Limit: limit})
		return recordMaps(recs), nil
	}
	return s.connectionsCtx(ctx, q)
}

func recordMaps(recs []Record) []map[string]any {
	out := make([]map[string]any, 0, len(recs))
	for i := range recs {
		b, err := json.Marshal(&recs[i])
		if err != nil {
			continue
		}
		var m map[string]any
		if json.Unmarshal(b, &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

// serviceIndex names a protocol and port by the built-ins, for the live table.
func serviceIndex() map[uint32]string {
	out := map[uint32]string{}
	nums := map[string]uint32{"tcp": 6, "udp": 17}
	for _, b := range fwschema.Builtins {
		for _, p := range b.Protos {
			for _, port := range b.Ports {
				if lo, hi, ok := fwschema.PortRange(port); ok && lo == hi {
					if _, have := out[nums[p]<<16|uint32(lo)]; !have && nums[p] != 0 {
						out[nums[p]<<16|uint32(lo)] = b.Name
					}
				}
			}
		}
	}
	return out
}

// ConnViewMax is the most rows /firewall/connection answers at once (A-817). The table is walked a
// batch at a time and only what matches is kept, so the table's size costs time, not memory; a row
// costs the core a few kilobytes while it's answered, so this is tens of megabytes. With more
// matches than this and no limit asked for, the view refuses and says how many matched, rather
// than answer with some of them as if they were all.
const ConnViewMax = 10000

// connWalk reads the live table for the view; tests replace it.
var connWalk = walkConnections

func (s *Firewall) connections(q map[string]string) ([]map[string]any, error) {
	return s.connectionsCtx(context.Background(), q)
}

func (s *Firewall) connectionsCtx(ctx context.Context, q map[string]string) ([]map[string]any, error) {
	env := s.environment(ctx)
	if env == nil {
		return nil, recon.Unavailable("E-FW-63", "the firewall isn't running yet")
	}
	c := env.Running().Config
	if err := checkConnFilter(q); err != nil {
		return nil, err
	}
	if pr := recon.PageRequestFrom(ctx); pr != nil {
		return nil, s.connectionsPage(c, q, pr)
	}
	limit, asked := ConnViewMax, false
	if v := q["limit"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > ConnViewMax {
			return nil, fmt.Errorf("%w: limit must be 1 to %d", recon.ErrViewTooBig, ConnViewMax)
		}
		limit, asked = n, true
	}
	zones := s.zoneByNumber(c)
	svc := serviceIndex()
	joins := s.Conns.Joins()
	now := s.o.Now()
	acct := connAccounting()
	s.mu.Lock()
	prev := s.rates
	s.mu.Unlock()
	key := q["sort"]
	byName := q["from-zone"] != "" || q["to-zone"] != "" || q["connection-mark"] != ""
	// The rows kept: the first limit that match, or with sort= the limit with the greatest key, in
	// a heap whose least is on top
	kept := &connHeap{}
	matched := 0
	svcOK := s.serviceMatcher(c, q)
	helperOf, err := connWalk(func(x *Conn) bool {
		var names map[string]any
		if byName {
			names = s.connNames(zones, *x)
		}
		if !connMatches(names, *x, q) || !svcOK(*x) {
			return true
		}
		matched++
		if key == "" {
			if kept.Len() < limit {
				kept.items = append(kept.items, keptConn{x: *x})
			}
			return true
		}
		v := numeric(s.connRow(c, zones, svc, joins, *x, prev, now, acct)[key])
		if kept.Len() < limit {
			heap.Push(kept, keptConn{x: *x, v: v})
		} else if v > kept.items[0].v {
			kept.items[0] = keptConn{x: *x, v: v}
			heap.Fix(kept, 0)
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	if matched > limit && !asked {
		return nil, fmt.Errorf("%w: %d connections match, more than the %d listed at once; narrow them with where, or ask for limit=%d (with sort=, the greatest); summary counts the whole table", recon.ErrViewTooBig, matched, ConnViewMax, ConnViewMax)
	}
	items := kept.items
	if key != "" {
		sort.SliceStable(items, func(i, j int) bool { return items[i].v > items[j].v })
	}
	// Rates are kept for the rows answered, which are the ones on screen
	next := make(map[uint32]rateSample, len(items))
	rows := make([]map[string]any, 0, len(items))
	for i := range items {
		x := &items[i].x
		resolveMaster(x, helperOf)
		next[x.ID] = rateSample{at: now, origB: x.OrigBytes, replB: x.ReplyBytes, origP: x.OrigPackets, replP: x.ReplyPackets}
		rows = append(rows, s.connRow(c, zones, svc, joins, *x, prev, now, acct))
	}
	s.mu.Lock()
	s.rates = next
	s.mu.Unlock()
	return rows, nil
}

// connHidden holds, on a row of a page being picked, the connection it was made from, so the rows that stay
// are built whole after the walk, when the helpers' masters are known.
const connHidden = "\x00conn"

// connectionsPage is the view for a caller that pages (the API): the table is walked once, only the rows that
// can still be in the page are built, and the page is kept in memory the size of the page and not of the
// table. The order is the connection's own number, or the sort asked for; the cursor holds that and the number,
// so a connection that went between two pages skips nothing and nothing is sent twice. A sort by a counter
// that moves between two pages can place a connection on either side of the cursor, which is the nature of
// sorting by a moving value.
func (s *Firewall) connectionsPage(c *schema.Config, q map[string]string, pr *recon.PageRequest) error {
	qq := pr.Query
	qq.Fields = nil
	top, err := paging.NewTop(qq, pr.Key)
	if err != nil {
		return err
	}
	zones := s.zoneByNumber(c)
	svc := serviceIndex()
	joins := s.Conns.Joins()
	now := s.o.Now()
	acct := connAccounting()
	s.mu.Lock()
	prev := s.rates
	s.mu.Unlock()
	byName := q["from-zone"] != "" || q["to-zone"] != "" || q["connection-mark"] != ""
	svcOK := s.serviceMatcher(c, q)
	matched := 0
	helperOf, err := connWalk(func(x *Conn) bool {
		var names map[string]any
		if byName {
			names = s.connNames(zones, *x)
		}
		if !connMatches(names, *x, q) || !svcOK(*x) {
			return true
		}
		matched++
		if qq.Sort == "" && !top.WantsIdentity(strconv.FormatUint(uint64(x.ID), 10)) {
			return true
		}
		cp := *x
		var row map[string]any
		if qq.Sort == "" {
			row = map[string]any{"connection-id": x.ID}
		} else {
			row = s.connRow(c, zones, svc, joins, cp, prev, now, acct)
		}
		row[connHidden] = &cp
		top.Add(row)
		return true
	})
	if err != nil {
		return err
	}
	res := top.Result()
	next := make(map[uint32]rateSample, len(res.Rows))
	for i, r := range res.Rows {
		x := r[connHidden].(*Conn)
		resolveMaster(x, helperOf)
		next[x.ID] = rateSample{at: now, origB: x.OrigBytes, replB: x.ReplyBytes, origP: x.OrigPackets, replP: x.ReplyPackets}
		res.Rows[i] = s.connRow(c, zones, svc, joins, *x, prev, now, acct)
	}
	res.Rows = paging.Fields(res.Rows, pr.Query, pr.Key)
	res.Total = &matched
	s.mu.Lock()
	s.rates = next
	s.mu.Unlock()
	pr.Result, pr.Done = res, true
	return nil
}

// resolveMaster names an expected connection's master's helper, its connection-type, from the
// helpers walkConnections saw.
func resolveMaster(c *Conn, helperOf map[tuple]string) {
	if c.master.proto != 0 || c.master.src.IsValid() {
		c.MasterHelper = helperOf[c.master]
	}
}

// keptConn is a matching connection the view keeps, with its sort key's value.
type keptConn struct {
	x Conn
	v float64
}

// connHeap holds the greatest by v with the least on top, for sort= with a limit.
type connHeap struct{ items []keptConn }

func (h *connHeap) Len() int           { return len(h.items) }
func (h *connHeap) Less(i, j int) bool { return h.items[i].v < h.items[j].v }
func (h *connHeap) Swap(i, j int)      { h.items[i], h.items[j] = h.items[j], h.items[i] }
func (h *connHeap) Push(x any)         { h.items = append(h.items, x.(keptConn)) }
func (h *connHeap) Pop() any {
	n := len(h.items) - 1
	x := h.items[n]
	h.items = h.items[:n]
	return x
}

// connNames is what connRow names a connection's zones and mark, for the filters on them, without
// making the whole row.
func (s *Firewall) connNames(zones map[uint32]string, x Conn) map[string]any {
	from := (x.Mark & fwschema.CTZonesMask) >> fwschema.CTFromShift & 0x3f
	to := (x.Mark & fwschema.CTZonesMask) >> fwschema.CTToShift & 0x3f
	out := map[string]any{"from-zone": zoneName(zones, from), "to-zone": zoneName(zones, to), "connection-mark": ""}
	if id := x.Mark & fwschema.CTConnMask; id != 0 {
		out["connection-mark"] = s.markName(schema.PoolConnMark, id)
	}
	return out
}

func zoneName(zones map[uint32]string, n uint32) string {
	if n == 0 {
		return ""
	}
	if n == fwschema.SelfZone {
		return "self"
	}
	return zones[n]
}

func numeric(v any) float64 {
	switch x := v.(type) {
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case uint64:
		return float64(x)
	case uint32:
		return float64(x)
	case uint16:
		return float64(x)
	case uint8:
		return float64(x)
	case float64:
		return x
	}
	return 0
}

// addrFilter takes an address or a prefix.
func addrFilter(want string, got netip.Addr) bool {
	if want == "" {
		return true
	}
	if p, err := netip.ParsePrefix(want); err == nil {
		return p.Masked().Contains(got)
	}
	a, err := netip.ParseAddr(want)
	return err == nil && a == got
}

// serviceMatcher is the filter's dst-service and src-service, by the connection's original tuple,
// as a rule would have seen its first packet. Conntrack only tracks ICMP queries, so an ICMP entry
// stands for its echo request.
// The services' ports are read once a walk, not once a connection.
func (s *Firewall) serviceMatcher(c *schema.Config, q map[string]string) func(Conn) bool {
	if q["dst-service"] == "" && q["src-service"] == "" {
		return func(Conn) bool { return true }
	}
	lk := Lookup{ServicePorts: s.Aliases.PortsIn(c)}
	return func(x Conn) bool { return serviceHolds(c, q, x, lk) }
}

func serviceHolds(c *schema.Config, q map[string]string, x Conn, lk Lookup) bool {
	p := Packet{Src: x.Src, Dst: x.Dst, Proto: x.Protocol, SPort: int(x.SrcPort), DPort: int(x.DstPort)}
	if x.Protocol == "icmp" || x.Protocol == "ipv6-icmp" {
		p.ICMP = "echo-request"
	}
	if n := q["dst-service"]; n != "" && !serviceHit(c, n, p, p.DPort, p.SPort, lk) {
		return false
	}
	if n := q["src-service"]; n != "" && !serviceHit(c, n, p, p.SPort, p.DPort, lk) {
		return false
	}
	return true
}

// protoNumbers are the protocol names a filter may use, with their numbers (IANA's registry, written out
// here and not read from the code that names them).
var protoNumbers = map[string]uint8{"icmp": 1, "igmp": 2, "ipip": 4, "tcp": 6, "udp": 17, "ipv6": 41, "gre": 47, "esp": 50, "ah": 51,
	"ipv6-icmp": 58, "ospf": 89, "pim": 103, "vrrp": 112, "l2tp": 115, "dccp": 33, "sctp": 132, "udplite": 136}

// protoFilter is the connection list's protocol filter, "by name or number": the same protocol however
// it is written.
func protoFilter(want string, x Conn) bool {
	if want == "" {
		return true
	}
	have := x.ProtoNum
	if have == 0 {
		have = protoNumbers[x.Protocol]
	}
	if n, err := strconv.ParseUint(want, 10, 8); err == nil {
		return have == uint8(n) || have == 0 && x.Protocol == strconv.Itoa(int(n))
	}
	if n, ok := protoNumbers[strings.ToLower(want)]; ok {
		return have == n
	}
	return x.Protocol == want
}

// connYesNo are the filters read as yes or no.
var connYesNo = []string{"srcnat", "dstnat", "offload", "assured", "seen-reply"}

// checkConnFilter refuses a filter value that does not parse, as the typed arguments of the actions are:
// a query string is text, and min-age=5m read as 0 listed every connection, as a yes/no
// filter's typo read as no did. The refusal is the argument's, not the view's size.
func checkConnFilter(q map[string]string) error {
	for _, k := range []string{"min-age", "max-timeout"} {
		if v := q[k]; v != "" {
			if n, err := strconv.ParseInt(v, 10, 64); err != nil || n < 0 {
				return recon.BadArg(k, "", "%s must be a number of seconds, not %q", k, v)
			}
		}
	}
	for _, k := range connYesNo {
		switch q[k] {
		case "", "yes", "true", "no", "false":
		default:
			return recon.BadArg(k, "", "%s is yes or no, not %q", k, q[k])
		}
	}
	// An age is known only while the kernel stamps connections: without it, min-age past 0 could match
	// nothing, and an empty answer would say there is nothing that old.
	if n, _ := strconv.ParseInt(q["min-age"], 10, 64); n > 0 && !connTimestamps() {
		return recon.BadArg("min-age", "", "min-age needs the connections' start times, which the kernel isn't recording: set timestamp=yes in /firewall/conntrack")
	}
	return nil
}

// tsProc is the switch for the connection table's start times.
var tsProc = ctProc + "nf_conntrack_timestamp"

// connTimestamps reads nf_conntrack_timestamp. A value that can't be read counts as off.
func connTimestamps() bool {
	b, err := os.ReadFile(tsProc)
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// connMatches is whether a connection passes the view's filters. names holds its zones' and mark's
// names (connNames), needed only when one of those is filtered on.
func connMatches(names map[string]any, x Conn, q map[string]string) bool {
	if !addrFilter(q["src-address"], x.Src) || !addrFilter(q["dst-address"], x.Dst) || !addrFilter(q["reply-src-address"], x.ReplySrc) || !addrFilter(q["reply-dst-address"], x.ReplyDst) {
		return false
	}
	eq := func(k, have string) bool { return q[k] == "" || q[k] == have }
	if !protoFilter(q["protocol"], x) || !eq("src-port", strconv.Itoa(int(x.SrcPort))) || !eq("dst-port", strconv.Itoa(int(x.DstPort))) || !eq("tcp-state", x.TCPState) ||
		!eq("reply-src-port", strconv.Itoa(int(x.ReplySrcPort))) || !eq("reply-dst-port", strconv.Itoa(int(x.ReplyDstPort))) {
		return false
	}
	if !eq("mark", strconv.FormatUint(uint64(x.Mark), 10)) || !eq("ct-zone", strconv.Itoa(int(x.Zone))) {
		return false
	}
	for _, k := range []string{"from-zone", "to-zone", "connection-mark"} {
		if q[k] != "" && fmt.Sprint(names[k]) != q[k] {
			return false
		}
	}
	for k, v := range map[string]bool{"srcnat": x.SrcNAT, "dstnat": x.DstNAT, "offload": x.Offload, "assured": x.Assured, "seen-reply": x.SeenReply} {
		if q[k] != "" && (q[k] == "true" || q[k] == "yes") != v {
			return false
		}
	}
	// An age not known (-1, the start time not recorded) is never under min-age=0, which every connection
	// passes; past 0 it can't be shown to be that old.
	if q["min-age"] != "" {
		if n, _ := strconv.ParseInt(q["min-age"], 10, 64); n > 0 && x.Age < n {
			return false
		}
	}
	if q["max-timeout"] != "" {
		if n, _ := strconv.ParseInt(q["max-timeout"], 10, 64); int64(x.Timeout) > n {
			return false
		}
	}
	return true
}

// counterValues reads every named counter, in one go.
func (s *Firewall) counterValues(ctx context.Context) (map[string][2]uint64, error) {
	// The kernel's counters by netlink, with no nft process (A-4604); a test's stand-in for nft answers
	// for the kernel it stands in for.
	if s.fakeNft == nil {
		out, err := readCounters()
		if err == nil {
			// Every read of the counters is also the last-hit watch's (lasthit.go): no read of its own.
			s.hits.observe(out, s.o.Now())
		}
		return out, err
	}
	text, err := s.run(ctx, "", "-j", "list", "counters", "table", nft.Family, nft.Table)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string `json:"name"`
				Packets uint64 `json:"packets"`
				Bytes   uint64 `json:"bytes"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return nil, err
	}
	out := map[string][2]uint64{}
	for _, it := range doc.Nftables {
		if it.Counter != nil {
			out[it.Counter.Name] = [2]uint64{it.Counter.Packets, it.Counter.Bytes}
		}
	}
	s.hits.observe(out, s.o.Now())
	return out, nil
}

// setEntries is how many elements a set holds now. A set that isn't loaded holds none; one that
// can't be read is an error, not 0.
func (s *Firewall) setEntries(ctx context.Context, name string) (int, error) {
	text, err := s.run(ctx, "", "-j", "list", "set", nft.Family, nft.Table, name)
	return entriesFrom(text, err, name)
}

// entriesFrom is setEntries' answer from what nft said. nft says ENOENT for a set that isn't there,
// which for a status is none yet.
func entriesFrom(text string, err error, name string) (int, error) {
	if err != nil {
		if strings.Contains(err.Error(), "No such file") {
			return 0, nil
		}
		return 0, fmt.Errorf("set %s: %w", name, err)
	}
	n, err := countSetElements(text)
	if err != nil {
		return 0, fmt.Errorf("set %s: %w", name, err)
	}
	return n, nil
}

// putCount sets a status count, or, when it couldn't be read, leaves it out and lists it as
// unreadable with the reason, so that a status never shows 0 for what is not known.
func putCount(out map[string]any, key string, n int, err error) {
	if err == nil {
		out[key] = n
		return
	}
	u, _ := out["unreadable"].([]string)
	out["unreadable"] = append(u, key+": "+err.Error())
}

// countSetElements counts the elements in nft's JSON listing of one set.
func countSetElements(text string) (int, error) {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return 0, fmt.Errorf("nft's listing can't be read: %w", err)
	}
	n := 0
	for _, it := range doc.Nftables {
		if it.Set != nil {
			n += len(it.Set.Elem)
		}
	}
	return n, nil
}

// StatusPaths implements recon.StatusSource.
func (s *Firewall) StatusPaths() []string {
	return []string{fwschema.ZonePath, fwschema.PolicyPath, fwschema.RulePath, fwschema.NATPath, fwschema.ManglePath, fwschema.AliasPath, fwschema.EntryPath, fwschema.DBPath, fwschema.ServicePath, fwschema.PortMapPath, fwschema.TimeoutPath, fwschema.HelperPath, fwschema.SetPath}
}

// timeoutStatus is a timeout policy: its object, whether the kernel has it, every state's seconds,
// and what names it.
func (s *Firewall) timeoutStatus(ctx context.Context, c *schema.Config, r schema.Row, l *fwListing) (map[string]any, error) {
	o := nft.TimeoutObjectFor(c, r)
	vals := []string{}
	for _, v := range fwschema.TimeoutValues(c, r) {
		from := "set here"
		if !v.Own {
			from = "from /firewall/conntrack"
			if v.State.Conntrack == "" {
				from = "the kernel's default"
			}
		}
		vals = append(vals, fmt.Sprintf("%s=%d (%s)", v.State.Field, v.Seconds, from))
	}
	name := r.Get("name").Str()
	refs := []string{}
	for _, p := range []struct{ path, word string }{{fwschema.PolicyPath, "pair"}, {fwschema.RulePath, "rule"}} {
		for _, row := range c.Rows(p.path) {
			if slices.ContainsFunc(row.Get("ct-timeout-policy").Items(), func(v schema.Value) bool { return v.Str() == name }) {
				refs = append(refs, p.word+" "+row.ID)
			}
		}
	}
	raw, err := l.actual(ctx)
	if err != nil {
		return nil, err
	}
	return map[string]any{"object": o.Name, "loaded": raw.(*Actual).Counters["ct-timeout:"+o.Name], "timeouts": vals, "referenced-by": refs}, nil
}

// fwListing is what the rows of one status listing share: nft's counters, and the lint of the
// held config, each read the first time a row asks and no more for that listing. A row asked
// alone gets a listing of its own.
type fwListing struct {
	s        *Firewall
	counters map[string][2]uint64
	read     bool
	found    []schema.Problem
	foundFor *schema.Config
	heldFor  *schema.Effective
	held     *schema.Config
	act      recon.State
	actErr   error
	actOK    bool
	cerr     error                // why the counters could not be read, if they could not
	users    *fwschema.AliasUsers // what uses each alias, made once for the listing
	usersFor *schema.Config
	// Each pair's rule counts, and the live sets the pairs read, once for the listing (A-4548, pairlisting.go).
	counts     map[fwschema.Pair]pairCounts
	countsFor  *schema.Config
	loaded     map[string]bool
	loadedRead bool
	sets       map[string]setText
}

// actual is the firewall's whole read, made once for the listing: each timeout policy row used to run it
// for itself.
func (l *fwListing) actual(ctx context.Context) (recon.State, error) {
	if !l.actOK {
		l.act, l.actErr = l.s.Actual(ctx)
		l.actOK = true
	}
	return l.act, l.actErr
}

// config is e's held view, built once for the listing. It is kept here and not in the firewall: every
// status request has an Effective of its own, so two at once would take a one-entry cache from each
// other for every row, and each time lose the alias cache the view carries and lint again.
// An Effective is immutable, so what is kept for its pointer stays right.
func (l *fwListing) config(e *schema.Effective) *schema.Config {
	if l.heldFor != e {
		l.s.heldBuilds.Add(1)
		l.heldFor, l.held = e, e.HeldConfig()
	}
	return l.held
}

// counterValues is every counter in the table. A table that can't be read is no counters, and cerr
// says why, so a row leaves its counts out and does not show 0.
func (l *fwListing) counterValues(ctx context.Context) map[string][2]uint64 {
	if !l.read {
		var err error
		if l.counters, err = l.s.counterValues(ctx); err != nil {
			l.cerr = err
			l.counters = map[string][2]uint64{}
		}
		l.read = true
	}
	return l.counters
}

func (l *fwListing) findings(c *schema.Config) []schema.Problem {
	if l.foundFor != c {
		l.found, l.foundFor = l.s.findings(c), c
	}
	return l.found
}

// Status implements recon.StatusSource.
func (s *Firewall) Status(ctx context.Context, row schema.EffRow) (map[string]any, error) {
	return s.rowStatusIn(ctx, row, &fwListing{s: s})
}

// StatusRows implements recon.ListStatusSource: the counters of the table, and the lint of the
// config, are read once for every row of the listing.
func (s *Firewall) StatusRows(ctx context.Context, path string, rows []schema.EffRow) []recon.RowStatus {
	l := &fwListing{s: s}
	if path == fwschema.PolicyPath && len(rows) > 1 {
		// The pairs' live sets, read before the rows ask, a few at a time (A-4548).
		c := l.config(rows[0].Effective())
		names := fwschema.ZoneNames(c)
		word := func(v schema.Value) string {
			if n, ok := names[v.Str()]; ok {
				return n
			}
			return v.Str()
		}
		var sets []string
		for _, r := range rows {
			if hr, ok := c.Row(r.Path(), r.ID); ok {
				sets = append(sets, pairSets(c, fwschema.Pair{From: word(hr.Get("from")), To: word(hr.Get("to"))})...)
			}
		}
		l.prefetchSets(ctx, sets)
	}
	out := make([]recon.RowStatus, len(rows))
	for i, r := range rows {
		out[i].Status, out[i].Err = s.rowStatusIn(ctx, r, l)
	}
	return out
}

func (s *Firewall) rowStatusIn(ctx context.Context, row schema.EffRow, l *fwListing) (map[string]any, error) {
	c := l.config(row.Effective()) // rows a trigger holds read as the compiler reads them
	r, _ := c.Row(row.Path(), row.ID)
	if row.Path() == fwschema.DBPath || row.Path() == fwschema.SetPath {
		r = fwschema.Singleton(c, row.Path())
	}
	d := s.Running()
	switch row.Path() {
	case fwschema.ZonePath:
		return s.zoneStatus(c, r), nil
	case fwschema.PolicyPath:
		return s.policyStatus(ctx, c, r, l, schemaha.VMACParents(schemaha.VMACs(row.Effective())))
	case fwschema.RulePath, fwschema.NATPath, fwschema.ManglePath:
		return s.rowStatus(ctx, c, r, row, d, l)
	case fwschema.AliasPath:
		return s.aliasStatus(c, r, l.aliasUsers(c)), nil
	case fwschema.EntryPath:
		return s.entryStatus(c, r), nil
	case fwschema.DBPath:
		return s.Aliases.db.Status(c), nil
	case fwschema.ServicePath:
		return s.serviceStatus(c, r), nil
	case fwschema.PortMapPath:
		return portMapStatus(row.Effective(), r), nil
	case fwschema.TimeoutPath:
		return s.timeoutStatus(ctx, c, r, l)
	case fwschema.HelperPath:
		return s.helperStatus(ctx, c, r)
	case fwschema.SetPath:
		return s.settingsStatus(ctx, c, d)
	}
	return map[string]any{}, nil
}

func (s *Firewall) zoneStatus(c *schema.Config, r schema.Row) map[string]any {
	w, _ := s.snapshot()
	var here, away []string
	for _, it := range r.Get("interfaces").Items() {
		if _, ok := w.MTU[it.Str()]; ok {
			here = append(here, it.Str())
		} else {
			away = append(away, it.Str())
		}
	}
	name := r.Get("name").Str()
	pairs := 0
	names := fwschema.ZoneNames(c)
	for _, p := range c.Rows(fwschema.PolicyPath) {
		if names[p.Get("from").Str()] == name || names[p.Get("to").Str()] == name {
			pairs++
		}
	}
	return map[string]any{"interfaces-present": here, "interfaces-absent": away, "pair-count": pairs, "builtin": false}
}

// unzoned lists interfaces the kernel has that no zone holds.
// A virtual-MAC macvlan is in its parent's zone (parents maps each to its parent, schemaha.VMACParents).
func (s *Firewall) unzoned(c *schema.Config, parents map[string]string) []string {
	w, _ := s.snapshot()
	var out []string
	members := fwschema.PortMembers(c)
	for n := range w.MTU {
		if _, ok := fwschema.ZoneOf(c, n); !ok && n != "lo" && !members[n] {
			if _, byParent := fwschema.ZoneOf(c, parents[n]); parents[n] != "" && byParent {
				continue
			}
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func (s *Firewall) findings(c *schema.Config) []schema.Problem {
	return fwschema.Check(c, nil, "", aliasInfo{s.Aliases, c})
}

// MentionsPair says whether a finding's text names the pair, as "from -> to" or "from>to", whole: a pair named
// INTERNET -> PUBLIC2 is not INTERNET -> PUBLIC, though the one's text holds the other's (a zone's name ends where
// a character that cannot be in a name begins).
func MentionsPair(msg string, p fwschema.Pair) bool {
	inName := func(b byte) bool {
		return b == '_' || b == '-' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
	}
	for _, needle := range []string{p.From + " -> " + p.To, p.String()} {
		for at := 0; ; {
			i := strings.Index(msg[at:], needle)
			if i < 0 {
				break
			}
			i += at
			end := i + len(needle)
			if (i == 0 || !inName(msg[i-1])) && (end == len(msg) || !inName(msg[end])) {
				return true
			}
			at = i + 1
		}
	}
	return false
}

func (s *Firewall) pairRow(ctx context.Context, c *schema.Config, p fwschema.Pair, d *Desired, l *fwListing) map[string]any {
	counters := l.counterValues(ctx)
	row, explicit := fwschema.PolicyRow(c, p)
	verdict := "deny (no row)"
	if p.From == "self" {
		verdict = "accept (default)"
	}
	tracking, offload := "stateful", "off"
	if explicit {
		verdict = fwschema.Get(&fwschema.Policy, row, "default-action").Str()
		tracking = fwschema.Get(&fwschema.Policy, row, "tracking").Str()
		offload = onOffWord(fwschema.Get(&fwschema.Policy, row, "offload").Bool())
	}
	ctr := func(kind string) [2]uint64 { return counters[nft.PairCounter(p, kind)] }
	pc := l.pairCounts(c, p)
	rules, excepts := pc.rules, pc.excepts
	implicit := 0
	if d != nil {
		implicit = d.Out.Implicit[p.String()]
	}
	findings := pairFindingLines(l.findings(c), p)
	out := map[string]any{
		"from": p.From, "to": p.To, "verdict": verdict, "explicit": explicit, "tracking": tracking, "offload": offload,
		"rule-count": rules, "exception-count": excepts, "implicit-row-count": implicit,
		"packets": ctr("in")[0], "bytes": ctr("in")[1], "default-hits": ctr("default")[0],
		"stateless-miss": ctr("stateless-miss")[0], "untracked-drop": ctr("untracked")[0], "findings": findings,
	}
	// What the pair's own log lines wrote, and what their rate limit kept out (A-760).
	var lines, suppressed uint64
	for _, kind := range []string{"default", "invalid", "untracked", "stateless-miss"} {
		l, s := logCounts(counters, nft.PairCounter(p, kind))
		lines, suppressed = lines+l, suppressed+s
	}
	out["log-lines"], out["log-suppressed"] = lines, suppressed
	if l.cerr == nil {
		s.hits.put(out, nft.PairCounter(p, "default"), "default-")
	}
	// The per-source budget's share of that, and how full its sets are (A-763).
	base := nft.PairCounter(p, "default")
	out["log-per-source-held"], out["log-per-source-set-full"] = counters[nft.LogHeld(base)][0], counters[nft.LogSetFull(base)][0]
	networks := 0
	var netErr error
	if explicit {
		if per := nft.SourceBudget(fwschema.Get(&fwschema.Policy, row, "log-default-per-source").Str()); per != "" {
			for _, fam := range []int{4, 6} {
				n, err := l.setEntries(ctx, nft.SourceBudgetSet(p, per, fam))
				networks, netErr = networks+n, errors.Join(netErr, err)
			}
		}
	}
	putCount(out, "log-per-source-networks", networks, netErr)
	s.connLimitStatus(ctx, l, c, p, counters, out)
	s.connRateStatus(ctx, l, c, p, counters, out)
	if l.cerr != nil {
		// What nft's counters gave is not known: a 0 would read as "nothing was denied here", so each
		// is left out and the reason given, as a rule's row does.
		for _, k := range []string{"packets", "bytes", "default-hits", "stateless-miss", "untracked-drop", "log-lines", "log-suppressed", "log-per-source-held", "log-per-source-set-full", "source-connection-limit-refused", "source-connection-limit-untracked", "source-connection-rate-refused", "source-connection-rate-untracked"} {
			if _, has := out[k]; has {
				delete(out, k)
				putCount(out, k, 0, l.cerr)
			}
		}
	}
	if p.From == p.To {
		ifs := fwschema.ZoneInterfaces(c, p.From)
		out["interfaces"] = ifs
		out["note"] = sameZoneNote(c, ifs, explicit && verdict == "accept", rules)
	}
	return out
}

// sameZoneNote says what a zone's pair with itself means for its interfaces, as being in one zone
// suggests they can talk, and they can't unless this pair says so.
func sameZoneNote(c *schema.Config, ifs []string, accepts bool, rules int) string {
	var note string
	between := "Traffic between " + strings.Join(ifs, ", ") + " is routed through this pair"
	switch {
	case len(ifs) < 2:
		note = "This pair decides traffic that goes back out of the interface it arrived on."
	case accepts:
		note = between + ", which accepts what no rule drops."
	case rules > 0:
		note = between + ", and only what its rules accept passes."
	default:
		note = between + ", and is denied: being in one zone doesn't let them talk."
	}
	var bridges []string
	for _, r := range c.Rows("/interface/bridge") {
		if slices.Contains(ifs, r.Get("name").Str()) {
			bridges = append(bridges, r.Get("name").Str())
		}
	}
	if len(bridges) > 0 {
		note += " Traffic between the ports of " + strings.Join(bridges, ", ") + " stays at layer 2, and no pair filters it."
	}
	return note
}

func (s *Firewall) policyStatus(ctx context.Context, c *schema.Config, r schema.Row, l *fwListing, vmacParents map[string]string) (map[string]any, error) {
	names := fwschema.ZoneNames(c)
	word := func(v schema.Value) string {
		if n, ok := names[v.Str()]; ok {
			return n
		}
		return v.Str()
	}
	out := s.pairRow(ctx, c, fwschema.Pair{From: word(r.Get("from")), To: word(r.Get("to"))}, s.Running(), l)
	delete(out, "from")
	delete(out, "to")
	delete(out, "tracking")
	delete(out, "offload")
	if _, ok := out["interfaces"]; !ok {
		out["interfaces"], out["note"] = []string{}, ""
	}
	out["unzoned-interfaces"] = s.unzoned(c, vmacParents)
	var all []string
	for _, f := range l.findings(c) {
		all = append(all, f.Code+": "+f.Message)
	}
	out["lint-findings"] = all
	return out, nil
}

// logCounts is what a rate-limited log statement wrote, and what reached it and its limit kept out,
// from the counters on each side of the limit.
func logCounts(counters map[string][2]uint64, base string) (lines, suppressed uint64) {
	seen, logged := counters[nft.LogSeen(base)][0], counters[nft.LogLines(base)][0]
	if seen > logged {
		suppressed = seen - logged
	}
	return logged, suppressed
}

// proxyEntries are the addresses the box answers neighbour discovery for on a prefix translation row's
// behalf: its outside prefix on its outgoing interface. The prefix is the effective row's, as the
// compiler reads it, since an outside-pool puts it there at run time and the held config doesn't
// carry it.
func proxyEntries(row schema.EffRow, entries []string) []string {
	out := []string{}
	outside, err := netip.ParsePrefix(row.Get("outside-prefix").Str())
	if err != nil {
		return out
	}
	for _, e := range entries {
		addr, iface, _ := strings.Cut(e, " on ")
		if a, err := netip.ParseAddr(addr); err == nil && outside.Contains(a) && iface == row.Get("out-interface").Str() {
			out = append(out, addr)
		}
	}
	return out
}

func (s *Firewall) rowStatus(ctx context.Context, c *schema.Config, r schema.Row, row schema.EffRow, d *Desired, l *fwListing) (map[string]any, error) {
	counters := l.counterValues(ctx)
	v := counters[nft.RowCounter(r.ID)]
	out := map[string]any{"packets": v[0], "bytes": v[1]}
	if l.cerr == nil {
		s.hits.put(out, nft.RowCounter(r.ID), "")
	}
	switch row.Path() {
	case fwschema.RulePath:
		out["implicit"], out["dynamic"], out["owner"] = false, false, ""
		out["log-lines"], out["log-suppressed"] = logCounts(counters, nft.RowCounter(r.ID))
		out["log-per-source-held"] = counters[nft.LogHeld(nft.RowCounter(r.ID))][0]
		out["log-per-source-set-full"] = counters[nft.LogSetFull(nft.RowCounter(r.ID))][0]
		n, err := s.ruleConnLimitSources(ctx, r)
		putCount(out, "connection-limit-sources", n, err)
		n, err = s.ruleDstLimitKeys(ctx, r)
		putCount(out, "dst-limit-sources", n, err)
		out["limit-untracked"] = counters[nft.RowCounter(r.ID)+".limit-untracked"][0]
		out["effective-family"], out["expansions"], out["pairs"], out["unresolved-hostnames"] = "", 0, []string{}, []string{}
		out["stateless"] = false
		for _, p := range fwschema.RowPairs(c, r) {
			if fwschema.Stateless(c, p) {
				out["stateless"] = true
			}
		}
		if d != nil {
			out["effective-family"] = d.Out.RowFamily[r.ID]
			out["expansions"] = d.Out.Expansions[r.ID]
			out["pairs"] = d.Out.RowPairs[r.ID]
			if u := d.Out.Unresolved[r.ID]; len(u) > 0 {
				out["unresolved-hostnames"] = u
			}
		}
	case fwschema.NATPath:
		out["limit-untracked"] = counters[nft.RowCounter(r.ID)+".limit-untracked"][0]
		out["companion-row"], out["resolved-to-zone"] = "", ""
		out["ports-changed"] = s.Conns.PortsChanged(r.ID)
		out["proxy-entries"] = []string{}
		out["no-address"] = []string{}
		for _, mc := range fwschema.MasqueradeCovers(c) {
			if mc.ID == r.ID {
				w, _ := s.snapshot()
				out["no-address"] = append([]string{}, masqMissing(w, mc)...)
			}
		}
		if fwschema.Get(&fwschema.NAT, r, "proxy-ndp").Bool() {
			out["proxy-entries"] = proxyEntries(row, s.npt.Entries())
		}
		if d != nil {
			_, route := s.snapshot()
			if _, a, _, ok := schema.SplitAddrMatch(r.Get("to-addresses").Str()); ok {
				dev := route[a]
				if dev == "" {
					dev = fwschema.ConfigRoute(c)(a)
				}
				if z, ok := fwschema.ZoneOf(c, dev); ok {
					out["resolved-to-zone"] = z
				}
			}
			if fwschema.Get(&fwschema.NAT, r, "companion-accept").Bool() {
				if p, ok := fwschema.CompanionPair(c, r, fwschema.ConfigRoute(c)); ok {
					out["companion-row"] = p.String()
				}
			}
		}
	case fwschema.ManglePath:
		out["limit-untracked"] = counters[nft.RowCounter(r.ID)+".limit-untracked"][0]
		out["mark-registry"], out["marks-free"] = s.markRegistry(row.Effective())
	}
	if l.cerr != nil {
		// What nft's counters gave is not known: leave each out and say why, as putCount does.
		for _, k := range []string{"packets", "bytes", "limit-untracked", "log-lines", "log-suppressed", "log-per-source-held", "log-per-source-set-full"} {
			if _, has := out[k]; has {
				delete(out, k)
				putCount(out, k, 0, l.cerr)
			}
		}
	}
	return out, nil
}

// markRegistry lists every name with its number, and what's left of each field.
func (s *Firewall) markRegistry(e *schema.Effective) ([]string, []string) {
	var reg, free []string
	for _, pool := range []schema.PoolName{schema.PoolPacketMark, schema.PoolRoutingMark, schema.PoolConnMark} {
		used := 0
		var names []string
		for owner, id := range e.IDs[pool] {
			used++
			if n, ok := strings.CutPrefix(owner, "name:"); ok {
				names = append(names, fmt.Sprintf("%s %s %d", n, pool, id))
			}
		}
		sort.Strings(names)
		reg = append(reg, names...)
		p := schema.Pools[pool]
		free = append(free, fmt.Sprintf("%s %d", pool, int(p.Max-p.Min)+1-used))
	}
	return reg, free
}

func (s *Firewall) aliasStatus(c *schema.Config, r schema.Row, users *fwschema.AliasUsers) map[string]any {
	name := r.Get("name").Str()
	v4, v6 := s.Aliases.Contents(c, name)
	out := map[string]any{
		"data-state": s.Aliases.DataState(c, name), "count-v4": len(v4), "count-v6": len(v6), "count-dynamic": len(s.Aliases.Dynamic(name)),
		"referenced-by": users.Referrers(name), "member-of": users.MemberOf(name), "unresolved-hostnames": s.Aliases.UnresolvedHosts(c, name),
		"last-fetch": "", "last-success": "", "last-error": "", "next-fetch": "", "current-prefixes": []string{}, "countries": []string{}, "as-names": []string{},
	}
	if f, ok := s.Aliases.Feed(name); ok {
		out["last-error"] = f.LastError
		for k, t := range map[string]time.Time{"last-fetch": f.LastFetch, "last-success": f.LastSuccess, "next-fetch": f.NextFetch} {
			if !t.IsZero() {
				out[k] = t.UTC().Format(time.RFC3339)
			}
		}
	}
	if r.Get("type").Str() == "dynamic-ipv6-host" {
		var ps []string
		for _, p := range s.Aliases.Prefixes(r) {
			ps = append(ps, p.String())
		}
		out["current-prefixes"] = ps
	}
	if r.Get("type").Str() == "geoip" {
		var cc []string
		for _, it := range r.Get("geoip-country").Items() {
			cc = append(cc, it.Str())
		}
		out["countries"] = cc
	}
	if r.Get("type").Str() == "bgp-asn" {
		var as []string
		for _, it := range r.Get("asn").Items() {
			as = append(as, "AS"+strconv.FormatInt(it.Int(), 10))
		}
		out["as-names"] = as
	}
	return out
}

func (s *Firewall) entryStatus(c *schema.Config, r schema.Row) map[string]any {
	addr := r.Get("address").Str()
	fam := ""
	if x, ok := nft.ParseRange(addr); ok {
		fam = "ipv" + strconv.Itoa(x.Family())
	}
	out := map[string]any{"dynamic": false, "owner": "", "family": fam, "creation-time": "", "expires-after": "", "resolved-addresses": []string{}, "last-resolved": "", "resolve-error": ""}
	if st, ok := s.Aliases.FQDN(r.ID); ok {
		var list []string
		for _, x := range append(slices.Clone(st.V4), st.V6...) {
			list = append(list, x.Text())
		}
		out["resolved-addresses"], out["resolve-error"] = list, st.Err
		if !st.Last.IsZero() {
			out["last-resolved"] = st.Last.UTC().Format(time.RFC3339)
		}
	}
	return out
}

func (s *Firewall) serviceStatus(c *schema.Config, r schema.Row) map[string]any {
	name := r.Get("name").Str()
	var refs []string
	for _, p := range []struct{ path, word string }{{fwschema.RulePath, "rule"}, {fwschema.NATPath, "NAT rule"}, {fwschema.ManglePath, "mangle row"}, {"/routing/rule", "routing rule"}} {
		for _, row := range c.Rows(p.path) {
			for _, field := range []string{"dst-service", "src-service"} {
				if slices.ContainsFunc(row.Get(field).Items(), func(v schema.Value) bool { return v.Str() == name }) {
					refs = append(refs, p.word+" "+row.ID)
					break
				}
			}
		}
	}
	out := map[string]any{"builtin": false, "referenced-by": refs, "current-ports": []string{}, "last-changed": "", "changed-by": ""}
	if ports, ok := s.Aliases.PortsIn(c)(name); ok {
		out["current-ports"] = ports
		s.Aliases.mu.Lock()
		st := s.Aliases.st.Services[name]
		s.Aliases.mu.Unlock()
		out["last-changed"], out["changed-by"] = st.When.UTC().Format(time.RFC3339), st.Who
	} else {
		out["current-ports"] = strs(r.Get("dst-port").Items())
	}
	return out
}

// portMapStatus counts a port map's enabled entries by family, and names what uses it.
func portMapStatus(eff *schema.Effective, r schema.Row) map[string]any {
	c := eff.Config
	v4, v6 := 0, 0
	// Effective rows, as an addon's mappings are published.
	for _, e := range eff.Rows(fwschema.PortMapEntryPath) {
		if e.Get("map").Str() != r.ID || !e.Enabled() {
			continue
		}
		if a, err := netip.ParseAddr(e.Get("to-address").Str()); err == nil && a.Is6() {
			v6++
		} else {
			v4++
		}
	}
	refs := []string{}
	for _, p := range []struct{ path, word string }{{fwschema.RulePath, "rule"}, {fwschema.NATPath, "NAT rule"}} {
		for _, row := range c.Rows(p.path) {
			if row.Get("port-map").Str() == r.ID {
				refs = append(refs, p.word+" "+row.ID)
			}
		}
	}
	return map[string]any{"mappings": v4, "pinholes": v6, "referenced-by": refs}
}

func strs(vs []schema.Value) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.Str()
	}
	return out
}

func (s *Firewall) settingsStatus(ctx context.Context, c *schema.Config, d *Desired) (map[string]any, error) {
	// A count or a list that could not be read is left out, not 0 or empty beside a ruleset that has flowtables.
	out := map[string]any{"ruleset-hash": "", "last-commit": "", "nft-version": "", "kernel-version": runtime.GOOS}
	raw, err := s.Actual(ctx)
	if err == nil {
		out["flowtable-devices"] = raw.(*Actual).Devices
	}
	// Only the offloaded entries are read, not the whole table (A-816)
	if n, err := countOffloaded(); err == nil {
		out["offloaded-flows"] = n
	}
	if d != nil {
		out["ruleset-hash"] = hashText(d.Text)
	}
	s.mu.Lock()
	if !s.rec.Time.IsZero() {
		out["last-commit"] = s.rec.Time.UTC().Format(time.RFC3339)
	}
	s.mu.Unlock()
	if v, err := s.run(ctx, "", "-v"); err == nil {
		out["nft-version"] = strings.TrimSpace(v)
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		out["kernel-version"] = strings.TrimSpace(string(b))
	}
	return out, nil
}

// aliasUsers is the index of what uses each alias, made the first time a row asks and no more for
// that listing.
func (l *fwListing) aliasUsers(c *schema.Config) *fwschema.AliasUsers {
	if l.usersFor != c {
		l.users, l.usersFor = fwschema.NewAliasUsers(c), c
	}
	return l.users
}

// onOffWord is the policy view's offload status word, which keeps on and off until the status is
// renamed on its own.
func onOffWord(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// pairFindingLines is the configuration check's findings that name a pair, each distinct line once: a candidate with
// duplicate pair rows has the same finding for each of them, and the chip's count has to be what the window lists
// (A-5191).
func pairFindingLines(found []schema.Problem, p fwschema.Pair) []string {
	var out []string
	for _, f := range found {
		if line := f.Code + ": " + f.Message; MentionsPair(f.Message, p) && !slices.Contains(out, line) {
			out = append(out, line)
		}
	}
	return out
}
