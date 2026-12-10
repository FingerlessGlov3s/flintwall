// Package fwhist makes the Firewall window's History: the firewall's decisions on new traffic over time, from its
// two sources, as one list (A-4721, A-4800 to A-4806).
//
// The connection log's records are the allowed connections (connection-start, with connection-end folded in when the
// log writes both) and the denied attempts it counted (connection-denied). The packet log's lines (logd's firewall
// topic) are what the rules' and pairs' log statements wrote: a denied packet of a pair with log-default, a rule with
// log=yes, and the packets that have no connection at all (invalid, untracked, a stateless pair's miss, a flood
// refused). One row is one decision:
//
//   - an allowed connection is its start record; a log=yes line of the rule that allowed it (the same packet, or a
//     retransmit of it) is that row's, shown in its details and never as a row of its own;
//   - a denied attempt is its denied record when the log made one, with the packet log's lines of the same attempt
//     folded in, or the packet log's line when it did not;
//   - a line of a packet with no connection is a row of kind packet.
//
// Rows are newest first by time, and named by their source's own key, so a page's cursor (time, id) is stable
// across both sources: "c<sequence>" for a record, "p<log id>" for a line.
package fwhist

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/paging"
)

// Kinds and decisions, as the view's kind and decision fields write them.
const (
	KindConnection = "connection"
	KindDenied     = "denied"
	KindPacket     = "packet"
	// KindEnd is a pushed connection-end record whose start row the page already has: it is folded in there.
	KindEnd = "end"

	Allowed = "allowed"
	Denied  = "denied"

	StateOpen  = "open"
	StateEnded = "ended"
)

// Matching windows. A connection's record is made a moment after its first packet (the conntrack event, and up to 2 s
// more while a reply's MSS clamp is waited for), so a log=yes line of the same packet is up to a few seconds older
// than its record's time and never much newer. A denied record counts the retransmits of one attempt for 12 s.
const (
	AllowedBefore = 5 * time.Second
	AllowedAfter  = 5 * time.Second
	DeniedBefore  = 2 * time.Second
	DeniedAfter   = 13 * time.Second
)

// packetOnly are the built-in rows whose lines are of packets that have no connection: a packet the kernel found
// invalid, an untracked packet on a stateful pair, a stateful packet on a stateless pair, a packet to or from an
// interface in no zone, and the source connection limits' refusals (a flood). Their prefixes name the row, not a
// rule.
var packetOnly = map[string]bool{"invalid-drop": true, "untracked-drop": true, "stateless-miss": true, "deny": true,
	"source-connection-limit": true, "source-connection-rate": true}

// Line is one packet log line: /log's row of the firewall topic.
type Line struct {
	ID   string
	Time time.Time
	F    map[string]string
	Row  map[string]any
}

// LineOf reads a /log row. A row that is not the firewall's, or has no time, is not a line.
func LineOf(row map[string]any) (Line, bool) {
	if t, _ := row["topic"].(string); t != "firewall" {
		return Line{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, str(row["time"]))
	if err != nil {
		return Line{}, false
	}
	return Line{ID: str(row["id"]), Time: at, F: ParseFields(str(row["fields"])), Row: row}, true
}

// ParseFields reads a log line's fields as logd writes them: key=value with spaces between, and a value that needs
// it quoted as a Go string literal (logd.QuoteValue).
func ParseFields(s string) map[string]string {
	out := map[string]string{}
	for s != "" {
		s = strings.TrimLeft(s, " ")
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			break
		}
		k := s[:eq]
		s = s[eq+1:]
		var v string
		if strings.HasPrefix(s, `"`) {
			q, err := strconv.QuotedPrefix(s)
			if err != nil {
				break
			}
			v, _ = strconv.Unquote(q)
			s = s[len(q):]
		} else if sp := strings.IndexByte(s, ' '); sp >= 0 {
			v, s = s[:sp], s[sp:]
		} else {
			v, s = s, ""
		}
		out[k] = v
	}
	return out
}

// Action is a line's action, accept, drop or reject; empty for a line of a prefix that is not the firewall's own.
func (l Line) Action() string { return normAction(l.F["action"]) }

// Packet says a line is of a packet with no connection: one of the built-in rows above, or a prefix the firewall did
// not write (a rule's own log-prefix), which names no rule.
func (l Line) Packet() bool { return packetOnly[l.F["rule"]] || l.F["rule"] == "" }

func normAction(v string) string {
	switch strings.ToLower(v) {
	case "accept", "accepted", "allow":
		return "accept"
	case "drop", "dropped", "deny", "denied":
		return "drop"
	case "reject", "rejected":
		return "reject"
	}
	return strings.ToLower(v)
}

// Proto names a protocol one way, whichever source wrote it: the log writes ICMPv6 as icmpv6, the records as
// ipv6-icmp, and either may write a number.
func Proto(p string) string {
	switch strings.ToLower(p) {
	case "icmpv6", "ipv6-icmp", "58":
		return "ipv6-icmp"
	case "icmp", "1":
		return "icmp"
	case "tcp", "6":
		return "tcp"
	case "udp", "17":
		return "udp"
	}
	return strings.ToLower(p)
}

func canon(a string) string {
	if x, err := netip.ParseAddr(a); err == nil {
		return x.Unmap().String()
	}
	return a
}

// endpoint splits a record's "addr:port" or "[addr]:port", or a bare address.
func endpoint(s string) (string, string) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().String(), strconv.Itoa(int(ap.Port()))
	}
	return canon(s), ""
}

// joinEndpoint writes an address and port as a record does.
func joinEndpoint(addr, port string) string {
	if port == "" {
		return addr
	}
	if strings.Contains(addr, ":") {
		return "[" + addr + "]:" + port
	}
	return addr + ":" + port
}

// lineTuple and recTuple are what a line and a record share when they are of one packet's flow: protocol, both
// addresses and both ports (none for ICMP, whose identifier the log line does not carry).
func (l Line) tuple() string {
	return Proto(l.F["proto"]) + "|" + canon(l.F["src"]) + "|" + l.F["spt"] + "|" + canon(l.F["dst"]) + "|" + l.F["dpt"]
}

func recTuple(r map[string]any) string {
	sa, sp := endpoint(str(r["src"]))
	da, dp := endpoint(str(r["dst"]))
	p := Proto(str(r["protocol"]))
	if p == "icmp" || p == "ipv6-icmp" {
		sp, dp = "", ""
	}
	return p + "|" + sa + "|" + sp + "|" + da + "|" + dp
}

func (l Line) icmpless() string {
	p := Proto(l.F["proto"])
	if p == "icmp" || p == "ipv6-icmp" {
		return p + "|" + canon(l.F["src"]) + "||" + canon(l.F["dst"]) + "|"
	}
	return l.tuple()
}

func (l Line) pair() (string, string) {
	zp := l.F["zone-pair"]
	if i := strings.Index(zp, "->"); i > 0 {
		return zp[:i], zp[i+2:]
	}
	return zp, ""
}

func str(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	case uint32:
		return strconv.FormatUint(uint64(x), 10)
	}
	return ""
}

// RecTime is a record's time, the zero time when it has none.
func RecTime(r map[string]any) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, str(r["time"]))
	return t
}

// Open says whether a connection is still in the kernel's table, by its id: known is false when that can't be said
// (no join table, or a connection older than it).
type Open func(connectionID string) (open, known bool)

// Fold makes the record rows of the History from connection log records, oldest or newest first: each start record
// with its end record folded in (the end is a copy of the start with when it ended, how long it lasted and its
// bytes, linked by the connection id), each denied record as it is. An end record whose start is not among recs is
// left out: the row is its start's, which the range does not hold. open marks the starts whose connection is still
// tracked, with their age at now.
func Fold(recs []map[string]any, open Open, now time.Time) []map[string]any {
	ends := map[string]map[string]any{}
	for _, r := range recs {
		if str(r["event"]) == "connection-end" && str(r["connection-id"]) != "" {
			ends[str(r["connection-id"])+"|"+str(r["time"])] = r
		}
	}
	out := make([]map[string]any, 0, len(recs))
	for _, r := range recs {
		ev := str(r["event"])
		switch ev {
		case "connection-start":
			row := recordRow(r, KindConnection, Allowed)
			if e, ok := ends[str(r["connection-id"])+"|"+str(r["time"])]; ok {
				for _, k := range []string{"ended", "duration", "orig-bytes", "orig-packets", "reply-bytes", "reply-packets"} {
					if v, ok := e[k]; ok {
						row[k] = v
					}
				}
				row["state"] = StateEnded
			} else if open != nil && str(r["connection-id"]) != "" {
				if o, known := open(str(r["connection-id"])); known && o {
					row["state"] = StateOpen
					if t := RecTime(r); !t.IsZero() && now.After(t) {
						row["age"] = int64(now.Sub(t) / time.Second)
					}
				} else if known {
					row["state"] = StateEnded
				}
			}
			out = append(out, row)
		case "connection-denied":
			out = append(out, recordRow(r, KindDenied, Denied))
		}
	}
	return out
}

// EndRow is a connection-end record pushed live, for the page to fold into the start row it has.
func EndRow(r map[string]any) map[string]any {
	row := recordRow(r, KindEnd, Allowed)
	row["state"] = StateEnded
	return row
}

func recordRow(r map[string]any, kind, decision string) map[string]any {
	row := make(map[string]any, len(r)+6)
	for k, v := range r {
		row[k] = v
	}
	row["id"] = "c" + str(r["sequence"])
	row["kind"], row["decision"] = kind, decision
	act := normAction(str(r["verdict"]))
	if act == "" {
		act = map[string]string{Allowed: "accept", Denied: "drop"}[decision]
	}
	row["action"] = act
	return row
}

// LineRow is a line that is a row of its own: a denied attempt the connection log did not record, or a packet with
// no connection. Its fields are named as a record's are, so one row shape serves both.
func LineRow(l Line) map[string]any {
	from, to := l.pair()
	act := l.Action()
	kind, decision := KindDenied, Denied
	if l.Packet() {
		kind = KindPacket
	}
	if act == "accept" {
		kind, decision = KindPacket, Allowed
	}
	if act == "" {
		kind = KindPacket
		decision = ""
	}
	row := map[string]any{
		"id": "p" + l.ID, "time": l.Time.UTC().Format(time.RFC3339Nano), "kind": kind, "decision": decision, "action": act,
		"event": "packet", "from-zone": from, "to-zone": to, "rule": l.F["rule"], "protocol": Proto(l.F["proto"]),
		"in-interface": l.F["in"], "out-interface": l.F["out"],
		"src": joinEndpoint(canon(l.F["src"]), l.F["spt"]), "dst": joinEndpoint(canon(l.F["dst"]), l.F["dpt"]),
		"count": 1, "log-id": l.ID, "log-lines": 1, "log-text": str(l.Row["fields"]), "log-severity": str(l.Row["severity"]),
	}
	for k, f := range map[string]string{"len": "len", "ttl": "ttl", "hlim": "ttl", "flags": "tcp-flags", "type": "icmp-type", "code": "icmp-code", "ct": "ct-state", "prefix": "log-prefix"} {
		if v := l.F[k]; v != "" {
			row[f] = v
		}
	}
	if row["log-prefix"] == nil && l.F["rule"] != "" {
		row["log-prefix"] = "fw:" + strings.ReplaceAll(l.F["zone-pair"], "->", ">") + ":" + l.F["rule"]
	}
	for k, v := range row {
		if v == "" {
			delete(row, k)
		}
	}
	return row
}

// fold puts a line into a record's row: the row says the packet log has its lines, and the first one's text, for
// its details. It does not change what the row says happened.
func fold(row map[string]any, l Line) {
	n, _ := row["log-lines"].(int)
	if n == 0 {
		row["logged"] = true
		row["log-id"] = l.ID
		row["log-text"] = str(l.Row["fields"])
		row["log-severity"] = str(l.Row["severity"])
		row["log-prefix"] = "fw:" + strings.ReplaceAll(l.F["zone-pair"], "->", ">") + ":" + l.F["rule"]
		for k, f := range map[string]string{"len": "len", "ttl": "ttl", "hlim": "ttl", "flags": "tcp-flags", "type": "icmp-type", "code": "icmp-code"} {
			if v := l.F[k]; v != "" {
				if _, has := row[f]; !has {
					row[f] = v
				}
			}
		}
	}
	row["log-lines"] = n + 1
}

// Matches says a line is of the decision a record row is: the same flow, the same rule and pair, the same verdict,
// in the time the record's kind allows.
func Matches(row map[string]any, l Line) bool {
	kind := str(row["kind"])
	act := l.Action()
	if kind == KindConnection && act != "accept" || kind == KindDenied && act != "drop" && act != "reject" || kind != KindConnection && kind != KindDenied {
		return false
	}
	if l.F["rule"] != str(row["rule"]) {
		return false
	}
	from, to := l.pair()
	if from != str(row["from-zone"]) || to != str(row["to-zone"]) {
		return false
	}
	if l.icmpless() != recTuple(row) {
		return false
	}
	t := RecTime(row)
	before, after := AllowedBefore, AllowedAfter
	if kind == KindDenied {
		before, after = DeniedBefore, DeniedAfter
	}
	// A line is at most before older than its record's time, and at most after newer.
	return !l.Time.Before(t.Add(-before)) && !l.Time.After(t.Add(after))
}

// Merge is the History from record rows (Fold's) and packet log lines: each line that is of a record's decision is
// folded into that row; the rest are rows of their own. Newest first, by time and then id.
func Merge(recRows []map[string]any, lines []Line) []map[string]any {
	idx := map[string][]map[string]any{}
	for _, r := range recRows {
		k := recTuple(r)
		idx[k] = append(idx[k], r)
	}
	out := append([]map[string]any(nil), recRows...)
	for _, l := range lines {
		folded := false
		for _, r := range idx[l.icmpless()] {
			if Matches(r, l) {
				fold(r, l)
				folded = true
				break
			}
		}
		if !folded {
			out = append(out, LineRow(l))
		}
	}
	Sort(out)
	return out
}

// Sort orders rows newest first, by time and then by id, as the view's cursor reads them.
func Sort(rows []map[string]any) {
	sort.SliceStable(rows, func(i, j int) bool {
		c := paging.Compare(rows[i]["time"], rows[j]["time"])
		if c == 0 {
			c = paging.Compare(str(rows[i]["id"]), str(rows[j]["id"]))
		}
		return c > 0
	})
}
