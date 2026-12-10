package ctl

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Unknown is what a field that couldn't be read shows: never 0 or empty.
const Unknown = "unknown"

// Status is show status.
type Status struct {
	Version, RouterID, Hostname, ServerTime, LastReboot, LastReconfig string
	Up                                                                bool
}

var (
	reVersion  = regexp.MustCompile(`^BIRD (\S+)`)
	reRouterID = regexp.MustCompile(`Router ID is (\S+)`)
	reHostname = regexp.MustCompile(`Hostname is (\S+)`)
	reServer   = regexp.MustCompile(`Current server time is (.+)$`)
	reReboot   = regexp.MustCompile(`Last reboot on (.+)$`)
	reReconf   = regexp.MustCompile(`Last reconfiguration on (.+)$`)
)

// ParseStatus reads show status.
func ParseStatus(r Reply) Status {
	s := Status{Version: Unknown, RouterID: Unknown, Hostname: Unknown, ServerTime: Unknown, LastReboot: Unknown, LastReconfig: Unknown}
	for _, l := range r {
		t := strings.TrimSpace(l.Text)
		for _, m := range []struct {
			re  *regexp.Regexp
			out *string
		}{{reVersion, &s.Version}, {reRouterID, &s.RouterID}, {reHostname, &s.Hostname}, {reServer, &s.ServerTime}, {reReboot, &s.LastReboot}, {reReconf, &s.LastReconfig}} {
			if g := m.re.FindStringSubmatch(t); g != nil {
				*m.out = g[1]
			}
		}
		if l.Code == 13 {
			s.Up = true
		}
	}
	return s
}

// ParseTime reads a time BIRD prints in the configured layout, with its offset, such as 2026-11-07 11:30:01+0100,
// which names the instant whatever zone the core runs in. A time with no offset (BIRD's iso long, such as
// 2026-11-07 11:30:01.250) is read in the core's zone, which is right only while both read the same zone file. It
// reports false for unknown or any other form.
func ParseTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if t, err := time.Parse("2006-01-02 15:04:05-0700", s); err == nil {
		return t, true
	}
	for _, layout := range []string{"2006-01-02 15:04:05.000", "2006-01-02 15:04:05"} {
		if t, err := time.ParseInLocation(layout, strings.TrimSpace(s), time.Local); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// Node is one line of an indented detail block, as show protocols all and show ospf print them:
// Key: Value, or a heading such as "Channel ipv4" with its own lines below it.
type Node struct {
	Key, Value string
	Children   []*Node
	depth      int
}

// Get finds a child by key, at any depth below, first match.
func (n *Node) Get(key string) string {
	if c := n.Find(key); c != nil {
		return c.Value
	}
	return Unknown
}

// Find is the first node below with this key.
func (n *Node) Find(key string) *Node {
	for _, c := range n.Children {
		if c.Key == key {
			return c
		}
	}
	for _, c := range n.Children {
		if f := c.Find(key); f != nil {
			return f
		}
	}
	return nil
}

// Each is every direct child whose key starts with prefix.
func (n *Node) Each(prefix string) []*Node {
	var out []*Node
	for _, c := range n.Children {
		if strings.HasPrefix(c.Key, prefix) {
			out = append(out, c)
		}
	}
	return out
}

// Tree reads indented lines into a tree. A line's depth is its leading whitespace, with a tab as
// eight spaces. "Key: value" splits at the first colon followed by space or end of line. A line
// with no such colon is a heading, its whole text its key.
func Tree(lines []string) *Node {
	root := &Node{depth: -1}
	stack := []*Node{root}
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		d := 0
		for _, c := range l {
			if c == ' ' {
				d++
			} else if c == '\t' {
				d += 8
			} else {
				break
			}
		}
		t := strings.TrimSpace(l)
		n := &Node{Key: t, depth: d}
		if i := colon(t); i >= 0 {
			n.Key, n.Value = strings.TrimSpace(t[:i]), strings.TrimSpace(t[i+1:])
		}
		for len(stack) > 1 && stack[len(stack)-1].depth >= d {
			stack = stack[:len(stack)-1]
		}
		p := stack[len(stack)-1]
		p.Children = append(p.Children, n)
		stack = append(stack, n)
	}
	return root
}

func colon(t string) int {
	for i := 0; i < len(t); i++ {
		if t[i] == ':' && (i == len(t)-1 || t[i+1] == ' ' || t[i+1] == '\t') {
			return i
		}
	}
	return -1
}

// Protocol is one protocol from show protocols, with its detail from show protocols all.
type Protocol struct {
	Name, Proto, Table, State, Since, Info string
	Detail                                 *Node
}

// reProtoRow is a show protocols row: name, protocol, table, state, since (date and time with
// timeformat protocol iso long), then info.
var reProtoRow = regexp.MustCompile(`^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?|\S+)\s*(.*)$`)

// ParseProtocols reads show protocols, or show protocols all.
func ParseProtocols(r Reply) []Protocol {
	var out []Protocol
	var detail []string
	flush := func() {
		if len(out) > 0 && detail != nil {
			out[len(out)-1].Detail = Tree(detail)
		}
		detail = nil
	}
	for _, l := range r {
		switch l.Code {
		case 1002:
			flush()
			m := reProtoRow.FindStringSubmatch(strings.TrimRight(l.Text, " "))
			if m == nil {
				continue
			}
			out = append(out, Protocol{Name: m[1], Proto: m[2], Table: m[3], State: m[4], Since: m[5], Info: strings.TrimSpace(m[6]), Detail: &Node{}})
			detail = []string{}
		case 1006:
			detail = append(detail, l.Text)
		}
	}
	flush()
	return out
}

// Channel is one channel block of a protocol's detail.
type Channel struct {
	Name                                                string
	State, Table, Preference, InputFilter, OutputFilter string
	Imported, Filtered, Exported, Preferred             string
	Stats                                               map[string]map[string]string
	Limits                                              map[string]string
}

var reRoutes = regexp.MustCompile(`(\d+) (imported|filtered|exported|preferred)`)

// Channels reads a protocol's channel blocks.
func (p Protocol) Channels() []Channel {
	var out []Channel
	if p.Detail == nil {
		return nil
	}
	for _, n := range p.Detail.Each("Channel ") {
		c := Channel{Name: strings.TrimPrefix(n.Key, "Channel "), State: n.Get("State"), Table: n.Get("Table"), Preference: n.Get("Preference"),
			InputFilter: n.Get("Input filter"), OutputFilter: n.Get("Output filter"),
			Imported: Unknown, Filtered: Unknown, Exported: Unknown, Preferred: Unknown, Stats: map[string]map[string]string{}, Limits: map[string]string{}}
		if routes := n.Get("Routes"); routes != Unknown {
			for _, m := range reRoutes.FindAllStringSubmatch(routes, -1) {
				switch m[2] {
				case "imported":
					c.Imported = m[1]
				case "filtered":
					c.Filtered = m[1]
				case "exported":
					c.Exported = m[1]
				case "preferred":
					c.Preferred = m[1]
				}
			}
		}
		if rcs := n.Find("Route change stats"); rcs != nil {
			cols := strings.Fields(strings.ReplaceAll(rcs.Value, "RX limit", "RX-limit"))
			for _, row := range rcs.Children {
				vals := strings.Fields(row.Value)
				m := map[string]string{}
				for i, col := range cols {
					if i < len(vals) {
						m[strings.ReplaceAll(col, "-", " ")] = vals[i]
					}
				}
				c.Stats[row.Key] = m
			}
		}
		for _, l := range []string{"Import limit", "Receive limit", "Export limit"} {
			if x := n.Find(l); x != nil {
				v := x.Value
				if a := x.Get("Action"); a != Unknown {
					v += ", action " + a
				}
				c.Limits[l] = v
			}
		}
		out = append(out, c)
	}
	return out
}

// Timer splits "<remaining>/<limit>", as BIRD prints the hold and keepalive timers.
func Timer(v string) (remaining, limit string) {
	a, b, ok := strings.Cut(v, "/")
	if !ok {
		return v, Unknown
	}
	return strings.TrimSpace(a), strings.TrimSpace(b)
}

// ErrorClass is the class of BGP's Last error, from bgp_err_classes.
func ErrorClass(lastError string) string {
	for _, c := range []string{"Automatic shutdown:", "BGP Error:", "Received:", "Socket:", "Error:"} {
		if strings.HasPrefix(lastError, c) {
			return c
		}
	}
	return ""
}

// RouteCount reads the number from show route ... count.
func RouteCount(r Reply) (int64, bool) {
	for _, l := range r {
		if l.Code == 14 {
			f := strings.Fields(l.Text)
			if len(f) > 0 {
				n, err := strconv.ParseInt(f[0], 10, 64)
				return n, err == nil
			}
		}
	}
	return 0, false
}

// Memory is show memory, in bytes.
type Memory struct {
	Tables, Attributes, Protocols, Total int64
	OK                                   bool
}

var reMem = regexp.MustCompile(`^\s*(Routing tables|Route attributes|Protocols|Total):\s+([0-9.]+)\s*(B|kB|KB|MB|GB)`)

// ParseMemory reads show memory: the first, effective, column of each line.
func ParseMemory(r Reply) Memory {
	var m Memory
	for _, l := range r {
		g := reMem.FindStringSubmatch(l.Text)
		if g == nil {
			continue
		}
		f, _ := strconv.ParseFloat(g[2], 64)
		switch g[3] {
		case "kB", "KB":
			f *= 1 << 10
		case "MB":
			f *= 1 << 20
		case "GB":
			f *= 1 << 30
		}
		n := int64(f)
		switch g[1] {
		case "Routing tables":
			m.Tables = n
		case "Route attributes":
			m.Attributes = n
		case "Protocols":
			m.Protocols = n
		case "Total":
			m.Total = n
			m.OK = true
		}
	}
	return m
}

// Neighbor is a row of show ospf neighbors.
type Neighbor struct {
	Protocol, RouterID, Priority, State, Position, DeadTime, Interface, Address string
}

// ParseOSPFNeighbors reads show ospf neighbors: a protocol name line, a header, then rows of
// router id, priority, state/position, dead time, interface and address.
func ParseOSPFNeighbors(r Reply) []Neighbor {
	var out []Neighbor
	proto := ""
	for _, l := range r {
		t := strings.TrimSpace(l.Text)
		if strings.HasSuffix(t, ":") && !strings.Contains(t, " ") {
			proto = strings.TrimSuffix(t, ":")
			continue
		}
		f := strings.Fields(t)
		if len(f) < 6 || f[0] == "Router" {
			continue
		}
		state, pos, _ := strings.Cut(f[2], "/")
		out = append(out, Neighbor{Protocol: proto, RouterID: f[0], Priority: f[1], State: strings.ToLower(state), Position: strings.ToLower(pos),
			DeadTime: f[3], Interface: f[4], Address: f[5]})
	}
	return out
}

// ParseOSPFLSACounts reads show ospf: per protocol, the "Number of LSAs in DB:" line. A protocol that does not
// print one is left out.
func ParseOSPFLSACounts(r Reply) map[string]int {
	out := map[string]int{}
	proto := ""
	for _, l := range r {
		t := strings.TrimSpace(l.Text)
		if strings.HasSuffix(t, ":") && !strings.Contains(t, " ") {
			proto = strings.TrimSuffix(t, ":")
			continue
		}
		if v, ok := strings.CutPrefix(t, "Number of LSAs in DB:"); ok && proto != "" {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				out[proto] = n
			}
		}
	}
	return out
}

// BFDSession is one session of show bfd sessions all.
type BFDSession struct {
	Protocol string
	Detail   *Node
}

// ParseBFDSessions reads show bfd sessions all: per protocol, a block per session that starts
// with its address line.
func ParseBFDSessions(r Reply) []BFDSession {
	var out []BFDSession
	proto := ""
	var cur []string
	flush := func() {
		if cur != nil {
			out = append(out, BFDSession{Protocol: proto, Detail: Tree(cur)})
		}
		cur = nil
	}
	for _, l := range r {
		t := strings.TrimSpace(l.Text)
		switch {
		case t == "":
		case strings.HasSuffix(t, ":") && !strings.Contains(t, " "):
			flush()
			proto = strings.TrimSuffix(t, ":")
		case strings.HasPrefix(t, "Address:"):
			flush()
			cur = []string{l.Text}
		case cur != nil:
			cur = append(cur, l.Text)
		}
	}
	flush()
	return out
}

// Route is one route of show route ... all.
type Route struct {
	Prefix, Protocol, Since, Info string
	Best                          bool
	Attrs                         map[string]string
	Raw                           []string
}

var reRoute = regexp.MustCompile(`^(\S+)?\s+(\S+)\s+\[(\S+)\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?|\S+)(?:\s+from\s+\S+)?\]\s*(\*)?\s*(.*)$`)

// RouteParser reads show route ... all a line at a time, for replies too long to hold: Feed hands
// back the route the line finished, and Flush the last. A route line with no prefix belongs to the
// prefix above it.
type RouteParser struct {
	prefix string
	cur    *Route
}

// Feed takes one line, and returns the route before it if this line starts another.
func (p *RouteParser) Feed(l Line) *Route {
	switch l.Code {
	case 1007:
		m := reRoute.FindStringSubmatch(l.Text)
		if m == nil {
			if f := strings.Fields(l.Text); len(f) == 1 {
				p.prefix = f[0]
			} else if t := strings.TrimSpace(l.Text); p.cur != nil && (strings.HasPrefix(t, "via ") || strings.HasPrefix(t, "dev ")) {
				// BIRD 3 sends a route's next hop as a 1007 line of its own.
				p.cur.Raw = append(p.cur.Raw, l.Text)
				p.cur.Attrs["next-hop"] = t
			}
			return nil
		}
		if m[1] != "" {
			p.prefix = m[1]
		}
		done := p.cur
		p.cur = &Route{Prefix: p.prefix, Protocol: m[3], Since: m[4], Best: m[5] == "*", Info: strings.TrimSpace(m[6]),
			Attrs: map[string]string{}, Raw: []string{l.Text}}
		return done
	case 1008, 1012: // 1012 is the attribute lines of BIRD 3
		rt := p.cur
		if rt == nil {
			return nil
		}
		rt.Raw = append(rt.Raw, l.Text)
		t := strings.TrimSpace(l.Text)
		if i := colon(t); i >= 0 {
			rt.Attrs[strings.TrimSpace(t[:i])] = strings.TrimSpace(t[i+1:])
		} else if strings.HasPrefix(t, "via ") || strings.HasPrefix(t, "dev ") {
			rt.Attrs["next-hop"] = t
		}
	}
	return nil
}

// Flush returns the route still being read.
func (p *RouteParser) Flush() *Route {
	r := p.cur
	p.cur = nil
	return r
}

// ParseRoutes reads show route ... all: route lines (1007) and attribute lines (1008).
func ParseRoutes(r Reply) []Route {
	var out []Route
	var p RouteParser
	for _, l := range r {
		if d := p.Feed(l); d != nil {
			out = append(out, *d)
		}
	}
	if d := p.Flush(); d != nil {
		out = append(out, *d)
	}
	return out
}

// Notification names a BGP NOTIFICATION's code and subcode (RFC 4271, RFC 4486, RFC 8203, RFC 9234).
func Notification(code, sub int) (string, string) {
	codes := map[int]string{1: "Message Header Error", 2: "OPEN Message Error", 3: "UPDATE Message Error", 4: "Hold Timer Expired",
		5: "Finite State Machine Error", 6: "Cease", 7: "ROUTE-REFRESH Message Error", 8: "Send Hold Timer Expired"}
	subs := map[int]map[int]string{
		1: {1: "Connection Not Synchronized", 2: "Bad Message Length", 3: "Bad Message Type"},
		2: {1: "Unsupported Version Number", 2: "Bad Peer AS", 3: "Bad BGP Identifier", 4: "Unsupported Optional Parameter",
			6: "Unacceptable Hold Time", 7: "Unsupported Capability", 8: "Deprecated", 11: "Role Mismatch"},
		3: {1: "Malformed Attribute List", 2: "Unrecognized Well-known Attribute", 3: "Missing Well-known Attribute",
			4: "Attribute Flags Error", 5: "Attribute Length Error", 6: "Invalid ORIGIN Attribute", 8: "Invalid NEXT_HOP Attribute",
			9: "Optional Attribute Error", 10: "Invalid Network Field", 11: "Malformed AS_PATH"},
		5: {1: "Receive Unexpected Message in OpenSent State", 2: "Receive Unexpected Message in OpenConfirm State", 3: "Receive Unexpected Message in Established State"},
		6: {1: "Maximum Number of Prefixes Reached", 2: "Administrative Shutdown", 3: "Peer De-configured", 4: "Administrative Reset",
			5: "Connection Rejected", 6: "Other Configuration Change", 7: "Connection Collision Resolution", 8: "Out of Resources", 9: "Hard Reset", 10: "BFD Down"},
		7: {1: "Invalid Message Length"},
	}
	c, ok := codes[code]
	if !ok {
		c = "code " + strconv.Itoa(code)
	}
	s := ""
	if sub != 0 {
		if n, ok := subs[code][sub]; ok {
			s = n
		} else {
			s = "subcode " + strconv.Itoa(sub)
		}
	}
	return c, s
}
