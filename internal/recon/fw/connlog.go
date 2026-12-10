package fw

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/clockguard"
	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/store"
)

// Record is one connection on the record: what allowed it, what NAT did, and what mangle did,
// joined on the kernel's connection id (D-54, D-70). Its JSON names are /firewall/connection-log's.
// flintwall-connlog makes them (A-765, A-802); the core reads them back from its lines.
type Record struct {
	Sequence     uint64   `json:"sequence"`
	Time         string   `json:"time"`
	Event        string   `json:"event"`
	FromZone     string   `json:"from-zone,omitempty"`
	ToZone       string   `json:"to-zone,omitempty"`
	Rule         string   `json:"rule,omitempty"`
	RuleID       string   `json:"rule-id,omitempty"`
	SrcNATRule   string   `json:"src-nat-rule,omitempty"`
	DstNATRule   string   `json:"dst-nat-rule,omitempty"`
	NAT          string   `json:"nat"`
	Mangle       []string `json:"mangle,omitempty"`
	MSS          uint16   `json:"mss,omitempty"`
	MSSBefore    uint16   `json:"mss-before,omitempty"`
	ReplyMSS     uint16   `json:"reply-mss,omitempty"`
	ReplyMSSWas  uint16   `json:"reply-mss-before,omitempty"`
	MSSClamped   bool     `json:"mss-clamped,omitempty"`
	DSCPSet      *uint8   `json:"dscp-set,omitempty"`
	TTLSet       *uint8   `json:"ttl-set,omitempty"`
	MarksSet     []string `json:"marks-set,omitempty"`
	Count        int      `json:"count,omitempty"`
	Protocol     string   `json:"protocol,omitempty"`
	InInterface  string   `json:"in-interface,omitempty"`
	OutInterface string   `json:"out-interface,omitempty"`
	Src          string   `json:"src,omitempty"`
	Dst          string   `json:"dst,omitempty"`
	NewSrc       string   `json:"translated-src,omitempty"`
	NewDst       string   `json:"translated-dst,omitempty"`
	SrcCountry   string   `json:"src-country,omitempty"`
	SrcAS        string   `json:"src-as,omitempty"`
	SrcOrg       string   `json:"src-org,omitempty"`
	DstCountry   string   `json:"dst-country,omitempty"`
	DstAS        string   `json:"dst-as,omitempty"`
	DstOrg       string   `json:"dst-org,omitempty"`
	Verdict      string   `json:"verdict,omitempty"`
	ConnectionID string   `json:"connection-id,omitempty"`
	Commit       int      `json:"commit,omitempty"`
	Ended        string   `json:"ended,omitempty"`
	Duration     int64    `json:"duration,omitempty"`
	OrigBytes    uint64   `json:"orig-bytes,omitempty"`
	OrigPackets  uint64   `json:"orig-packets,omitempty"`
	ReplyBytes   uint64   `json:"reply-bytes,omitempty"`
	ReplyPackets uint64   `json:"reply-packets,omitempty"`
}

// protoWord names a protocol, for a record.
func protoWord(p uint8) string {
	switch p {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 33:
		return "dccp"
	case 47:
		return "gre"
	case 50:
		return "esp"
	case 58:
		return "ipv6-icmp"
	case 132:
		return "sctp"
	case 136:
		return "udplite"
	}
	return strconv.Itoa(int(p))
}

// tuple is one direction of a connection.
type tuple struct {
	src, dst netip.Addr
	proto    uint8
	sp, dp   uint16
}

// ConnLog is the core's side of the connection log: the settings it hands flintwall-connlog, the
// file and history it keeps from the helper's lines, and the actions that read them. The helper
// reads the sockets, joins each connection and makes its record (A-765); there is no other engine
// (A-802).
type ConnLog struct {
	o   Options
	dir string

	mu      sync.Mutex
	logMeta map[string]nft.Meta
	// heldRefused counts the denied attempts the helper named past maxHeld, not kept.
	heldRefused uint64
	// ring is the history loaded from disk at start; lines is what the helper has sent since, kept as
	// lines and read as records only when asked for.
	ring  []*Record
	lines [][]byte
	// held is the denied attempts the helper holds while it counts their retransmits (D-72), by
	// sequence number, each line as it last said it: in the history from the first attempt, though
	// its line reaches the file only when its time is up, and then replaces this one (A-803).
	held map[uint64][]byte
	seq  uint64
	file *os.File
	// ends is where each of a write's lines ends in it, so a short write counts whole records lost.
	ends       []int
	written    int64
	commit     int
	writeFails uint64
	writeErr   string
	lostLines  uint64 // the firewall's own log lines, lost to a reader falling behind
	fileStart  time.Time
	retention  time.Duration
	quota      int64
	logLines   []LogLine
	logSeq     uint64
	// helper is flintwall-connlog (A-765). off is connection-log=off: no line logs to the group, so
	// the helper isn't run (A-768). moved says off changed.
	helper *connHelper
	off    bool
	moved  chan struct{}
	// geoSrc says which database files the helper is sent.
	geoSrc func() (country, asn, matchOn string, gen uint64)
	// follow is the History's live tail's followers (historyfollow.go).
	follow recFollowers
}

// LogLine is one of the firewall's own log lines, until /log arrives.
type LogLine struct {
	Sequence uint64 `json:"sequence"`
	Time     string `json:"time"`
	Prefix   string `json:"prefix"`
	In       string `json:"in-interface,omitempty"`
	Out      string `json:"out-interface,omitempty"`
	Src      string `json:"src,omitempty"`
	Dst      string `json:"dst,omitempty"`
	Protocol string `json:"protocol,omitempty"`
}

const (
	ringSize    = 50000
	logRingSize = 10000
)

func newConnLog(o Options, dir *store.Dir) *ConnLog {
	c := &ConnLog{o: o, dir: filepath.Join(dir.Path(), "connlog"), logMeta: map[string]nft.Meta{}, retention: 7 * 24 * time.Hour, quota: 512 << 20}
	c.loadHistory()
	return c
}

// SetLog is called with each compiled table: what its log prefixes mean, as of now.
func (c *ConnLog) SetLog(m map[string]nft.Meta) {
	c.mu.Lock()
	c.logMeta = m
	c.mu.Unlock()
	// Sent outside the lock: the helper's lines come back under it. Commits come one at a time.
	if c.helper != nil {
		c.helper.send('M', encodeMeta(m))
	}
}

// SetLimits passes on the settings, and which configuration records are written under.
func (c *ConnLog) SetLimits(retention time.Duration, quota int64, commit int) {
	c.mu.Lock()
	changed, seq := c.commit != commit, c.seq
	c.retention, c.quota, c.commit = retention, quota, commit
	c.mu.Unlock()
	if c.helper != nil && changed {
		c.helper.send('C', encodeCommit(commit, seq))
	}
}

func (c *ConnLog) loadHistory() {
	files, _ := filepath.Glob(filepath.Join(c.dir, "connection*.jsonl"))
	sort.Strings(files)
	for _, name := range files {
		f, err := os.Open(name)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<16), 1<<20)
		for sc.Scan() {
			r := &Record{}
			if json.Unmarshal(sc.Bytes(), r) == nil {
				if r.Sequence > c.seq {
					c.seq = r.Sequence
				}
				c.ring = append(c.ring, r)
				if len(c.ring) > ringSize {
					c.ring = c.ring[1:]
				}
			}
		}
		f.Close()
	}
	slices.SortStableFunc(c.ring, func(a, b *Record) int {
		switch {
		case a.Sequence < b.Sequence:
			return -1
		case a.Sequence > b.Sequence:
			return 1
		}
		return 0
	})
}

// addLogLine keeps an operator-facing log line.
func (c *ConnLog) addLogLine(l LogLine) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.logSeq++
	l.Sequence = c.logSeq
	l.Time = c.o.Now().UTC().Format(time.RFC3339Nano)
	c.logLines = append(c.logLines, l)
	if len(c.logLines) > logRingSize {
		c.logLines = c.logLines[len(c.logLines)-logRingSize:]
	}
}

// RecentLog reads those lines.
func (c *ConnLog) RecentLog(since uint64, limit int) []LogLine {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []LogLine
	for _, l := range c.logLines {
		if l.Sequence > since {
			out = append(out, l)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

// PortsChanged is a NAT row's ports-changed, as the running helper counts it.
func (c *ConnLog) PortsChanged(id string) uint64 {
	h := c.helper
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ports[id]
}

// Tick passes on what the helper needs to hear about. It's called about ten times a second; the
// helper ticks itself, and sends its lines.
func (c *ConnLog) Tick() {
	if c.helper != nil {
		c.helper.tick()
	}
}

// openLocked opens the file if it isn't. A failure loses the n records waiting, and is counted.
func (c *ConnLog) openLocked(n int) bool {
	if c.file != nil {
		return true
	}
	failed := func(err error) bool {
		c.writeFails += uint64(n)
		c.writeErr = err.Error()
		return false
	}
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return failed(err)
	}
	f, err := os.OpenFile(filepath.Join(c.dir, "connection.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return failed(err)
	}
	c.file = f
	c.fileStart = c.o.Now()
	if fi, err := f.Stat(); err == nil {
		c.written = fi.Size()
		if fi.Size() > 0 {
			c.fileStart = fi.ModTime()
		}
	}
	return true
}

// writeLocked writes lines, whose ends are in c.ends, and moves to the next file at half the quota.
func (c *ConnLog) writeLocked(b []byte) {
	n, werr := c.file.Write(b)
	c.written += int64(n)
	if werr != nil {
		// What's past what was written is lost: whole records, and the one cut short.
		lost := 0
		for _, e := range c.ends {
			if e > n {
				lost++
			}
		}
		c.writeFails += uint64(lost)
		c.writeErr = werr.Error()
	} else {
		c.writeErr = ""
	}
	if c.written > c.quota/2 {
		c.rotateLocked()
	}
}

// rotateLocked keeps two files, so the oldest records go first, and a file's age is the retention.
func (c *ConnLog) rotateLocked() {
	c.file.Close()
	c.file = nil
	_ = os.Rename(filepath.Join(c.dir, "connection.jsonl"), filepath.Join(c.dir, "connection.0.jsonl"))
	c.written = 0
}

// Alerts says what the log couldn't do: write its file, or run its helper, which while the log is on
// means no records are being made at all (A-802).
func (c *ConnLog) Alerts() []recon.Alert {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []recon.Alert
	if c.writeErr != "" {
		out = append(out, recon.Alert{Kind: "connection-log-write-failed", Detail: fmt.Sprintf("connection records can't be written, and %d have been lost: %s", c.writeFails, c.writeErr)})
	}
	if c.helper != nil && !c.off {
		if f := c.helper.fault(); f != "" {
			out = append(out, recon.Alert{Kind: "connection-log-helper", Detail: f})
		}
	}
	return out
}

// Shutdown asks the helper to write what it holds, and closes the file.
func (c *ConnLog) Shutdown() {
	if c.helper != nil {
		c.helper.stop()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.file != nil {
		c.file.Close()
		c.file = nil
	}
}

// Prune removes what's past the retention. The file being written moves on at half the retention,
// however quiet the box, so nothing stays on disk for much longer than was asked: a record lives for
// at most one and a half retentions, as the older file goes whole.
func (c *ConnLog) Prune() {
	g := c.o.Guard
	if g == nil {
		g = clockguard.Shared
	}
	c.mu.Lock()
	ret := c.retention
	c.mu.Unlock()
	if ret <= 0 {
		g.Forget("the connection log")
		return
	}
	now := c.o.Now()
	old := filepath.Join(c.dir, "connection.0.jsonl")
	cut := now.Add(-ret).UTC().Format(time.RFC3339Nano)
	// What this pass would cut, counted first: the older file, the file being written moving on (which
	// replaces the older one), and records past the retention. A clock that stepped forward holds all three.
	due := 0
	oldFi, oldErr := os.Stat(old)
	oldExpired := oldErr == nil && now.Sub(oldFi.ModTime()) > ret
	if oldExpired {
		due++
	}
	c.mu.Lock()
	rotate := c.file != nil && c.written > 0 && now.Sub(c.fileStart) > ret/2
	if rotate && oldErr == nil {
		due++
	}
	if slices.ContainsFunc(c.ring, func(r *Record) bool { return r.Time < cut }) || slices.ContainsFunc(c.lines, func(l []byte) bool { return lineTime(l) < cut }) {
		due++
	}
	c.mu.Unlock()
	if !g.AllowFrom("the connection log", due, 1, 1<<30) {
		return
	}
	if oldExpired {
		_ = os.Remove(old)
	}
	c.mu.Lock()
	if rotate && c.file != nil {
		c.rotateLocked()
	}
	c.mu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ring = slices.DeleteFunc(c.ring, func(r *Record) bool { return r.Time < cut })
	c.lines = slices.DeleteFunc(c.lines, func(l []byte) bool { return lineTime(l) < cut })
}

// Filter is what print takes.
type Filter struct {
	Since     uint64
	Src, Dst  string
	Rule      string
	Event     string
	From, To  string
	Limit     int
	NATOnly   string
	Connected string
}

// Records reads history, oldest first.
func (c *ConnLog) Records(f Filter) []Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Record
	ring := c.ring
	if len(c.lines) > 0 || len(c.held) > 0 {
		ring = c.helperRecords(f.Since)
	}
	for _, r := range ring {
		if r.Sequence <= f.Since {
			continue
		}
		if !endpointIs(f.Src, r.Src) || !endpointIs(f.Dst, r.Dst) {
			continue
		}
		if f.Rule != "" && r.Rule != f.Rule && r.RuleID != f.Rule {
			continue
		}
		if f.Event != "" && r.Event != f.Event {
			continue
		}
		if f.From != "" && r.FromZone != f.From {
			continue
		}
		if f.To != "" && r.ToZone != f.To {
			continue
		}
		out = append(out, *r)
	}
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[len(out)-f.Limit:]
	}
	return out
}

// endpointIs says a record's address, written with or without its port, is what a filter asks for: the
// same address, or inside a prefix, or the same address and port.
func endpointIs(want, have string) bool {
	if want == "" {
		return true
	}
	if want == have {
		return true
	}
	host := have
	if ap, err := netip.ParseAddrPort(have); err == nil {
		host = ap.Addr().String()
	}
	h, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	if a, err := netip.ParseAddr(want); err == nil {
		return a == h
	}
	if p, err := netip.ParsePrefix(want); err == nil {
		return p.Contains(h)
	}
	return false
}

// Joins is what the log knows of each live connection, from the helper's join table, by
// connection id: asked for once for a whole view of the live table, so its rows are one answer.
type Joins struct {
	names []string // by id; 0 is ""
	rows  map[uint32]joinRow
}

// Len is how many connections the table has.
func (j *Joins) Len() int {
	if j == nil {
		return 0
	}
	return len(j.rows)
}

// Joins is the helper's join table as of the last record the core has read.
func (c *ConnLog) Joins() *Joins {
	if c.helper == nil {
		return nil
	}
	return c.helper.joined()
}

// Joined says what the log knows of a live connection.
func (j *Joins) Joined(id uint32) (Record, bool) {
	if j == nil {
		return Record{}, false
	}
	r, ok := j.rows[id]
	n := j.names
	return Record{Rule: n[r.rule], SrcNATRule: n[r.snat], DstNATRule: n[r.dnat], InInterface: n[r.in], OutInterface: n[r.out]}, ok
}

// Stats is what's been written and what's been lost: the helper's counters, typed as status has
// always had them, with the core's own beside them. Until a helper has said its own, listening is
// whether one has started on the bound sockets; with none that can start it's false, as nothing is
// reading them.
func (c *ConnLog) Stats() map[string]any {
	listening := c.helper != nil && c.listening()
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]any{"records": c.seq, "listening": listening, "lost-log-lines": c.lostLines, "write-failures": c.writeFails, "engine": "rust"}
	if c.off {
		out["engine"] = "off"
	}
	h := c.helper
	if h == nil {
		return out
	}
	h.mu.Lock()
	s := h.stats
	h.mu.Unlock()
	for k, v := range s {
		switch k {
		case "held", "log-receive-buffer", "event-receive-buffer":
			out[k] = int(v)
		case "listening":
			out[k] = v != 0
		default:
			out[k] = v
		}
	}
	h.statusInto(out)
	return out
}

// natJoined is the live connections a NAT rule translated, by id.
func (c *ConnLog) natJoined(name string) []uint32 {
	if c.helper == nil {
		return nil
	}
	var ids []uint32
	t := c.helper.joined()
	if t == nil {
		return nil
	}
	for id, j := range t.rows {
		if t.names[j.snat] == name || t.names[j.dnat] == name {
			ids = append(ids, id)
		}
	}
	return ids
}
