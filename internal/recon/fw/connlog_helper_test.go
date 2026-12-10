package fw

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/compile/nft"
)

// testLog is a connection log on a clock the test moves.
func testLog(t *testing.T, now *time.Time) *ConnLog {
	meta := map[string]nft.Meta{"rX": {Kind: "rule", Name: "r", From: "A", To: "B", Verdict: "accepted"}}
	c := &ConnLog{o: Options{Now: func() time.Time { return *now }}, logMeta: meta, dir: t.TempDir(), quota: 1 << 30}
	t.Cleanup(c.Shutdown)
	return c
}

// The core's side of the Rust helper (A-765): a tick's lines reach the file as they are and the
// history as records, counters keep their Go types, and the join table and ports-changed come
// through. The controls: a frame of impossible length stops the reader, and a record the helper
// never sent isn't in the history.
func TestHelperFramesReachTheHistory(t *testing.T) {
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	c := testLog(t, &now)
	c.UseHelper("/nonexistent", "", "")
	c.helper.setState("starting", 4242) // its first stats say it's running
	lines := `{"sequence":41,"time":"2026-11-11T12:00:00Z","event":"connection-start","rule":"lan-web","nat":"none","src":"192.0.2.10:40001","dst":"198.51.100.20:443","connection-id":"101"}` + "\n" +
		`{"sequence":42,"time":"2026-11-11T12:00:01Z","event":"connection-start","rule":"lan-dns","nat":"source","src":"[2001:db8:a::10]:5353","dst":"[2001:db8:1001::53]:53","translated-src":"[2001:db8:b::1]:61000","connection-id":"102"}` + "\n"
	var in []byte
	in = appendFrame(in, 'R', []byte(lines))
	stats := binary.LittleEndian.AppendUint32(nil, 3)
	for _, kv := range []struct {
		k string
		v uint64
	}{{"records", 42}, {"held", 5}, {"listening", 1}} {
		stats = binary.LittleEndian.AppendUint64(putStr(stats, kv.k), kv.v)
	}
	stats = binary.LittleEndian.AppendUint32(stats, 1)
	stats = binary.LittleEndian.AppendUint64(putStr(stats, "01NATSRC"), 7)
	in = appendFrame(in, 'S', stats)
	var warned []string
	err := c.helper.serve(bytes.NewReader(in), func(s string) { warned = append(warned, s) })
	if err == nil || len(warned) != 0 {
		t.Fatalf("the reader ends with its input: %v %v", err, warned)
	}

	got := c.Records(Filter{})
	if len(got) != 2 || got[0].Sequence != 41 || got[1].NewSrc != "[2001:db8:b::1]:61000" || got[1].Rule != "lan-dns" {
		t.Fatalf("history %+v", got)
	}
	if r := c.Records(Filter{Since: 41}); len(r) != 1 || r[0].ConnectionID != "102" {
		t.Errorf("since 41: %+v", r)
	}
	if r := c.Records(Filter{Src: "2001:db8:a::10"}); len(r) != 1 {
		t.Errorf("by an IPv6 source: %+v", r)
	}
	if r := c.Records(Filter{Rule: "lan-ntp"}); len(r) != 0 {
		t.Errorf("the control: a rule the helper never sent has %d records", len(r))
	}
	s := c.Stats()
	if s["records"] != uint64(42) || s["held"] != 5 || s["listening"] != true || s["engine"] != "rust" || s["helper-state"] != "running" {
		t.Errorf("stats %v", s)
	}
	if c.PortsChanged("01NATSRC") != 7 || c.PortsChanged("other") != 0 {
		t.Errorf("ports-changed %d", c.PortsChanged("01NATSRC"))
	}
	c.mu.Lock()
	seq := c.seq
	c.mu.Unlock()
	if seq != 42 {
		t.Errorf("the core's sequence is %d, so a restarted helper would number again from there", seq)
	}
	c.mu.Lock()
	if c.file != nil {
		c.file.Sync()
	}
	c.mu.Unlock()
	disk, err := os.ReadFile(filepath.Join(c.dir, "connection.jsonl"))
	if err != nil || string(disk) != lines {
		t.Errorf("the file has %q, %v", disk, err)
	}

	// Joins, and a frame of impossible length
	j := binary.LittleEndian.AppendUint32(nil, 1)
	j = binary.LittleEndian.AppendUint32(j, 101)
	for _, s := range []string{"lan-web", "masq-wan", "", "eth1", "eth2"} {
		j = putStr(j, s)
	}
	m, ok := decodeJoins(j)
	if r, found := m.Joined(101); !ok || !found || r.Rule != "lan-web" || r.SrcNATRule != "masq-wan" || r.DstNATRule != "" || r.InInterface != "eth1" || r.OutInterface != "eth2" {
		t.Errorf("joins %v %v", m, ok)
	}
	if _, ok := decodeJoins(j[:len(j)-1]); ok {
		t.Error("a join table cut short was read")
	}
	bad := binary.LittleEndian.AppendUint32(nil, 1<<30)
	if err := c.helper.serve(bytes.NewReader(bad), func(string) {}); err == nil || err.Error() != "a frame of impossible length from the helper" {
		t.Errorf("an impossible frame: %v", err)
	}
}

// The meta frame lists every prefix with all it means, in prefix order, and reads back as it was.
func TestHelperMetaFrame(t *testing.T) {
	m := map[string]nft.Meta{"b": {Kind: "rule", Name: "x", Both: true}, "a": {Kind: "mangle", Mark: "voice", MarkKind: "conn-mark"}}
	b := encodeMeta(m)
	if got := decodeMetaFrame(b); len(got) != 2 || got["a"] != m["a"] || got["b"] != m["b"] {
		t.Fatalf("%+v", got)
	}
	if bytes.Index(b, []byte("a")) > bytes.Index(b, []byte("b")) {
		t.Error("not in prefix order")
	}
}

// A-757: the core configures the log group to copy a packet's first nflogHeaderNeeds bytes, and
// flintwall-connlog reads every header a record needs from them: the network header, any IPv6
// extension headers in front, and TCP with its options, where the MSS a clamp's record reads is. The
// longest of each family must fit: IPv4 with the most options and TCP with the most, and IPv6 with a
// hop-by-hop and a 64-byte destination options header in front of TCP with the most options. The
// control is the copy A-757 found too short, 120 bytes, which leaves IPv6's TCP header behind.
// (The helper's own parsing of what's copied is nl.rs's packets_read_mss_behind_ipv6_extension_headers.)
func TestTheLogGroupCopiesEveryHeader(t *testing.T) {
	const (
		ipv4Max  = 60     // a 15-word header
		ipv6     = 40     // fixed
		ipv6Ext  = 8 + 64 // hop-by-hop, then destination options of 8 units
		tcpMax   = 60     // a 15-word header: MSS, SACK permitted, timestamps, window scale and more
		tooShort = 120
	)
	for name, need := range map[string]int{"IPv4": ipv4Max + tcpMax, "IPv6": ipv6 + tcpMax, "IPv6 behind extension headers": ipv6 + ipv6Ext + tcpMax} {
		if need > nflogHeaderNeeds {
			t.Errorf("%s: %d bytes of headers, and the group copies %d", name, need, nflogHeaderNeeds)
		}
	}
	if ipv6+ipv6Ext+tcpMax <= tooShort {
		t.Error("the control: a 120-byte copy would hold the longest IPv6 headers, so this proves nothing")
	}
}

// A-803: a denied attempt the helper holds while it counts the attempt's retransmits is in the
// history from its first 'H' line, its count moves on with each, and its line for the file, under the
// same number, replaces it, so it's one record. Both families. The controls: before its 'H' it isn't
// there, the file has nothing until the 'R' line, and what a stopped helper held goes with it.
func TestHeldDeniedAttemptsAreInTheHistory(t *testing.T) {
	for _, fam := range []struct{ name, src, dst string }{
		{"ipv4", "192.0.2.10:40001", "198.51.100.20:25"},
		{"ipv6", "[2001:db8:a::10]:40001", "[2001:db8:1001::20]:25"},
	} {
		t.Run(fam.name, func(t *testing.T) {
			now := time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC)
			c := testLog(t, &now)
			c.UseHelper("/nonexistent", "", "")
			line := func(seq, count int) string {
				return fmt.Sprintf(`{"sequence":%d,"time":"2026-11-12T12:00:00Z","event":"connection-denied","rule":"deny-smtp","nat":"none","count":%d,"protocol":"tcp","src":%q,"dst":%q,"verdict":"dropped","connection-id":"7"}`, seq, count, fam.src, fam.dst) + "\n"
			}
			start := `{"sequence":8,"time":"2026-11-12T12:00:00Z","event":"connection-start","rule":"r","nat":"none","src":"192.0.2.10:40002","dst":"198.51.100.20:443","connection-id":"8"}` + "\n"
			serve := func(typ byte, body string) {
				t.Helper()
				if err := c.helper.serve(bytes.NewReader(appendFrame(nil, typ, []byte(body))), func(string) {}); err != io.EOF {
					t.Fatalf("serve: %v", err)
				}
			}
			denied := func() []Record { return c.Records(Filter{Rule: "deny-smtp", Dst: fam.dst}) }
			serve('R', start)
			if r := denied(); len(r) != 0 {
				t.Fatalf("the control: a record before the helper said it: %+v", r)
			}
			serve('H', line(7, 1))
			if r := denied(); len(r) != 1 || r[0].Count != 1 || r[0].Src != fam.src || r[0].Sequence != 7 {
				t.Fatalf("held at once: %+v", r)
			}
			if all := c.Records(Filter{}); len(all) != 2 || all[0].Sequence != 7 || all[1].Sequence != 8 {
				t.Errorf("the history isn't in the order it was numbered: %+v", all)
			}
			serve('H', line(7, 3))
			if r := denied(); len(r) != 1 || r[0].Count != 3 {
				t.Fatalf("counted again: %+v", r)
			}
			c.mu.Lock()
			c.file.Sync()
			c.mu.Unlock()
			disk, _ := os.ReadFile(filepath.Join(c.dir, "connection.jsonl"))
			if string(disk) != start {
				t.Errorf("the file has a held attempt: %q", disk)
			}
			serve('R', line(7, 4))
			if r := denied(); len(r) != 1 || r[0].Count != 4 {
				t.Fatalf("its line for the file: %+v", r)
			}
			c.mu.Lock()
			held := len(c.held)
			c.mu.Unlock()
			if held != 0 {
				t.Errorf("%d held after the line came", held)
			}
			serve('H', line(9, 1))
			c.helper.stopped("signal: killed", false, false)
			if r := c.Records(Filter{Rule: "deny-smtp"}); len(r) != 1 || r[0].Sequence != 7 {
				t.Errorf("what a stopped helper held is still in the history: %+v", r)
			}
		})
	}
}

// fakeJoins answers the core's 'J' frames with its table, as a running helper does.
type fakeJoins struct {
	h     *connHelper
	table map[uint32][5]string
	asked int
}

func (f *fakeJoins) Read([]byte) (int, error) { return 0, io.EOF }
func (f *fakeJoins) Close() error             { return nil }
func (f *fakeJoins) Write(b []byte) (int, error) {
	if len(b) >= 5 && b[4] == 'J' {
		f.asked++
		out := binary.LittleEndian.AppendUint32(nil, uint32(len(f.table)))
		for id, r := range f.table {
			out = binary.LittleEndian.AppendUint32(out, id)
			for _, s := range r {
				out = putStr(out, s)
			}
		}
		f.h.frame('j', out, func(string) {})
	}
	return len(b), nil
}

// A-803: the live table's join is asked for again once a record has come since the last answer, as
// that record's connection may not have been in it; TestLiveTableAgreesWithHistory's second family
// found an answer from before its record. The control: with no record since, the answer is kept, so
// a view's rows ask once, and the helper is asked no more often.
func TestTheJoinTableIsNoOlderThanTheHistory(t *testing.T) {
	now := time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC)
	c := testLog(t, &now)
	c.UseHelper("/nonexistent", "", "")
	f := &fakeJoins{h: c.helper, table: map[uint32][5]string{101: {"r", "", "", "lan0", "wan0"}}}
	c.helper.conn = f
	if _, ok := c.Joins().Joined(101); !ok || f.asked != 1 {
		t.Fatalf("the first answer: asked %d", f.asked)
	}
	f.table[102] = [5]string{"r", "", "", "lan0", "wan0"}
	if _, ok := c.Joins().Joined(102); ok || f.asked != 1 {
		t.Errorf("the control: with no record since, the helper was asked again (%d)", f.asked)
	}
	c.helperLines([]byte(`{"sequence":5,"time":"2026-11-12T12:00:00Z","event":"connection-start","rule":"r","nat":"none","src":"[2001:db8:a::10]:40001","dst":"[2001:db8:b::20]:6001","connection-id":"102"}` + "\n"))
	if r, ok := c.Joins().Joined(102); !ok || r.Rule != "r" || f.asked != 2 {
		t.Errorf("a record's connection isn't in the join table read after it: %+v %v, asked %d", r, ok, f.asked)
	}
	c.helper.stopped("signal: killed", false, false)
	c.helper.conn = nil
	if j := c.Joins(); j.Len() != 0 {
		t.Errorf("a stopped helper's table outlived it: %v", j)
	}
}

// joinFixture is n connections over a few rule and interface names, half IPv4 and half IPv6 by
// connection id, and the frame the helper would send for them.
func joinFixture(n int) (map[uint32][5]string, []byte) {
	rules := []string{"lan-web", "lan-dns", "deny-smtp", "allow-ssh", "wan-in"}
	nats := []string{"", "masq-wan", "dnat-web"}
	ifs := []string{"lan0", "wan0", "dmz0", "wg0"}
	src := map[uint32][5]string{}
	out := binary.LittleEndian.AppendUint32(nil, uint32(n))
	for i := range n {
		id := uint32(1000 + i)
		row := [5]string{rules[i%len(rules)], nats[i%len(nats)], nats[(i/3)%len(nats)], ifs[i%len(ifs)], ifs[(i/2)%len(ifs)]}
		src[id] = row
		out = binary.LittleEndian.AppendUint32(out, id)
		for _, s := range row {
			out = putStr(out, s)
		}
	}
	return src, out
}

// A-867: the join table holds ids into a shared name list. The control for the saving is correctness:
// every connection reads back the rule, NAT rules and interfaces the helper sent, for IPv4 and IPv6
// flows alike, and an id the table doesn't have is still unknown.
func TestJoinTableRowsReadBackAsSent(t *testing.T) {
	src, frame := joinFixture(600)
	m, ok := decodeJoins(frame)
	if !ok || m.Len() != len(src) {
		t.Fatalf("decoded %d of %d, %v", m.Len(), len(src), ok)
	}
	for id, want := range src {
		r, found := m.Joined(id)
		got := [5]string{r.Rule, r.SrcNATRule, r.DstNATRule, r.InInterface, r.OutInterface}
		if !found || got != want {
			t.Fatalf("connection %d (%s flow): %v %v, sent %v", id, map[bool]string{true: "IPv4", false: "IPv6"}[id%2 == 0], got, found, want)
		}
	}
	if _, found := m.Joined(5); found {
		t.Error("the control: a connection not in the table was found")
	}
	if len(m.names) > 1+5+2+4 {
		t.Errorf("%d names held for 11 distinct: repeated names aren't shared", len(m.names))
	}
}

// A-867: the log's lines are the helper's own, written and read back as they came, whatever the join
// table holds: an IPv4 and an IPv6 flow, through the same path, before and after a join was asked for.
func TestConnectionLogLinesUnchangedByJoinTable(t *testing.T) {
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	c := testLog(t, &now)
	c.UseHelper("/nonexistent", "", "")
	f := &fakeJoins{h: c.helper, table: map[uint32][5]string{7: {"r", "", "", "lan0", "wan0"}, 8: {"r", "", "", "lan0", "wan0"}}}
	c.helper.conn = f
	lines := `{"sequence":1,"time":"2026-11-14T12:00:00Z","event":"connection-start","rule":"r","nat":"none","src":"192.0.2.10:40001","dst":"198.51.100.20:443","connection-id":"7"}` + "\n" +
		`{"sequence":2,"time":"2026-11-14T12:00:00Z","event":"connection-start","rule":"r","nat":"none","src":"[2001:db8:a::10]:40001","dst":"[2001:db8:b::20]:443","connection-id":"8"}` + "\n"
	c.helperLines([]byte(lines))
	before := c.Records(Filter{})
	c.Joins().Joined(7)
	after := c.Records(Filter{})
	if len(before) != 2 || before[0].Src != "192.0.2.10:40001" || before[1].Src != "[2001:db8:a::10]:40001" {
		t.Fatalf("records: %+v", before)
	}
	for i := range before {
		if fmt.Sprintf("%+v", before[i]) != fmt.Sprintf("%+v", after[i]) {
			t.Errorf("record %d changed: %+v then %+v", i, before[i], after[i])
		}
	}
}

// A-867: the table is released a second after it was made, not held until the next question, and an
// answer nobody asked for isn't kept. The controls: inside the second the table is kept and not asked
// for again, and a question after the release is asked again and answered.
func TestJoinTableIsReleasedAfterUse(t *testing.T) {
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	c := testLog(t, &now)
	c.UseHelper("/nonexistent", "", "")
	f := &fakeJoins{h: c.helper, table: map[uint32][5]string{101: {"r", "", "", "lan0", "wan0"}}}
	c.helper.conn = f
	held := func() bool { c.helper.mu.Lock(); defer c.helper.mu.Unlock(); return c.helper.joins != nil }
	if _, ok := c.Joins().Joined(101); !ok || !held() {
		t.Fatal("the control: the table isn't kept inside the second")
	}
	if f.asked != 1 {
		t.Fatalf("asked %d", f.asked)
	}
	deadline := time.Now().Add(joinKeep + 3*time.Second)
	for held() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if held() {
		t.Fatal("the join table is still held well after its second")
	}
	if _, ok := c.Joins().Joined(101); !ok || f.asked != 2 {
		t.Errorf("a question after the release: asked %d", f.asked)
	}
	// An answer with no question out isn't decoded or kept.
	_, frame := joinFixture(10)
	c.helper.frame('j', frame, func(string) {})
	select {
	case <-c.helper.joinCh:
		t.Error("an unasked answer was kept")
	default:
	}
}

// A-867: heap held by a join table of 80,000 connections, before (five strings a row, as
// decodeJoinsStrings below builds it) and after (five ids a row over a shared name list). Method: build
// the table from the same frame, drop every other reference, runtime.GC twice, read HeapAlloc against
// a baseline taken the same way; the table is kept alive with runtime.KeepAlive across the read. Run with
// -v to see the numbers. The test fails if the new form isn't under half the old.
func TestJoinTableHeap(t *testing.T) {
	const n = 80000
	_, frame := joinFixture(n)
	heap := func() int64 {
		for range 3 {
			runtime.GC()
		}
		debug.FreeOSMemory()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	measure := func(build func() any) int64 {
		base := heap()
		keep := build()
		used := heap() - base
		runtime.KeepAlive(keep)
		return used
	}
	newBytes := measure(func() any { m, _ := decodeJoins(frame); return m })
	oldBytes := measure(func() any { m, _ := decodeJoinsStrings(frame); return m })
	t.Logf("80,000 connections: %.1f MB with strings per row, %.1f MB with ids", float64(oldBytes)/1e6, float64(newBytes)/1e6)
	if newBytes*2 > oldBytes {
		t.Errorf("ids per row (%d bytes) aren't under half of strings per row (%d bytes)", newBytes, oldBytes)
	}
}

// decodeJoinsStrings is the table as it was before A-867, for the heap comparison only.
func decodeJoinsStrings(b []byte) (map[uint32][5]string, bool) {
	r := &frameReader{b}
	n, ok := r.u32()
	if !ok {
		return nil, false
	}
	m := make(map[uint32][5]string, n)
	for range n {
		id, _ := r.u32()
		var f [5]string
		for i := range f {
			f[i], _ = r.str()
		}
		m[id] = f
	}
	return m, true
}

// A helper that is alive and not reading must not hold the core. send gives a frame a
// time to be taken, and past it closes the connection (which ends the helper, to be started again)
// and says it was not sent. The control: a helper that reads gets the frame, whatever its size.
func TestAHelperThatStopsReadingCannotHoldASend(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	c := testLog(t, &now)
	c.UseHelper("/nonexistent", "", "")
	h := c.helper
	old := helperWriteTimeout
	helperWriteTimeout = 200 * time.Millisecond
	defer func() { helperWriteTimeout = old }()

	// The control: the other end reads
	a, b := net.Pipe()
	got := make(chan int, 1)
	go func() { n, _ := io.Copy(io.Discard, b); got <- int(n) }()
	h.conn = a
	body := make([]byte, 1<<20)
	if !h.send('J', body) {
		t.Fatal("control: a helper that reads was not sent to")
	}
	h.conn.Close()
	if n := <-got; n < len(body) {
		t.Fatalf("control: %d bytes arrived", n)
	}

	// The other end is alive and reads nothing
	a, b = net.Pipe()
	defer b.Close()
	h.conn = a
	done := make(chan bool, 1)
	go func() { done <- h.send('J', body) }()
	select {
	case ok := <-done:
		if ok {
			t.Error("a frame nobody took was said to be sent")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("send waited on a helper that does not read")
	}
	if h.conn != nil {
		t.Error("the connection was kept after a send timed out")
	}
}

// No stats frame in helperStatsTimeout is a stopped helper: it is ended, and the reason is
// kept to be said with the exit. The control: stats frames coming (each resets the clock) are not ended,
// over a time longer than the limit; and a helper still starting is given the longer start time.
func TestAHelperThatSendsNoStatsIsEnded(t *testing.T) {
	oldS, oldT := helperStatsTimeout, helperStartTimeout
	helperStatsTimeout, helperStartTimeout = 300*time.Millisecond, 3*time.Second
	defer func() { helperStatsTimeout, helperStartTimeout = oldS, oldT }()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	c := testLog(t, &now)
	c.UseHelper("/nonexistent", "", "")
	run := func(state string, feed bool, wait time.Duration) (killed bool, why string) {
		h := c.helper
		h.setState(state, 1)
		stop := make(chan struct{})
		var mu sync.Mutex
		done := make(chan struct{})
		go func() {
			h.watch(stop, func() { mu.Lock(); killed = true; mu.Unlock() }, time.Now)
			close(done)
		}()
		end := time.Now().Add(wait)
		for time.Now().Before(end) {
			if feed {
				h.frame('S', statsFrameForTest(), func(string) {})
			}
			time.Sleep(20 * time.Millisecond)
		}
		close(stop)
		<-done
		mu.Lock()
		defer mu.Unlock()
		h.mu.Lock()
		defer h.mu.Unlock()
		why = h.killedFor
		h.killedFor = ""
		return killed, why
	}
	if k, why := run("running", true, time.Second); k || why != "" {
		t.Errorf("control: a helper sending stats was ended: %v %q", k, why)
	}
	k, why := run("running", false, time.Second)
	if !k || !strings.Contains(why, "no stats frame") {
		t.Errorf("a silent helper was not ended: %v %q", k, why)
	}
	if k, _ := run("starting", false, time.Second); k {
		t.Error("control: a helper still starting was ended before the start time")
	}
	if got := exitWords(4, ""); !strings.Contains(got, "could not confine itself") {
		t.Errorf("exit 4 says %q", got)
	}
	if got := exitWords(3, ""); got != "exit status 3" {
		t.Errorf("exit 3 says %q", got)
	}
}

// The IP database's frame is read and sent by a goroutine: a helper that does not read it holds that
// goroutine (to the write deadline) and not the loop that calls tick. The control: the other end
// reading gets the frame, and a tick while one is on its way sends no second.
func TestTheDatabaseFrameIsSentOffTheLoop(t *testing.T) {
	old := helperWriteTimeout
	helperWriteTimeout = 2 * time.Second
	defer func() { helperWriteTimeout = old }()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	c := testLog(t, &now)
	c.UseHelper("/nonexistent", "", "")
	h := c.helper
	dir := t.TempDir()
	cty := filepath.Join(dir, "country.mmdb")
	if err := os.WriteFile(cty, make([]byte, 4<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	gen := uint64(1)
	c.geoSrc = func() (string, string, string, uint64) { return cty, "", "", gen }
	// The control: the other end reads
	a, b := net.Pipe()
	got := make(chan int, 1)
	go func() { n, _ := io.Copy(io.Discard, b); got <- int(n) }()
	h.conn = a
	h.tick()
	time.Sleep(300 * time.Millisecond)
	h.conn.Close()
	if n := <-got; n < 4<<20 {
		t.Fatalf("control: %d bytes arrived", n)
	}
	for h.geoBusy.Load() {
		time.Sleep(10 * time.Millisecond)
	}
	// The other end is alive and reads nothing
	gen++
	a, b = net.Pipe()
	defer b.Close()
	h.conn = a
	t0 := time.Now()
	h.tick()
	if d := time.Since(t0); d > 500*time.Millisecond {
		t.Fatalf("tick waited %s for a helper that does not read", d)
	}
	if !h.geoBusy.Load() {
		t.Error("the frame is not on its way")
	}
	gen++
	t0 = time.Now()
	h.tick() // one is on its way: nothing is started, and nothing waits
	if d := time.Since(t0); d > 500*time.Millisecond {
		t.Fatalf("a second tick waited %s", d)
	}
	for h.geoBusy.Load() {
		time.Sleep(20 * time.Millisecond)
	}
	if h.conn != nil {
		t.Error("the connection was kept after a send timed out")
	}
}

// An empty stats frame: no counters, no ports.
func statsFrameForTest() []byte { return make([]byte, 8) }
