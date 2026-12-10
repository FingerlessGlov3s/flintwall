package web_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/fwhist"
	"flintwall.org/flintwall/internal/paging"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/fw"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/web"
)

// fwStandIn is the browser tour's firewall and log (M8 step 3): the views /log, /firewall/connection and
// /firewall/connection-log, and the actions the Firewall, Log, event details and address windows use, answered
// from fixed rows of both families, as the core's own producers write them. It is a stand-in, not the firewall:
// it filters as the views' own filters do, and counts what the tour asks of it, which the tour reads back.
type fwStandIn struct {
	mu    sync.Mutex
	log   []map[string]any
	conns []map[string]any
	hist  []map[string]any
	next  uint64
	start time.Time
	// killed is what each confirmed kill ended, by its connection ids, and resets whether each asked for a reset.
	killed [][]string
	resets []bool
	// lastRead is the connections the last read of the table answered, for their rates.
	lastRead map[any]bool
	// infos is the addresses each ip-database info call asked about.
	infos [][]string
	// sims is each simulator run's source and destination, as asked (M8 step 4a).
	sims []string
	// lastTick is when tick last added a line.
	lastTick time.Time
	// backs is how long before now each seeded log line is, by id: a read dates them from the moment it is made, so a
	// tour that runs for an hour still finds the line it was written to find in the view's hour (the tour's IPv6 half
	// begins a quarter of an hour after the IPv4 half, and the oldest seeded line is 50 minutes old).
	backs map[string]time.Duration
	// followed counts the follows of the log (fwtour_push_test.go).
	followed int
	// histBacks is how long before now each record is, by its sequence, dated at each read as the log's lines are.
	histBacks map[int]time.Duration
}

func newFWStandIn() *fwStandIn {
	now := time.Now().UTC()
	s := &fwStandIn{start: now, next: 1000, backs: map[string]time.Duration{}, histBacks: map[int]time.Duration{}}
	at := func(back time.Duration) string { return now.Add(-back).Format(time.RFC3339Nano) }
	line := func(back time.Duration, sev, fields string) map[string]any {
		s.next++
		s.backs[fmt.Sprint(s.next)] = back
		f := map[string]any{"id": fmt.Sprint(s.next), "time": at(back), "topic": "firewall", "severity": sev, "message": "fw", "fields": fields, "program": "kernel", "source": "nflog"}
		if i := strings.Index(fields, "rule="); i >= 0 {
			f["object"] = strings.Fields(fields[i+5:])[0]
		}
		return f
	}
	s.log = []map[string]any{
		line(45*time.Minute, "warning", "action=drop rule=default-drop zone-pair=TRUST->INTERNET in=ether1 out=ether2 proto=tcp src=192.0.2.10 spt=51515 dst=198.51.100.20 dpt=443 len=60 ttl=63 flags=SYN ct=new"),
		line(40*time.Minute, "info", "action=accept rule=web-out zone-pair=DMZ->INTERNET in=ether1 out=ether2 proto=tcp src=192.0.2.80 spt=40022 dst=203.0.113.9 dpt=443 len=60 ttl=64 flags=SYN ct=new"),
		line(30*time.Minute, "warning", "action=reject rule=block-scan zone-pair=INTERNET->DMZ in=ether2 out=ether1 proto=tcp src=2001:db8:5::7 spt=61000 dst=2001:db8:1234:5678:9abc:def0:1234:5678 dpt=22 len=80 hlim=58 flags=SYN ct=new"),
		line(20*time.Minute, "warning", "action=drop rule=deny-iot-to-lan zone-pair=IOT->TRUST in=ether1 out=ether1 proto=udp src=192.0.2.130 spt=5353 dst=192.0.2.10 dpt=53 len=72 ttl=64 ct=new"),
		line(10*time.Minute, "warning", "action=drop rule=default-drop zone-pair=TRUST->INTERNET in=ether1 out=ether2 proto=tcp src=192.0.2.10 spt=51516 dst=198.51.100.20 dpt=443 len=60 ttl=63 flags=SYN ct=new"),
		line(9*time.Minute, "warning", "action=drop rule=default-drop zone-pair=TRUST->INTERNET in=ether1 out=ether2 proto=tcp src=192.0.2.10 spt=51517 dst=198.51.100.20 dpt=443 len=60 ttl=63 flags=SYN ct=new"),
		// A line between a zone with no colour and one with.
		line(8*time.Minute, "warning", "action=drop rule=default-drop zone-pair=GUEST->INTERNET in=vlan40 out=ether2 proto=udp src=2001:db8:40::9 spt=5000 dst=2001:db8:ffff::1 dpt=123 len=76 hlim=64 ct=new"),
		// A line of another topic, for the Log window, and one whose text a spreadsheet would run.
		{"id": "990", "time": at(5 * time.Minute), "topic": "ppp", "severity": "notice", "object": "wan0", "event": "session-down", "message": "PPP session ended: peer sent LCP terminate", "fields": "reason=\"=HYPERLINK(1)\"", "program": "pppd", "source": "syslog"},
	}
	s.backs["990"] = 5 * time.Minute
	conn := func(id int, proto, src string, sport int, dst string, dport int, from, to, rule string, extra map[string]any) map[string]any {
		r := map[string]any{"connection-id": id, "protocol": proto, "src-address": src, "src-port": sport, "dst-address": dst, "dst-port": dport,
			"reply-src-address": dst, "reply-src-port": dport, "reply-dst-address": src, "reply-dst-port": sport, "srcnat": false, "dstnat": false,
			"from-zone": from, "to-zone": to, "rule": rule, "in-interface": "ether1", "out-interface": "ether2", "timeout": 431000, "age": 30, "flags": "AR",
			"orig-bytes": 2000, "repl-bytes": 90000, "orig-packets": 20, "repl-packets": 70, "total-bytes": 92000, "orig-rate": 16000, "repl-rate": 720000, "service": "", "tcp-state": "established"}
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	s.conns = []map[string]any{
		conn(7001, "tcp", "192.0.2.10", 51600, "198.51.100.20", 443, "TRUST", "INTERNET", "web-out", map[string]any{"srcnat": true, "reply-dst-address": "203.0.113.1", "reply-dst-port": 40001, "flags": "ARs", "service": "https", "dst-country": "GB", "dst-as": "AS64500"}),
		conn(7002, "tcp", "2001:db8:5::7", 50000, "2001:db8:ffff::1", 443, "INTERNET", "DMZ", "web-from-uk", map[string]any{"dstnat": true, "reply-src-address": "2001:db8:1234:5678:9abc:def0:1234:5678", "reply-src-port": 8443, "flags": "ARd", "service": "https", "in-interface": "ether2", "out-interface": "ether1"}),
		conn(7003, "udp", "2001:db8:1::10", 40000, "2001:db8:53::53", 53, "TRUST", "INTERNET", "dns-out", map[string]any{"flags": "R", "service": "dns", "tcp-state": nil}),
		conn(7004, "tcp", "192.0.2.11", 40022, "203.0.113.9", 443, "TRUST", "INTERNET", "web-out", map[string]any{"service": "https", "dst-country": "FR"}),
		// A private address, which is never looked up.
		conn(7005, "tcp", "10.1.2.3", 40100, "203.0.113.9", 443, "TRUST", "INTERNET", "web-out", map[string]any{"service": "https"}),
	}
	if shotMode {
		// The README's picture shows no private address (the tour's fifth connection is one, for the look-up that skips it).
		s.conns = s.conns[:4]
	}
	for _, c := range s.conns {
		if c["tcp-state"] == nil {
			delete(c, "tcp-state")
		}
	}
	rec := func(seq int, back time.Duration, event, from, to, rule, nat, src, dst string, extra map[string]any) map[string]any {
		r := map[string]any{"sequence": seq, "time": at(back), "event": event, "from-zone": from, "to-zone": to, "rule": rule, "nat": nat, "protocol": "tcp",
			"in-interface": "ether1", "out-interface": "ether2", "src": src, "dst": dst, "verdict": "accepted", "commit": 1}
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	s.hist = []map[string]any{
		rec(9001, 45*time.Minute, "connection-start", "TRUST", "INTERNET", "web-out", "source", "[2001:db8:1::10]:41000", "[2001:db8:ffff::20]:443", map[string]any{"translated-src": "[2001:db8:ffff::1]:41000", "src-nat-rule": "wan-masq", "connection-id": "7010"}),
		rec(9002, 35*time.Minute, "connection-denied", "INTERNET", "self", "default-drop", "none", "203.0.113.50:6000", "198.51.100.1:22", map[string]any{"verdict": "dropped", "count": 3, "in-interface": "ether2"}),
		rec(9003, 25*time.Minute, "connection-start", "TRUST", "INTERNET", "web-out", "source", "192.0.2.10:51600", "198.51.100.20:443", map[string]any{"translated-src": "203.0.113.1:40001", "src-nat-rule": "wan-masq", "connection-id": "7001"}),
		// A port forward's start, as the core writes one: the destination as the client sent it, and where it went.
		rec(9004, 22*time.Minute, "connection-start", "INTERNET", "DMZ", "web-from-uk", "destination", "[2001:db8:5::7]:50000", "[2001:db8:ffff::1]:443", map[string]any{"translated-dst": "[2001:db8:1234:5678:9abc:def0:1234:5678]:8443", "dst-nat-rule": "web-forward", "connection-id": "7002", "in-interface": "ether2", "out-interface": "ether1"}),
		// An end record (connection-log-send=both): when, how long, and the bytes each way; no verdict.
		// The connection whose rule logs it (web-out from the DMZ, log=yes): its line at 40 minutes and this record are
		// one row of the History (A-4721).
		rec(9006, 40*time.Minute, "connection-start", "DMZ", "INTERNET", "web-out", "none", "192.0.2.80:40022", "203.0.113.9:443", map[string]any{"connection-id": "7020"}),
		rec(9005, 45*time.Minute, "connection-end", "TRUST", "INTERNET", "web-out", "source", "[2001:db8:1::10]:41000", "[2001:db8:ffff::20]:443", map[string]any{"translated-src": "[2001:db8:ffff::1]:41000", "src-nat-rule": "wan-masq", "connection-id": "7010",
			"ended": at(15 * time.Minute), "duration": 1800, "orig-bytes": 52000, "orig-packets": 400, "reply-bytes": 7340032, "reply-packets": 5200, "rule-id": "01HX0RULEWEBOUT00000000000", "verdict": nil}),
	}
	for _, r := range s.hist {
		if r["verdict"] == nil {
			delete(r, "verdict")
		}
		t, _ := time.Parse(time.RFC3339Nano, r["time"].(string))
		s.histBacks[r["sequence"].(int)] = now.Sub(t)
	}
	return s
}

func (s *fwStandIn) Name() string                                      { return "fw-tour" }
func (s *fwStandIn) DependsOn() []string                               { return nil }
func (s *fwStandIn) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (s *fwStandIn) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (s *fwStandIn) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (s *fwStandIn) Check(context.Context, []recon.Op) error           { return nil }
func (s *fwStandIn) Apply(context.Context, []recon.Op) error           { return nil }
func (s *fwStandIn) Verify(context.Context, recon.State) []recon.Drift { return nil }

func (s *fwStandIn) ViewPaths() []string {
	return []string{system.LogPath, firewall.ConnPath, firewall.LogPath}
}

// tick adds a firewall line every second the log is read after the first read, so the tour sees a live tail.
func (s *fwStandIn) tick() {
	// A line the tick added is dated when it was added, so a long tour would leave hundreds of them in an absolute range the
	// History step chooses from the clock (the fixed lines and records are dated at each read, and never age). They are for
	// the live tail: one older than ten minutes is dropped.
	kept := s.log[:0]
	for _, r := range s.log {
		if _, fixed := s.backs[fmt.Sprint(r["id"])]; !fixed {
			if t, err := time.Parse(time.RFC3339Nano, fmt.Sprint(r["time"])); err == nil && time.Since(t) > 10*time.Minute {
				continue
			}
		}
		kept = append(kept, r)
	}
	s.log = kept
	// At most one line a second, however many windows read: a longer tour (step 4a's) must not push the fixed
	// lines out of a page.
	if len(s.log) > 1000 || time.Since(s.lastTick) < time.Second {
		return
	}
	s.lastTick = time.Now()
	s.next++
	n := s.next
	s.log = append(s.log, map[string]any{"id": fmt.Sprint(n), "time": time.Now().UTC().Format(time.RFC3339Nano), "topic": "firewall", "severity": "warning", "object": "default-drop", "message": "fw", "program": "kernel", "source": "nflog",
		"fields": fmt.Sprintf("action=drop rule=default-drop zone-pair=INTERNET->self in=ether2 proto=tcp src=2001:db8:bad::%d spt=%d dst=2001:db8:ffff::1 dpt=23 len=80 hlim=60 flags=SYN ct=new", n%7, 40000+n)})
}

func endpointHost(s string) string {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().String()
	}
	return s
}

func inPrefix(want, have string) bool {
	if want == "" {
		return true
	}
	a, err := netip.ParseAddr(endpointHost(have))
	if err != nil {
		return false
	}
	if p, err := netip.ParsePrefix(want); err == nil {
		return p.Contains(a)
	}
	w, err := netip.ParseAddr(endpointHost(want))
	return err == nil && w == a && (endpointHost(want) == want || want == have)
}

func (s *fwStandIn) View(ctx context.Context, path string, q map[string]string) ([]map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	switch path {
	case system.LogPath:
		if time.Since(s.start) > 2*time.Second {
			s.tick()
		}
		// A line is replaced by a dated copy, never changed: an earlier answer may still be reading the old one. One now for
		// the read, so lines of one age keep one time, as the history's records do.
		now := time.Now().UTC()
		for i, r := range s.log {
			if b, ok := s.backs[fmt.Sprint(r["id"])]; ok {
				c := make(map[string]any, len(r))
				for k, v := range r {
					c[k] = v
				}
				c["time"] = now.Add(-b).Format(time.RFC3339Nano)
				s.log[i] = c
			}
		}
		var since, until time.Time
		if v := q["since"]; v != "" {
			since, _ = time.Parse(time.RFC3339, v)
		}
		if v := q["until"]; v != "" {
			until, _ = time.Parse(time.RFC3339, v)
		}
		topics := map[string]bool{}
		for _, x := range strings.Split(q["topic"], ",") {
			if x != "" {
				topics[x] = true
			}
		}
		for _, r := range s.log {
			t, _ := time.Parse(time.RFC3339Nano, r["time"].(string))
			if (!since.IsZero() && t.Before(since)) || (!until.IsZero() && t.After(until)) || (len(topics) > 0 && !topics[r["topic"].(string)]) {
				continue
			}
			if v := q["object"]; v != "" && r["object"] != v {
				continue
			}
			if v := q["text"]; v != "" && !strings.Contains(strings.ToLower(fmt.Sprint(r["message"], r["fields"])), strings.ToLower(v)) {
				continue
			}
			out = append(out, r)
		}
		// The real log pages itself and says whether there is more, never how many in all (no total).
		if pr := recon.PageRequestFrom(ctx); pr != nil {
			qq := pr.Query
			qq.Fields = nil
			top, err := paging.NewTop(qq, pr.Key)
			if err != nil {
				return nil, err
			}
			for _, r := range out {
				top.Add(r)
			}
			res := top.Result()
			res.Rows = paging.Fields(res.Rows, pr.Query, pr.Key)
			res.Total = nil
			pr.Result, pr.Done = res, true
			return nil, nil
		}
	case firewall.ConnPath:
		for _, r := range s.conns {
			ok := inPrefix(q["src-address"], r["src-address"].(string)) && inPrefix(q["dst-address"], r["dst-address"].(string))
			for _, k := range []string{"src-port", "dst-port", "from-zone", "to-zone", "protocol"} {
				if q[k] != "" && fmt.Sprint(r[k]) != q[k] {
					ok = false
				}
			}
			if v := q["view-key"]; v != "" && fmt.Sprint(r["connection-id"]) != v {
				ok = false
			}
			if ok {
				out = append(out, r)
			}
		}
		// Rates are measured between two reads: a row the last read did not answer has none, as the core's.
		next := map[any]bool{}
		for i, r := range out {
			next[r["connection-id"]] = true
			if !s.lastRead[r["connection-id"]] {
				c := map[string]any{}
				for k, v := range r {
					if !strings.HasSuffix(k, "-rate") {
						c[k] = v
					}
				}
				out[i] = c
			}
		}
		s.lastRead = next
	case firewall.LogPath:
		if q["newest"] != "" {
			return s.historyRecords(q), nil
		}
		var since int
		fmt.Sscan(q["since"], &since)
		for _, r := range s.hist {
			if r["sequence"].(int) <= since || !inPrefix(q["src"], r["src"].(string)) || !inPrefix(q["dst"], r["dst"].(string)) {
				continue
			}
			if q["rule"] != "" && r["rule"] != q["rule"] {
				continue
			}
			out = append(out, r)
		}
	}
	return out, nil
}

// historyRecords is the connection log's read for the History, as the firewall answers it: the newest of a range,
// each start with its end, and open while the stand-in's table has its connection (fw.historyView).
func (s *fwStandIn) historyRecords(q map[string]string) []map[string]any {
	var from, until time.Time
	if v := q["from"]; v != "" {
		from, _ = time.Parse(time.RFC3339Nano, v)
	}
	if v := q["until"]; v != "" {
		until, _ = time.Parse(time.RFC3339Nano, v)
	}
	n, _ := strconv.Atoi(q["newest"])
	var recs []map[string]any
	// One now for the whole read: a start and its end record, of the same age, must carry the same time, as the
	// connection log's do, for the History to fold them into one row. A clock read for each record gave them times a
	// tick apart now and then (the ended connection with no duration, seen in the tour and in TestTourFirewallStandIn).
	now := time.Now().UTC()
	for _, r := range s.hist {
		c := maps.Clone(r)
		c["time"] = now.Add(-s.histBacks[r["sequence"].(int)]).Format(time.RFC3339Nano)
		t := fwhist.RecTime(c)
		if !from.IsZero() && t.Before(from) || !until.IsZero() && t.After(until) {
			continue
		}
		if !inPrefix(q["src"], c["src"].(string)) || !inPrefix(q["dst"], c["dst"].(string)) || q["rule"] != "" && c["rule"] != q["rule"] ||
			q["from-zone"] != "" && c["from-zone"] != q["from-zone"] || q["to-zone"] != "" && c["to-zone"] != q["to-zone"] {
			continue
		}
		recs = append(recs, c)
	}
	live := map[string]bool{}
	for _, c := range s.conns {
		live[fmt.Sprint(c["connection-id"])] = true
	}
	rows := fwhist.Fold(recs, func(id string) (bool, bool) { return live[id], true }, time.Now())
	fwhist.Sort(rows)
	if len(rows) > n {
		rows = rows[:n]
	}
	return rows
}

func (s *fwStandIn) ActionPaths() []string {
	return []string{firewall.ConnPath, firewall.DBPath, firewall.AliasPath, firewall.SimPath, firewall.ServicePath, firewall.PolicyPath}
}

func (s *fwStandIn) StatusPaths() []string {
	return []string{firewall.PolicyPath, firewall.RulePath, firewall.DBPath}
}

// Status: each pair's log lines the rate limit left out, for the suppressed count; a rule's counters and pairs
// for the rules window (specialtour_test.go); the database's state and its attribution line, as the real one's
// status gives them.
func (s *fwStandIn) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	if row.Path() == firewall.RulePath {
		return ruleStatus(row), nil
	}
	if row.Path() == firewall.DBPath {
		return map[string]any{"state": "country: ok, asn: ok, city: off", "attribution": fw.Attribution}, nil
	}
	return map[string]any{"log-suppressed": 19}, nil
}

func (s *fwStandIn) matching(args map[string]any) []map[string]any {
	var out []map[string]any
	for _, r := range s.conns {
		ok := true
		for k, v := range args {
			if k == "confirm" {
				continue
			}
			have := fmt.Sprint(r[k])
			if k == "src-address" || k == "dst-address" {
				ok = ok && inPrefix(fmt.Sprint(v), have)
				continue
			}
			ok = ok && have == fmt.Sprint(v)
		}
		if ok {
			out = append(out, r)
		}
	}
	return out
}

func (s *fwStandIn) Action(ctx context.Context, path, name string, _ *schema.EffRow, sel string, args map[string]any) (map[string]any, error) {
	if path == firewall.PolicyPath {
		return s.policyAction(ctx, name, args)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch path + " " + name {
	case firewall.ConnPath + " summary":
		return map[string]any{"total": len(s.conns), "maximum": 246544, "by-protocol": map[string]int{"tcp": 3, "udp": 1}, "by-state": map[string]int{"established": 3, "": 1}, "by-pair": map[string]int{"TRUST>INTERNET": 4, "INTERNET>DMZ": 1}}, nil
	case firewall.ConnPath + " kill":
		if err := typedArgs(args); err != nil {
			return nil, err
		}
		// reset is how, not which: it is no match.
		reset := args["reset"] == true
		args = maps.Clone(args)
		delete(args, "reset")
		m := s.matching(args)
		if len(args) == 0 || (len(args) == 1 && args["confirm"] != nil) {
			return nil, fmt.Errorf("kill needs a match")
		}
		if args["confirm"] != true {
			return map[string]any{"would-kill": len(m)}, nil
		}
		var ids []string
		keep := s.conns[:0]
		gone := map[any]bool{}
		for _, r := range m {
			gone[r["connection-id"]] = true
			ids = append(ids, fmt.Sprint(r["connection-id"]))
		}
		for _, r := range s.conns {
			if !gone[r["connection-id"]] {
				keep = append(keep, r)
			}
		}
		s.conns = keep
		sort.Strings(ids)
		s.killed = append(s.killed, ids)
		s.resets = append(s.resets, reset)
		if reset {
			return map[string]any{"killed": len(ids), "reset": len(ids), "reset-one-end": 0, "removed-only": 0}, nil
		}
		return map[string]any{"killed": len(ids)}, nil
	case firewall.DBPath + " info":
		list, _ := args["addresses"].([]any)
		var asked []string
		for _, a := range list {
			asked = append(asked, fmt.Sprint(a))
		}
		s.infos = append(s.infos, asked)
		geo := map[string][2]string{"198.51.100.20": {"GB", "United Kingdom"}, "203.0.113.9": {"FR", "France"}, "2001:db8:5::7": {"GB", "United Kingdom"}, "2001:db8:ffff::1": {"US", "United States"}}
		var out []map[string]any
		for _, a := range list {
			r := map[string]any{"address": fmt.Sprint(a)}
			if g, ok := geo[fmt.Sprint(a)]; ok {
				r["country"], r["country-name"], r["as-number"], r["organisation"], r["network"] = g[0], g[1], 64500, "Example Networks", "198.51.100.0/24"
			}
			out = append(out, r)
		}
		return map[string]any{"addresses": out, "attribution": fw.Attribution}, nil
	case firewall.AliasPath + " lookup":
		a := fmt.Sprint(args["address"])
		// As the core answers: null, not an empty list, when an address is in no alias and no rule uses one.
		out := map[string]any{"address": a, "aliases": nil, "rules": nil}
		if a == "192.0.2.10" || strings.HasPrefix(a, "2001:db8::10") {
			out["aliases"] = []any{map[string]any{"alias": "office", "type": "host", "why": "an entry: " + a}}
		}
		if a == "198.51.100.20" {
			out["country"], out["country-name"], out["as-number"], out["organisation"] = "GB", "United Kingdom", 64500, "Example Networks"
			out["aliases"] = []any{map[string]any{"alias": "lab", "type": "network", "why": "in 198.51.100.0/24"}}
		}
		// The alias lookup (uxd1.mjs): an alias and the rule that uses it, of each family.
		if a == "198.51.100.21" || a == "2001:db8:100::20" {
			out["aliases"] = []any{map[string]any{"alias": "lab", "type": "network", "why": "in " + map[bool]string{true: "2001:db8:100::/48", false: "198.51.100.0/24"}[strings.Contains(a, ":")]}}
			out["rules"] = []any{map[string]any{"rule": "web-out", "action": "accept", "pairs": []any{"DMZ -> INTERNET"}}}
		}
		return out, nil
	case firewall.AliasPath + " show-entries":
		if sel != "office" {
			// The tour pages through a long alias (uxd1tour_test.go).
			return uxd1Entries(args), nil
		}
		return map[string]any{"total": 2, "entries": []any{"192.0.2.10", "2001:db8::10"}}, nil
	case firewall.SimPath + " evaluate":
		for k := range args {
			if !slices.Contains([]string{"src", "dst", "proto", "sport", "dport", "src-service", "dst-service", "icmp-type", "in-interface", "out-interface", "mark", "ttl", "candidate"}, k) {
				return nil, recon.BadArg(k, "E-ARG", "evaluate takes no argument called %s", k)
			}
		}
		src, dst := fmt.Sprint(args["src"]), fmt.Sprint(args["dst"])
		s.sims = append(s.sims, src+" "+dst)
		verdict, rule := "drop", "default-drop"
		if strings.HasPrefix(src, "192.0.2.80") {
			verdict, rule = "accept", "web-out"
		}
		return map[string]any{"from-zone": "TRUST", "to-zone": "INTERNET", "pair": "TRUST->INTERNET", "rows-checked": []any{"implicit: established", "rule web-out: no match (source " + src + ")", rule + ": " + verdict}, "rule": rule, "verdict": verdict, "route": "main", "gateway": "via ether2 to " + dst}, nil
	case firewall.ServicePath + " builtins":
		return map[string]any{"services": []any{map[string]any{"name": "https", "protocol": []any{"tcp"}, "dst-port": []any{"443"}}, map[string]any{"name": "ssh", "protocol": []any{"tcp"}, "dst-port": []any{"22"}}, map[string]any{"name": "dns", "protocol": []any{"udp", "tcp"}, "dst-port": []any{"53"}}}}, nil
	}
	return nil, recon.ErrNoAction
}

// typedArgs refuses a kill's argument that is not of its declared type, as the core does: a port, a mark and a
// number of seconds are whole numbers, never text; a yes-or-no is true or false (the lab found the window
// sending a port as text, which this stand-in had taken).
func typedArgs(args map[string]any) error {
	whole := map[string]bool{"src-port": true, "dst-port": true, "reply-src-port": true, "reply-dst-port": true, "mark": true, "ct-zone": true, "min-age": true, "max-timeout": true}
	yesno := map[string]bool{"confirm": true, "reset": true, "srcnat": true, "dstnat": true, "offload": true, "assured": true, "seen-reply": true}
	for k, v := range args {
		switch {
		case whole[k]:
			switch n := v.(type) {
			case json.Number:
				if _, err := n.Int64(); err != nil {
					return recon.BadArg(k, "E-TYPE", "%s: must be a whole number", k)
				}
			case float64:
				if n != float64(int64(n)) {
					return recon.BadArg(k, "E-TYPE", "%s: must be a whole number", k)
				}
			case int, int64:
			default:
				return recon.BadArg(k, "E-TYPE", "%s: must be a whole number", k)
			}
		case yesno[k]:
			if _, ok := v.(bool); !ok {
				return recon.BadArg(k, "E-TYPE", "%s: must be true or false", k)
			}
		default:
			if _, ok := v.(string); !ok {
				return recon.BadArg(k, "E-TYPE", "%s: must be text", k)
			}
		}
	}
	return nil
}

// fwTourObjects are the objects the stand-in answers for, beside the zones and the policy rows it shows.
func fwTourObjects() []*schema.Object {
	// The product's paging and query declarations for the views (view keys, sorts, filters) are put on the
	// objects when the whole schema is listed: the stand-in's views are paged as the product's are.
	all.Objects()
	return []*schema.Object{&system.Log, &firewall.Connection, &firewall.ConnectionLog, &firewall.History, &firewall.Database, &firewall.Simulate, &firewall.Service, &firewall.Zone, &firewall.Policy, &firewall.Rule, &firewall.PortMap}
}

// The tour box's firewall stand-in answers through the real web process and core, on both families: the views
// paged by their keys, and the zones with their colours. Run without Node, so a broken stand-in shows in a plain
// go test and not only as a tour that finds nothing.
func TestTourFirewallStandIn(t *testing.T) {
	tb := startTourBox(t)
	for fam, base := range tb.urls {
		cookie, csrf := webLogin(t, base, "alice", tb.pw)
		// One client for the family's reads, so they share a connection: the web process holds one source to a few
		// open connections, and a client each left one idle each.
		cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		defer cl.CloseIdleConnections()
		get := func(path string) map[string]any {
			t.Helper()
			req, _ := http.NewRequest("GET", base+path, nil)
			req.Header.Set("Cookie", web.CookieName+"="+cookie)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			resp, err := cl.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var out map[string]any
			json.NewDecoder(resp.Body).Decode(&out)
			if resp.StatusCode != 200 {
				t.Fatalf("%s %s: %d %v", fam, path, resp.StatusCode, out)
			}
			return out
		}
		rows := func(m map[string]any) []any { r, _ := m["rows"].([]any); return r }
		if n := len(rows(get("/rest/firewall/connection?limit=500"))); n != 5 {
			t.Errorf("%s: %d connections, want 5", fam, n)
		}
		if n := len(rows(get("/rest/firewall/connection?limit=500&src-address=2001:db8:5::/48"))); n != 1 {
			t.Errorf("%s: %d connections from 2001:db8:5::/48, want 1", fam, n)
		}
		if n := len(rows(get("/rest/log?topic=firewall&limit=500"))); n < 6 {
			t.Errorf("%s: %d firewall lines, want 6 or more", fam, n)
		}
		if n := len(rows(get("/rest/firewall/connection-log?limit=500&sort=-sequence"))); n != 6 {
			t.Errorf("%s: %d records, want 6", fam, n)
		}
		checkHistoryStandIn(t, fam, get)
		// As the real log: a page says more and next, never a total.
		if l := get("/rest/log?topic=firewall&limit=2"); l["total"] != nil || l["more"] != true {
			t.Errorf("%s: the log's page has total %v, more %v", fam, l["total"], l["more"])
		}
		colours := map[string]any{}
		for _, r := range rows(get("/rest/firewall/zone")) {
			m := r.(map[string]any)
			colours[fmt.Sprint(m["name"])] = m["color"]
		}
		if colours["TRUST"] != "green" || colours["INTERNET"] != "red" {
			t.Errorf("%s: zone colours %v", fam, colours)
		}
		checkSpecialStandIn(t, fam, base, cookie, csrf)
	}
}

// The stand-in's kill refuses arguments of the wrong type, as the core does, so the tour fails on a window that
// sends a port as text. The control: the same arguments typed right are taken.
func TestTourStandInKillIsTyped(t *testing.T) {
	for _, bad := range []map[string]any{{"src-port": "40000"}, {"dst-port": json.Number("4.5")}, {"srcnat": "true"}, {"src-address": 7}} {
		if err := typedArgs(bad); err == nil {
			t.Errorf("%v was taken", bad)
		}
	}
	if err := typedArgs(map[string]any{"src-address": "2001:db8:1::10", "src-port": json.Number("40000"), "dst-port": float64(53), "srcnat": false, "confirm": true}); err != nil {
		t.Errorf("control: typed arguments refused: %v", err)
	}
}
