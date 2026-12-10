package fw

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// connViewFirewall is a firewall whose connection view walks n made-up connections: TCP from
// 192.0.2.x or 2001:db8:a::x to port 443, the first two of every hundred to 5201, connection i carrying i bytes.
func connViewFirewall(t *testing.T, n int) *Firewall {
	t.Helper()
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	cfg := failsafeConfig(t, nil, map[string]any{"name": "LAN", "interfaces": []any{"eth1"}})
	f.env = &recon.ActionEnv{Running: func() *schema.Effective { return cfg }}
	saved := connWalk
	connWalk = func(fn func(*Conn) bool) (map[tuple]string, error) {
		for i := 0; i < n; i++ {
			c := Conn{Protocol: "tcp", ProtoNum: 6, SrcPort: uint16(1024 + i%60000), DstPort: 443, ID: uint32(i + 1), OrigBytes: uint64(i), TCPState: "established"}
			if i%2 == 0 {
				c.Src, c.Dst = netip.AddrFrom4([4]byte{192, 0, 2, byte(i % 250)}), netip.MustParseAddr("198.51.100.2")
			} else {
				c.Src, c.Dst = netip.MustParseAddr(fmt.Sprintf("2001:db8:a::%x", i%65000)), netip.MustParseAddr("2001:db8:b::2")
			}
			if i%100 < 2 {
				c.DstPort = 5201
			}
			if !fn(&c) {
				break
			}
		}
		return map[tuple]string{}, nil
	}
	t.Cleanup(func() { connWalk = saved })
	setAcct(t, "1")
	return f
}

// setAcct points the accounting switch at a file holding value, or at nothing for "".
func setAcct(t *testing.T, value string) {
	t.Helper()
	saved := acctProc
	t.Cleanup(func() { acctProc = saved })
	acctProc = filepath.Join(t.TempDir(), "nf_conntrack_acct")
	if value != "" {
		if err := os.WriteFile(acctProc, []byte(value), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// A-3616: with accounting off, or its switch unreadable, a connection has no counters, no total and no
// rates, in either family: zeroes would say that nothing was sent. With it on (the control) every row has all
// of them. The switch is read once for a listing.
func TestConnectionCountersAreLeftOutWhenAccountingIsOff(t *testing.T) {
	f := connViewFirewall(t, 20)
	counters := []string{"orig-bytes", "orig-packets", "repl-bytes", "repl-packets", "total-bytes"}
	check := func(label string, want bool) {
		t.Helper()
		for pass := 0; pass < 2; pass++ { // the second read could have rates
			rows, err := f.connections(map[string]string{})
			if err != nil || len(rows) != 20 {
				t.Fatalf("%s: %d rows, %v", label, len(rows), err)
			}
			fams := map[bool]int{}
			for _, r := range rows {
				fams[strings.Contains(r["src-address"].(string), ":")]++
				for _, k := range counters {
					if _, has := r[k]; has != want {
						t.Errorf("%s pass %d: %s present=%v, want %v", label, pass, k, has, want)
					}
				}
				// A rate needs time between two reads, which a test clock may not give: it is only required
				// to be absent while accounting is off.
				for _, k := range []string{"orig-rate", "repl-rate", "orig-packet-rate", "repl-packet-rate"} {
					if _, has := r[k]; has && !want {
						t.Errorf("%s pass %d: %s present with accounting off", label, pass, k)
					}
				}
			}
			if fams[false] == 0 || fams[true] == 0 {
				t.Errorf("%s: %d IPv4 and %d IPv6 rows, want both", label, fams[false], fams[true])
			}
		}
	}
	check("accounting on", true)
	setAcct(t, "0")
	check("accounting off", false)
	setAcct(t, "")
	check("switch unreadable", false)
}

// A-817: /firewall/connection on a table larger than it answers at once refuses with the count,
// rather than answer some rows as if they were all, and a filter or a limit is answered from the
// whole table. The control: the same table, filtered down, answers every match, both families.
func TestConnectionViewIsBounded(t *testing.T) {
	f := connViewFirewall(t, 3*ConnViewMax/2)

	_, err := f.connections(map[string]string{})
	if !errors.Is(err, recon.ErrViewTooBig) || !strings.Contains(err.Error(), "15000 connections match") {
		t.Fatalf("no filter on 15,000: got %v, want the refusal with the count", err)
	}
	rows, err := f.connections(map[string]string{"dst-port": "5201"})
	if err != nil || len(rows) != 300 {
		t.Fatalf("dst-port=5201: %d rows, %v; want 300", len(rows), err)
	}
	fams := map[bool]int{}
	for _, r := range rows {
		fams[strings.Contains(r["src-address"].(string), ":")]++
	}
	if fams[false] == 0 || fams[true] == 0 {
		t.Errorf("dst-port=5201 answered %d IPv4 and %d IPv6 rows, want both", fams[false], fams[true])
	}
	rows, err = f.connections(map[string]string{"src-address": "2001:db8:a::/64", "dst-port": "443"})
	if err != nil || len(rows) != 7350 {
		t.Fatalf("an IPv6 prefix: %d rows, %v; want 7350", len(rows), err)
	}
	// limit with sort= is the greatest of the whole table, not of the first ones read
	rows, err = f.connections(map[string]string{"limit": "100", "sort": "total-bytes"})
	if err != nil || len(rows) != 100 {
		t.Fatalf("limit=100 sort=total-bytes: %d rows, %v", len(rows), err)
	}
	if rows[0]["total-bytes"] != uint64(14999) || rows[99]["total-bytes"] != uint64(14900) {
		t.Errorf("limit=100 sort=total-bytes: first %v, last %v; want 14999 and 14900", rows[0]["total-bytes"], rows[99]["total-bytes"])
	}
	// Rates are kept for the rows answered, not the table
	if len(f.rates) != 100 {
		t.Errorf("rate samples kept for %d connections, want the 100 answered", len(f.rates))
	}
	for _, bad := range []string{"0", "-1", "x", fmt.Sprint(ConnViewMax + 1)} {
		if _, err := f.connections(map[string]string{"limit": bad}); !errors.Is(err, recon.ErrViewTooBig) {
			t.Errorf("limit=%s: got %v, want refused", bad, err)
		}
	}
}

// A-817: walking a table of a million connections for a narrow filter holds what matches, not the
// table. Before, the view held every entry, and a row for each, at once: 1.58 million had the core
// killed for memory in the lab.
func TestConnectionViewWalksAMillionInLittleMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("a million connections")
	}
	f := connViewFirewall(t, 1000000)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	peak := uint64(0)
	saved := connWalk
	connWalk = func(fn func(*Conn) bool) (map[tuple]string, error) {
		n := 0
		return saved(func(c *Conn) bool {
			n++
			if n%100000 == 0 {
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				peak = max(peak, m.HeapInuse)
			}
			return fn(c)
		})
	}
	rows, err := f.connections(map[string]string{"dst-port": "5201", "limit": "50"})
	if err != nil || len(rows) != 50 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	runtime.ReadMemStats(&after)
	if grew := int64(peak) - int64(before.HeapInuse); grew > 64<<20 {
		t.Errorf("the heap grew by %d MiB walking a million connections, want under 64", grew>>20)
	}
}

// A-817: summary, group-by and kill's count walk the whole table however big, holding none of it,
// where the view itself refuses more than it lists at once: the view's refusal on the same table is
// the control.
func TestConnectionActionsWalkTheWholeTable(t *testing.T) {
	f := connViewFirewall(t, 3*ConnViewMax/2)
	if _, err := f.connections(map[string]string{}); !errors.Is(err, recon.ErrViewTooBig) {
		t.Fatalf("the control: the view didn't refuse 15,000: %v", err)
	}
	sum, err := f.connSummary()
	if err != nil || sum["total"] != 15000 || sum["by-protocol"].(map[string]int)["tcp"] != 15000 {
		t.Errorf("summary: %v, %v", sum, err)
	}
	g, err := f.connAction(t.Context(), "group-by", map[string]any{"field": "dst-port"})
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]uint64{}
	for _, row := range g["groups"].([]map[string]any) {
		counts[row["value"].(string)] = row["count"].(uint64)
	}
	if counts["5201"] != 300 || counts["443"] != 14700 {
		t.Errorf("group-by dst-port: %v", counts)
	}
	k, err := f.connAction(t.Context(), "kill", map[string]any{"src-address": "192.0.2.0/24"})
	if err != nil || k["would-kill"] != 7500 {
		t.Errorf("kill's count for IPv4: %v, %v", k, err)
	}
}

// Kill ends the connections its filter matches by their own tuples, in the walk that found
// them, so an id that two entries share ends only the one that matched. The control: the matching
// entry is ended, and a count with no confirm ends none.
func TestKillEndsOnlyWhatMatchedWhenIDsCollide(t *testing.T) {
	f := connViewFirewall(t, 0)
	table := []Conn{
		{Protocol: "tcp", ProtoNum: 6, Src: netip.MustParseAddr("192.0.2.7"), Dst: netip.MustParseAddr("198.51.100.2"), SrcPort: 40000, DstPort: 443, ID: 77},
		{Protocol: "tcp", ProtoNum: 6, Src: netip.MustParseAddr("192.0.2.8"), Dst: netip.MustParseAddr("198.51.100.2"), SrcPort: 40001, DstPort: 443, ID: 77},
		{Protocol: "tcp", ProtoNum: 6, Src: netip.MustParseAddr("2001:db8:a::7"), Dst: netip.MustParseAddr("2001:db8:b::2"), SrcPort: 40002, DstPort: 443, ID: 78},
		{Protocol: "tcp", ProtoNum: 6, Src: netip.MustParseAddr("2001:db8:a::8"), Dst: netip.MustParseAddr("2001:db8:b::2"), SrcPort: 40003, DstPort: 443, ID: 78},
	}
	savedWalk, savedKill := connWalk, killWalk
	t.Cleanup(func() { connWalk, killWalk = savedWalk, savedKill })
	connWalk = func(fn func(*Conn) bool) (map[tuple]string, error) {
		for i := range table {
			c := table[i]
			fn(&c)
		}
		return map[tuple]string{}, nil
	}
	var ended []netip.Addr
	killWalk = func(match func(*Conn) bool) (int, int, error) {
		m := 0
		for i := range table {
			c := table[i]
			if match(&c) {
				m++
				ended = append(ended, c.Src)
			}
		}
		return m, m, nil
	}
	for _, src := range []string{"192.0.2.7", "2001:db8:a::7"} {
		ended = nil
		out, err := f.connAction(t.Context(), "kill", map[string]any{"src-address": src})
		if err != nil || out["would-kill"] != 1 || len(ended) != 0 {
			t.Fatalf("%s without confirm: %v, %v, ended %v", src, out, err, ended)
		}
		out, err = f.connAction(t.Context(), "kill", map[string]any{"src-address": src, "confirm": true})
		if err != nil || out["killed"] != 1 || len(ended) != 1 || ended[0] != netip.MustParseAddr(src) {
			t.Errorf("%s with confirm: %v, %v, ended %v: want the one entry and not the other that shares its id", src, out, err, ended)
		}
	}
}
