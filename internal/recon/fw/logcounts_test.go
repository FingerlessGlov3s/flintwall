package fw

import (
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// A-760: status's log-lines and log-suppressed come from the counters on each side of a log's limit.
func TestLogCounts(t *testing.T) {
	base := nft.PairCounter(fwschema.Pair{From: "WAN", To: "LAN"}, "default")
	cases := []struct{ seen, lines, wantLines, wantSuppressed uint64 }{
		{1000, 10, 10, 990},
		{0, 0, 0, 0},
		{5, 5, 5, 0},
		{3, 4, 4, 0}, // read between the two counters' updates: never a negative
	}
	for _, tc := range cases {
		counters := map[string][2]uint64{nft.LogSeen(base): {tc.seen, 0}, nft.LogLines(base): {tc.lines, 0}}
		l, s := logCounts(counters, base)
		if l != tc.wantLines || s != tc.wantSuppressed {
			t.Errorf("seen %d, logged %d: lines %d, suppressed %d", tc.seen, tc.lines, l, s)
		}
	}
}

// A-763: status counts a budget set's networks from nft's JSON listing, whatever each element
// carries. The control is the empty set, which nft lists with no elem at all.
func TestCountSetElements(t *testing.T) {
	full := `{"nftables": [{"metainfo": {"version": "1.1.3", "json_schema_version": 1}}, {"set": {"family": "inet", "name": "ls_WAN.LAN_1psecondb2_v4", "table": "flintwall", "type": "ipv4_addr", "handle": 7, "size": 65536, "flags": ["timeout", "dynamic"], "timeout": 60, "elem": [{"elem": {"val": "198.51.100.0", "timeout": 60, "expires": 58, "limit": {"rate": 1, "burst": 2, "per": "second", "inv": true}}}, {"elem": {"val": "203.0.113.0", "timeout": 60, "expires": 31}}, "192.0.2.0"]}}]}`
	empty := `{"nftables": [{"metainfo": {"version": "1.1.3", "json_schema_version": 1}}, {"set": {"family": "inet", "name": "ls_WAN.LAN_1psecondb2_v6", "table": "flintwall", "type": "ipv6_addr", "handle": 8, "size": 65536, "flags": ["timeout", "dynamic"], "timeout": 60}}]}`
	if n, err := countSetElements(full); n != 3 || err != nil {
		t.Errorf("3 networks were listed, counted %d, %v", n, err)
	}
	if n, err := countSetElements(empty); n != 0 || err != nil {
		t.Errorf("an empty set counted %d, %v", n, err)
	}
	if n, err := countSetElements("not json"); n != 0 || err == nil {
		t.Errorf("an unreadable listing counted %d, %v: it has to be an error", n, err)
	}
}
