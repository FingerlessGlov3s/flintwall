//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A-3059 in the kernel. A NAT or mangle row with dst-limit or
// connection-limit counts what its full set has no room for, on both families. The control is the
// same packet before the set is full: the row matches it and the new counter stays still.

// fillSet fills a row's limit set to its size of 65,536, the control packet's key being the last, as the kernel keeps
// them, so a new key's add fails. It also gives back what puts the keys back: a connection count's
// element with no connection behind it is dropped by the kernel's own clean-up within moments, so a
// test of those fills again just before it sends. Keys are documentation addresses for IPv4 and distinct /64s for
// IPv6, none the LAN host's. perKey is what an element holds: a rate, or a connection count.
func fillSet(t *testing.T, l *aliasLab, f family, prefix, perKey string) (string, func()) {
	t.Helper()
	out, err := l.b.NS.Try("nft", "list", "sets", "inet", "flintwall")
	if err != nil {
		t.Fatalf("nft list sets: %v\n%s", err, out)
	}
	m := regexp.MustCompile(`set (` + regexp.QuoteMeta(prefix) + `[^ ]*` + f.pick("_v4", "_v6") + `) \{`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("%s: no set %s... in\n%s", f.name, prefix, out)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "add element inet flintwall %s {\n", m[1])
	for i := 0; i < 65535; i++ { // one place is the control packet's key
		key := fmt.Sprintf("172.16.%d.%d", i>>8, i&255)
		if f.v == 6 {
			key = fmt.Sprintf("2001:db8:ffff:%x::", i)
		}
		fmt.Fprintf(&sb, "%s %s,\n", key, perKey)
	}
	sb.WriteString("}\n")
	file := filepath.Join(t.TempDir(), "fill.nft")
	if err := os.WriteFile(file, []byte(strings.Replace(sb.String(), ",\n}", "\n}", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	fill := func() {
		if out, err := l.b.NS.Try("nft", "-f", file); err != nil {
			t.Fatalf("%s: filling %s: %v\n%s", f.name, m[1], err, out)
		}
	}
	fill()
	return m[1], fill
}

// Only dst-limit is filled here. A connection-limit set can't be: the kernel drops a count element
// with no live connection behind it within moments, so writing elements fills nothing, and raw
// flows that never complete did not hold their places either (tried on 9103). Its compiled line is
// read in the unit test, which is the whole of the check for it.

func TestNATAndMangleRowsCountAFullSetInTheKernel(t *testing.T) {
	l := newMatchLab(t)
	l.withRule(t, obj{"protocol": []string{"udp"}, "dst-port": []string{"6000"}}) // lets the packets through the pair
	for _, f := range fams {
		for _, c := range []struct {
			name, path, prefix string
			limit              obj
			perKey             string
			row                obj
		}{
			{"nat dst-limit", "/firewall/nat", "dl_", obj{"dst-limit": "1000/second,src-address,1h"}, "timeout 1h limit rate 1000/second",
				obj{"action": "masquerade", "out-interface": "wan0", "family": f.pick("ipv4", "ipv6")}},
			{"mangle dst-limit", "/firewall/mangle", "dl_", obj{"dst-limit": "1000/second,src-address,1h"}, "timeout 1h limit rate 1000/second",
				obj{"chain": "forward", "action": "change-dscp", "new-dscp": "af11", "family": f.pick("ipv4", "ipv6")}},
		} {
			t.Run(f.name+" "+c.name, func(t *testing.T) {
				row := obj{"protocol": []string{"udp"}, "dst-port": []string{"6000"}, "counters": true}
				for _, m := range []obj{c.row, c.limit} {
					for k, v := range m {
						row[k] = v
					}
				}
				x := l.b.Begin()
				id := x.Add(c.path, row)
				if r := x.commitAcked(); r.Status != "applied" {
					t.Fatalf("%s", r)
				}
				t.Cleanup(func() {
					y := l.b.Begin()
					y.Del(c.path, id)
					y.commitAcked()
				})
				send := func(sport uint16) {
					p := newPkt(f.pick(l.lan.addr4, l.lan.addr6), f.pick(l.wan.addr4, l.wan.addr6))
					p.dport, p.sport = 6000, sport // a flow each: only a connection's first packet reaches NAT
					l.arrives(t, f, p)
				}
				hits := func() int { return nftCounter(t, l.b.NS, "c_"+id) }
				untracked := func() int { return nftCounter(t, l.b.NS, "c_"+id+".limit-untracked") }
				// The control: room in the set, so the source is added and nothing is uncounted. A
				// dst-limit row matches the packet.
				send(42001)
				if untracked() != 0 || hits() != 1 {
					t.Fatalf("with room in the set: row matched %d, untracked %d, want 1 and 0\n%s", hits(), untracked(), chainText(t, l.b.NS, map[bool]string{true: "nat_post", false: "mangle_fwd"}[strings.Contains(c.path, "nat")]))
				}
				set, _ := fillSet(t, l, f, c.prefix+id, c.perKey)
				// A source the full set has no room for: not matched, and counted.
				// The LAN host's own key is already in the set from the control packet, so the
				// full set holds it; a new key is another source, on its own /64 or address.
				extra := newPkt(f.pick("10.1.0.77", "2001:db8:1001:77::2"), f.pick(l.wan.addr4, l.wan.addr6))
				extra.dport, extra.sport = 6000, 42002
				// The host's address is not on the LAN link, so the box's reverse-path check may drop
				// it before the row. That is read from the pair's counter below, and a drop is a failure.
				before, was := hits(), untracked()
				l.arrives(t, f, extra)
				if untracked() != was+1 || hits() != before {
					hdr, _ := l.b.NS.Try("sh", "-c", "nft list sets inet flintwall | grep -A4 'set "+c.prefix+id+"' | head -c 400")
					t.Logf("the set after: %s", hdr)
					t.Errorf("a source with no room in %s: untracked %d (want %d), row matched %d more times (want 0)", set, untracked(), was+1, hits()-before)
				}
				// The key that was in the set before it filled is still let through the line, and not
				// counted: the set is full, not blocked.
				send(42003)
				if untracked() != was+1 {
					t.Errorf("a key already in the full set was counted as having no room: %d, want %d", untracked(), was+1)
				}
				if hits() != before+1 {
					t.Errorf("a key already in the full set stopped matching: %d, want %d", hits(), before+1)
				}
			})
		}
	}
}
