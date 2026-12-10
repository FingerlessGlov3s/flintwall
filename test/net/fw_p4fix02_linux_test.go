//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
)

// Clear-df beside change-ttl or change-hop-limit loads and writes each family's own header.
// The rows, in forward and in raw-prerouting, with the connection log's chains and without, are
// applied by the real nft (the raw rows match one TCP port, as a hop limit rewritten on every packet breaks neighbour discovery, which needs 255) (a commit that nft refuses fails here), and a ping each way through the box
// counts on the right row: the hop-limit row's IPv4 clear counts an IPv4 packet (it never matched
// before), and the TTL row counts no IPv6 packet. The kernel's table is read for the IPv6 line with `ip ttl`.
func TestMangleClearDFLoadsPerFamily(t *testing.T) {
	for _, logged := range []bool{true, false} {
		t.Run(fmt.Sprintf("connection-log-mangle=%v", logged), func(t *testing.T) {
			l := newAliasLab(t)
			x := l.b.Begin()
			x.Set("/firewall/settings", "", obj{"connection-log-mangle": logged})
			ttl := x.Add("/firewall/mangle", obj{"chain": "forward", "action": "change-ttl", "new-ttl": "set:61", "clear-df": true, "counters": true, "name": "ttl"})
			hl := x.Add("/firewall/mangle", obj{"chain": "forward", "action": "change-hop-limit", "new-hop-limit": "set:60", "clear-df": true, "counters": true, "name": "hl"})
			x.Add("/firewall/mangle", obj{"chain": "raw-prerouting", "action": "change-ttl", "new-ttl": "set:62", "clear-df": true, "protocol": []string{"tcp"}, "dst-port": []string{"9"}, "name": "ttl-raw"})
			x.Add("/firewall/mangle", obj{"chain": "raw-prerouting", "action": "change-hop-limit", "new-hop-limit": "set:59", "clear-df": true, "protocol": []string{"tcp"}, "dst-port": []string{"9"}, "name": "hl-raw"})
			x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"icmp", "ipv6-icmp"}, "name": "ping"})
			x.apply()
			table := nftList(t, l.b.NS)
			for _, line := range strings.Split(table, "\n") {
				if strings.Contains(line, "ip ttl set") && strings.Contains(line, "nfproto ipv6") {
					t.Errorf("an IPv6 line writes the IPv4 TTL: %s", line)
				}
				if strings.Contains(line, "ip6 hoplimit set") && strings.Contains(line, "frag-off") {
					t.Errorf("a hop-limit line writes the IPv4 header's field: %s", line)
				}
			}
			ping := func(f family) {
				o, err := l.lan.ns.Try("ping", map[string]string{"ipv4": "-4", "ipv6": "-6"}[f.name], "-c", "1", "-W", "2", l.wan.addr(f))
				if err != nil {
					t.Logf("ping %s: %v %s", f.name, err, o)
				}
			}
			count := func(id string) int { return counterPackets(t, l.b.NS, "c_"+id) }
			t0, h0 := count(ttl), count(hl)
			ping(fams[1])
			if got := count(ttl); got != t0 {
				t.Errorf("an IPv6 packet counted on the TTL row: %d to %d", t0, got)
			}
			if got := count(hl); got <= h0 {
				t.Errorf("the control: the IPv6 packet wasn't counted on the hop-limit row (%d, then %d)", h0, got)
			}
			t0, h0 = count(ttl), count(hl)
			ping(fams[0])
			if got := count(ttl); got <= t0 {
				t.Errorf("the control: the IPv4 packet wasn't counted on the TTL row (%d, then %d)", t0, got)
			}
			if got := count(hl); got <= h0 {
				t.Errorf("the hop-limit row's clear of do-not-fragment never counted an IPv4 packet (%d, then %d)", h0, got)
			}
		})
	}
}

// A forward's hairpin masquerade labels and matches its own connections. A host on the inside
// reaching the box's own address on the forwarded port is sent to the target and answered (the
// positive control, both families), through the masquerade that now matches the row's label: the
// kernel's table is read for the label on both lines.
func TestHairpinMasqueradeIsTheRowsOwn(t *testing.T) {
	l := newAliasLab(t)
	x := l.b.Begin()
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "LAN", "default-action": "accept"})
	for _, f := range fams {
		x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{"8443"},
			"to-addresses": l.lan.addr(f), "to-ports": "443", "hairpin": "auto", "companion-accept": true, "companion-from": "WAN", "companion-to": "LAN", "name": "web-" + f.name})
	}
	x.apply()
	table := nftList(t, l.b.NS)
	if strings.Count(table, "ct label set ") < 4 || !strings.Contains(table, "ct status dnat ct label") {
		t.Errorf("the hairpin copy and its masquerade carry no label:\n%s", table)
	}
	for _, f := range fams {
		wantAnswer(t, l.lan.ns, "tcp", joinPort(l.lan.gw(f), 8443), "lan0", "the host on the inside reaching the box's address on the forward's port (the hairpin), "+f.name)
	}
}
