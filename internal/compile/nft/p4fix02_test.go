package nft

import (
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// mangleLines is every line of the mangle chains as a packet meets it, rows in their own chains
// inlined, for the rows with this name.
func mangleLines(t *testing.T, o *Output) []string {
	t.Helper()
	var out []string
	for _, c := range o.Chains {
		if !strings.HasPrefix(c.Name, "mangle_") && c.Name != "raw_pre" {
			continue
		}
		for _, r := range flatRules(o, c) {
			out = append(out, strings.Join(strings.Fields(r.Text), " "))
		}
	}
	return out
}

// Clear-df beside change-ttl or change-hop-limit writes each header in its own family and
// no other: no IPv6 line with `ip ttl`, no IPv4 line with `ip6 hoplimit`, and a hop-limit row's clear
// of do-not-fragment is an IPv4 line of its own. The controls: the rows without clear-df, and
// clear-df with change-dscp (a family-less action), which keep their lines. Read from the text.
func TestMangleClearDFFamilies(t *testing.T) {
	for _, logged := range []bool{false, true} {
		sets := []map[string]any{{"connection-log-mangle": logged}}
		o := compile(t, map[string][]map[string]any{fw.ZonePath: zones(), fw.SetPath: sets, fw.ManglePath: {
			{"chain": "forward", "action": "change-ttl", "new-ttl": "set:64", "clear-df": true, "name": "ttl"},
			{"chain": "forward", "action": "change-hop-limit", "new-hop-limit": "set:64", "clear-df": true, "name": "hl"},
			{"chain": "forward", "action": "change-dscp", "new-dscp": "ef", "clear-df": true, "name": "dscp"},
			{"chain": "raw-prerouting", "action": "change-ttl", "new-ttl": "set:65", "clear-df": true, "name": "ttl-raw"},
			{"chain": "raw-prerouting", "action": "change-hop-limit", "new-hop-limit": "set:65", "clear-df": true, "name": "hl-raw"},
			{"chain": "forward", "action": "change-ttl", "new-ttl": "set:66", "name": "ttl-plain"},
		}})
		// A logged row is three lines in its own chain, one for each state a packet is in.
		n := 1
		if logged {
			n = 3
		}
		var ttl, hl, hlDF, ttl6, hl4, dscp4, dscp6, plain, plain6 int
		for _, l := range mangleLines(t, o) {
			v4, v6 := strings.Contains(l, "meta nfproto ipv4"), strings.Contains(l, "meta nfproto ipv6")
			switch {
			case strings.Contains(l, "ip ttl set 64") || strings.Contains(l, "ip ttl set 65"):
				ttl++
				if !v4 || v6 || !strings.Contains(l, "ip frag-off set") {
					t.Errorf("logged=%v: a TTL line that isn't IPv4's, or lacks the clear: %s", logged, l)
				}
			case strings.Contains(l, "ip ttl set 66"):
				plain++
				if v6 {
					plain6++
				}
			case strings.Contains(l, "ip6 hoplimit set"):
				hl++
				if !v6 || v4 || strings.Contains(l, "frag-off") {
					t.Errorf("logged=%v: a hop-limit line that isn't IPv6's alone: %s", logged, l)
				}
			case strings.Contains(l, "ip frag-off set") && strings.Contains(l, "dscp") == false && !strings.Contains(l, "ip dscp"):
				hlDF++
				if !v4 || strings.Contains(l, "hoplimit") || strings.Contains(l, "ip ttl") {
					t.Errorf("logged=%v: a hop-limit row's clear isn't an IPv4 line of its own: %s", logged, l)
				}
			}
			if strings.Contains(l, "ip ttl") && v6 {
				ttl6++
			}
			if strings.Contains(l, "hoplimit") && v4 {
				hl4++
			}
			if strings.Contains(l, "ip dscp set ef") {
				dscp4++
			}
			if strings.Contains(l, "ip6 dscp set ef") {
				dscp6++
			}
		}
		if ttl != n+1 || hl != n+1 || hlDF != n+1 || ttl6 != 0 || hl4 != 0 || plain != n || plain6 != 0 {
			t.Errorf("logged=%v: ttl lines %d, hop-limit lines %d, hop-limit clears %d, ttl on v6 %d, hoplimit on v4 %d, plain %d, plain on v6 %d; want %[9]d each of the first three, 0, 0, %[10]d, 0", logged, ttl, hl, hlDF, ttl6, hl4, plain, plain6, n+1, n)
		}
		if dscp4 != n || dscp6 != n {
			t.Errorf("logged=%v: the family-less control lost a line: v4 %d, v6 %d", logged, dscp4, dscp6)
		}
	}
}

// A forward's hairpin masquerade takes only what its own hairpin line translated, by the
// row's label, so another row's translated connection inside the zone (a dest-nat with no hairpin) keeps
// its source and the log doesn't name the hairpin row for it. Both families (a forward each). The
// control: each hairpin row has a masquerade line of its own that names its label.
func TestHairpinMasqueradeOnlyItsOwn(t *testing.T) {
	rows := rule()
	for _, f := range []struct{ fam, to string }{{"ipv4", "192.0.2.5"}, {"ipv6", "2001:db8:a::5"}} {
		rows[fw.NATPath] = append(rows[fw.NATPath],
			map[string]any{"family": f.fam, "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{"443"},
				"to-addresses": f.to, "hairpin": "auto", "companion-from": "WAN", "companion-to": "LAN", "name": "hp-" + f.fam},
			map[string]any{"family": f.fam, "action": "dest-nat", "in-interface": "lan0", "protocol": []string{"udp"}, "dst-port": []string{"53"},
				"to-addresses": f.to, "name": "plain-" + f.fam})
	}
	o := compile(t, rows)
	labels := map[string]bool{}
	for _, l := range strings.Split(chain(t, o, "nat_pre"), "\n") {
		if strings.Contains(l, ":hairpin") {
			i := strings.Index(l, "ct label set ")
			if i < 0 {
				t.Fatalf("a hairpin line sets no label: %s", l)
			}
			labels[strings.Fields(l[i+len("ct label set "):])[0]] = true
		} else if strings.Contains(l, "dport 53") && strings.Contains(l, "ct label") {
			t.Errorf("a row with no hairpin labels its connections: %s", l)
		}
	}
	masq := 0
	for _, l := range strings.Split(chain(t, o, "nat_post"), "\n") {
		if !strings.Contains(l, "masquerade") || !strings.Contains(l, "ct status dnat") {
			continue
		}
		masq++
		i := strings.Index(l, "ct label == ")
		if i < 0 {
			t.Errorf("a hairpin masquerade takes every translated connection in the zone: %s", l)
			continue
		}
		if !labels[strings.Fields(l[i+len("ct label == "):])[0]] {
			t.Errorf("a hairpin masquerade names a label no hairpin line sets: %s", l)
		}
	}
	if masq != 2 || len(labels) != 2 {
		t.Errorf("want a masquerade and a label for each hairpin row, got %d and %d", masq, len(labels))
	}
}
