package nft

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A-171: a timeout policy is an object holding every state, from the policy or /firewall/conntrack,
// named by a hash of that, so a change anywhere it depends on is a new object. The first set on a
// connection is what it keeps, so a rule's own come first on its line, then its pair's, and the
// pair's are on each other line of it that accepts a new connection. A policy of one family splits a
// line of both, as the kernel would set it on either.
func TestTimeoutPolicies(t *testing.T) {
	rows := map[string][]map[string]any{
		fw.ZonePath: zones(),
		fw.TimeoutPath: {{"name": "short", "protocol": "tcp", "tcp-established-timeout": 77}, {"name": "u6", "protocol": "udp", "l3proto": "ipv6", "udp-stream-timeout": 33},
			{"name": "pairt", "protocol": "tcp", "tcp-established-timeout": 88}},
		fw.RulePath:   {{"from": "LAN", "to": "WAN", "protocol": []string{"tcp", "udp"}, "ct-timeout-policy": []string{"short", "u6"}}},
		fw.PolicyPath: {{"from": "LAN", "to": "WAN", "default-action": "accept", "ct-timeout-policy": []string{"pairt"}}},
	}
	o := compile(t, rows)
	names := map[string]string{}
	for name, body := range o.Timeouts {
		short, _, _ := strings.Cut(strings.TrimPrefix(name, "ctt_"), "_")
		names[short] = name
		switch short {
		case "short":
			if body != "{ protocol tcp; l3proto inet; policy = { syn_sent: 120, syn_recv: 60, established: 77, fin_wait: 120, close_wait: 60, last_ack: 30, time_wait: 120, close: 10, syn_sent2: 120, retrans: 300, unack: 300 }; }" {
				t.Errorf("short: %s", body)
			}
		case "u6":
			if body != "{ protocol udp; l3proto ip6; policy = { unreplied: 30, replied: 33 }; }" {
				t.Errorf("u6: %s", body)
			}
		}
	}
	short, u6, pairt := names["short"], names["u6"], names["pairt"]
	if short == "" || u6 == "" || pairt == "" || !slices.Contains(o.Counters, "ct-timeout:"+short) || !slices.Contains(o.Counters, "ct-timeout:"+u6) {
		t.Fatalf("objects: %v %v", o.Timeouts, o.Counters)
	}
	if !strings.Contains(o.Text(), "add ct timeout inet flintwall "+short+" { protocol tcp;") {
		t.Errorf("the table doesn't add the object:\n%s", o.Text())
	}
	got := chain(t, o, "pair_LAN.WAN")
	set := func(names ...string) string {
		var b strings.Builder
		for _, n := range names {
			b.WriteString(`ct timeout set "` + n + `" `)
		}
		return regexp.QuoteMeta(b.String())
	}
	v4 := regexp.MustCompile(`(?m)^meta nfproto ipv4 .*` + set(short, pairt) + `accept comment "rule:`)
	v6 := regexp.MustCompile(`(?m)^meta nfproto ipv6 .*` + set(short, u6, pairt) + `accept comment "rule:`)
	if !v4.MatchString(got) || !v6.MatchString(got) {
		t.Errorf("the rule should be one line a family, its own policies first, u6 only on IPv6's, and then the pair's:\n%s", got)
	}
	if !regexp.MustCompile(`(?m)^counter name "p_LAN.WAN.default" ` + set(pairt) + `accept`).MatchString(got) {
		t.Errorf("the pair's default accept should set the pair's:\n%s", got)
	}
	if strings.Contains(got, `ct state new ct timeout set`) {
		t.Errorf("a line of its own ahead of the rules would set the pair's first, and it would win:\n%s", got)
	}
	// What the object holds follows /firewall/conntrack, and so does its name.
	rows[fw.CTPath] = []map[string]any{{"tcp-close-timeout": 9}}
	o2 := compile(t, rows)
	for name, body := range o2.Timeouts {
		if strings.HasPrefix(name, "ctt_short_") && (name == short || !strings.Contains(body, "close: 9")) {
			t.Errorf("after a conntrack change: %s %s", name, body)
		}
		if strings.HasPrefix(name, "ctt_u6_") && name != u6 {
			t.Errorf("u6 doesn't depend on the TCP close timeout, and changed: %s", name)
		}
	}
	// A rule that isn't an accept sets nothing, a disabled policy is no object, and a pair's default
	// that doesn't accept sets nothing.
	rows[fw.RulePath][0]["action"] = "drop"
	rows[fw.TimeoutPath][0]["disabled"] = true
	rows[fw.PolicyPath][0]["default-action"] = "drop"
	o3 := compile(t, rows)
	if strings.Contains(o3.Text(), "ct timeout set") || strings.Contains(o3.Text(), "ctt_short") {
		t.Errorf("a drop rule, a drop default and a disabled policy still set a timeout:\n%s", chain(t, o3, "pair_LAN.WAN"))
	}
}
