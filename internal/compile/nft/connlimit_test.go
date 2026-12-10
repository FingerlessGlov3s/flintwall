package nft

import (
	"fmt"
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// wanZones are LAN and WAN, WAN with role=wan when tagged.
func wanZones(tagged bool) []map[string]any {
	z := zones()
	if tagged {
		z[1]["role"] = "wan"
	}
	return z
}

// limitRows is a rule each way, and the zones, with WAN tagged or not, and a WAN to LAN row if given.
func limitRows(tagged bool, pol map[string]any) map[string][]map[string]any {
	rows := rule(
		map[string]any{"from": "WAN", "to": "LAN", "protocol": []string{"tcp"}, "dst-port": []string{"80"}, "name": "web-in"},
		map[string]any{"from": "LAN", "to": "WAN", "name": "out"},
	)
	rows[fw.ZonePath] = wanZones(tagged)
	if pol != nil {
		pol["from"], pol["to"] = "WAN", "LAN"
		rows[fw.PolicyPath] = []map[string]any{pol}
	}
	return rows
}

func setDecl(o *Output, name string) string {
	for _, s := range o.Sets {
		if s.Name == name {
			return s.Decl()
		}
	}
	return ""
}

// A-821: a pair from a zone with role=wan gets the default per-source limit, an IPv4 address or an
// IPv6 /64 at 1,024, with no row of its own, after the established row and ahead of its rules. The
// controls: the pair the other way, and the same pair with WAN not tagged, get none.
func TestWANPairsGetTheDefaultSourceLimit(t *testing.T) {
	o := compile(t, limitRows(true, nil))
	text := chain(t, o, "pair_WAN.LAN")
	v4 := "ct state new add @pcl_WAN.LAN_1024_32_65536_v4 { ip saddr ct count over 1024 } goto pclo_WAN.LAN"
	v6 := "ct state new add @pcl_WAN.LAN_1024_64_65536_v6 { ip6 saddr and ffff:ffff:ffff:ffff:: ct count over 1024 } goto pclo_WAN.LAN"
	has(t, text, v4)
	has(t, text, v6)
	has(t, text, `ct state new ip saddr != @pcl_WAN.LAN_1024_32_65536_v4 counter name "p_WAN.LAN.source-connection-limit-untracked"`+" comment")
	est, lim, web := strings.Index(text, "ct state established"), strings.Index(text, v4), strings.Index(text, "th dport 80")
	if est < 0 || lim < est || web < lim {
		t.Errorf("want the established row, then the limit, then the rule:\n%s", text)
	}
	over := chain(t, o, "pclo_WAN.LAN")
	has(t, over, "update @pclo_WAN.LAN_v4 { ip saddr timeout 60s counter }")
	has(t, over, "update @pclo_WAN.LAN_v6 { ip6 saddr and ffff:ffff:ffff:ffff:: timeout 60s counter }")
	has(t, over, `counter name "p_WAN.LAN.source-connection-limit" drop`)
	hasNot(t, over, "reject")
	hasNot(t, over, " log ")
	if d := setDecl(o, "pcl_WAN.LAN_1024_64_65536_v6"); !strings.Contains(d, "flags dynamic;") || !strings.Contains(d, "size 65536;") {
		t.Errorf("the IPv6 set: %q", d)
	}
	if d := setDecl(o, "pclo_WAN.LAN_v4"); !strings.Contains(d, "size 4096;") || !strings.Contains(d, "timeout 60s;") {
		t.Errorf("the view's set: %q", d)
	}
	// Controls.
	hasNot(t, chain(t, o, "pair_LAN.WAN"), "ct count")
	hasNot(t, chain(t, compile(t, limitRows(false, nil)), "pair_WAN.LAN"), "ct count")
}

// Each setting reaches the lines: a count, both prefixes, one family, reject, a log, the set's size
// and a drop when it's full; and off, and a stateless pair, write none.
func TestSourceLimitSettings(t *testing.T) {
	o := compile(t, limitRows(false, map[string]any{
		"source-connection-limit": "50", "source-connection-limit-ipv4-prefix": 24, "source-connection-limit-ipv6-prefix": 56,
		"source-connection-limit-action": "reject", "source-connection-limit-log": true, "source-connection-limit-size": 2048,
		"source-connection-limit-when-full": "drop", "log-default-rate": "3/second",
	}))
	text := chain(t, o, "pair_WAN.LAN")
	has(t, text, "ct state new add @pcl_WAN.LAN_50_24_2048_v4 { ip saddr and 255.255.255.0 ct count over 50 } goto pclo_WAN.LAN")
	has(t, text, "ct state new add @pcl_WAN.LAN_50_56_2048_v6 { ip6 saddr and ffff:ffff:ffff:ff00:: ct count over 50 } goto pclo_WAN.LAN")
	has(t, text, `ct state new ip6 saddr and ffff:ffff:ffff:ff00:: != @pcl_WAN.LAN_50_56_2048_v6 counter name "p_WAN.LAN.source-connection-limit-untracked" drop`)
	over := chain(t, o, "pclo_WAN.LAN")
	has(t, over, `meta l4proto tcp counter name "p_WAN.LAN.source-connection-limit" reject with tcp reset`)
	has(t, over, `counter name "p_WAN.LAN.source-connection-limit" reject with icmpx type admin-prohibited`)
	has(t, over, `limit rate 3/second`)
	has(t, over, `prefix "fw:WAN>LAN:source-connection-limit "`)
	if d := setDecl(o, "pcl_WAN.LAN_50_24_2048_v4"); !strings.Contains(d, "size 2048;") {
		t.Errorf("the set's size: %q", d)
	}

	o = compile(t, limitRows(false, map[string]any{"source-connection-limit": "50", "source-connection-limit-family": "ipv6"}))
	text = chain(t, o, "pair_WAN.LAN")
	has(t, text, "ip6 saddr and ffff:ffff:ffff:ffff:: ct count over 50")
	hasNot(t, text, "ip saddr ct count")

	hasNot(t, chain(t, compile(t, limitRows(true, map[string]any{"source-connection-limit": "none"})), "pair_WAN.LAN"), "ct count")
	hasNot(t, chain(t, compile(t, limitRows(true, map[string]any{"tracking": "stateless"})), "pair_WAN.LAN"), "ct count")
	// The control: the same row with the default on the tagged zone has the limit.
	has(t, chain(t, compile(t, limitRows(true, map[string]any{})), "pair_WAN.LAN"), "ct count over 1024")
}

// An element keeps the limit it was made with (measured on 6.18.60), so a new count or prefix has to
// be a new set, on a pair and on a rule's connection-limit; the control is the same limit, the same set.
func TestANewLimitIsANewSet(t *testing.T) {
	a := setDecl(compile(t, limitRows(false, map[string]any{"source-connection-limit": "50"})), "pcl_WAN.LAN_50_32_65536_v4")
	b := setDecl(compile(t, limitRows(false, map[string]any{"source-connection-limit": "60"})), "pcl_WAN.LAN_50_32_65536_v4")
	if a == "" || b != "" {
		t.Errorf("count 50's set at 50: %q, and at 60: %q", a, b)
	}
	for _, c := range []struct{ a, b string }{{"2", "3"}, {"2,24,64", "2,16,64"}, {"2,24,64", "2,24,56"}} {
		fam := 4
		if strings.HasSuffix(c.a, "64") && strings.HasSuffix(c.b, "56") {
			fam = 6
		}
		if RuleConnLimitSet("r1", c.a, fam) == RuleConnLimitSet("r1", c.b, fam) {
			t.Errorf("%s and %s share a set: %s", c.a, c.b, RuleConnLimitSet("r1", c.a, fam))
		}
		if RuleConnLimitSet("r1", c.a, fam) != RuleConnLimitSet("r1", c.a, fam) {
			t.Error("the same limit, another set")
		}
	}
	o := compile(t, rule(map[string]any{"from": "LAN", "to": "WAN", "connection-limit": "3,24,64", "action": "drop", "name": "cl"}))
	text := chain(t, o, "pair_LAN.WAN")
	has(t, text, "ip saddr and 255.255.255.0 ct count over 3 }")
	has(t, text, "_3_24_v4 {")
	has(t, text, "_3_64_v6 {")
}

// A-835: a pair from a zone with role=wan gets the default per-source rate, ahead of the count, after
// the established row and ahead of its rules, in a timed set whose name has the rate, burst, prefix and
// size. The controls: the pair the other way, and the same pair with WAN not tagged, get none.
func TestWANPairsGetTheDefaultSourceRate(t *testing.T) {
	o := compile(t, limitRows(true, nil))
	text := chain(t, o, "pair_WAN.LAN")
	n, unit, burst, ok := fw.ParseConnRate(fw.DefaultWANConnRate)
	if !ok {
		t.Fatalf("the default %q doesn't parse", fw.DefaultWANConnRate)
	}
	rate := fmt.Sprintf("limit rate over %d/%s burst %d packets", n, unit, burst)
	set4 := fmt.Sprintf("pcr_WAN.LAN_%d%c_%d_32_65536_v4", n, unit[0], burst)
	set6 := fmt.Sprintf("pcr_WAN.LAN_%d%c_%d_64_65536_v6", n, unit[0], burst)
	v4 := "ct state new update @" + set4 + " { ip saddr " + rate + " } goto pcro_WAN.LAN"
	v6 := "ct state new update @" + set6 + " { ip6 saddr and ffff:ffff:ffff:ffff:: " + rate + " } goto pcro_WAN.LAN"
	has(t, text, v4)
	has(t, text, v6)
	has(t, text, `ct state new ip saddr != @`+set4+` counter name "p_WAN.LAN.source-connection-rate-untracked" comment`)
	est, rl, cl, web := strings.Index(text, "ct state established"), strings.Index(text, v4), strings.Index(text, "ct count over 1024"), strings.Index(text, "th dport 80")
	if est < 0 || rl < est || cl < rl || web < cl {
		t.Errorf("want the established row, then the rate, then the count, then the rule:\n%s", text)
	}
	over := chain(t, o, "pcro_WAN.LAN")
	has(t, over, "update @pcro_WAN.LAN_v4 { ip saddr timeout 60s counter }")
	has(t, over, "update @pcro_WAN.LAN_v6 { ip6 saddr and ffff:ffff:ffff:ffff:: timeout 60s counter }")
	has(t, over, `counter name "p_WAN.LAN.source-connection-rate" drop`)
	hasNot(t, over, "reject")
	hasNot(t, over, " log ")
	if d := setDecl(o, set6); !strings.Contains(d, "flags dynamic, timeout;") || !strings.Contains(d, "timeout 60s;") || !strings.Contains(d, "size 65536;") {
		t.Errorf("the IPv6 set: %q", d)
	}
	// Controls.
	hasNot(t, chain(t, o, "pair_LAN.WAN"), "limit rate over")
	hasNot(t, chain(t, compile(t, limitRows(false, nil)), "pair_WAN.LAN"), "limit rate over")
}

// Each of the rate's settings reaches the lines: the rate and burst, both prefixes, one family, reject,
// a log, the set's size and a drop when it's full; a rate with no burst gets one unit's worth, and a
// slow one a timeout long enough to refill; off, and a stateless pair, write none.
func TestSourceRateSettings(t *testing.T) {
	o := compile(t, limitRows(false, map[string]any{
		"source-connection-rate": "20/second:40", "source-connection-rate-ipv4-prefix": 24, "source-connection-rate-ipv6-prefix": 56,
		"source-connection-rate-action": "reject", "source-connection-rate-log": true, "source-connection-rate-size": 2048,
		"source-connection-rate-when-full": "drop", "log-default-rate": "3/second",
	}))
	text := chain(t, o, "pair_WAN.LAN")
	has(t, text, "ct state new update @pcr_WAN.LAN_20s_40_24_2048_v4 { ip saddr and 255.255.255.0 limit rate over 20/second burst 40 packets } goto pcro_WAN.LAN")
	has(t, text, "ct state new update @pcr_WAN.LAN_20s_40_56_2048_v6 { ip6 saddr and ffff:ffff:ffff:ff00:: limit rate over 20/second burst 40 packets } goto pcro_WAN.LAN")
	has(t, text, `ct state new ip6 saddr and ffff:ffff:ffff:ff00:: != @pcr_WAN.LAN_20s_40_56_2048_v6 counter name "p_WAN.LAN.source-connection-rate-untracked" drop`)
	hasNot(t, text, "ct count")
	over := chain(t, o, "pcro_WAN.LAN")
	has(t, over, `meta l4proto tcp counter name "p_WAN.LAN.source-connection-rate" reject with tcp reset`)
	has(t, over, `counter name "p_WAN.LAN.source-connection-rate" reject with icmpx type admin-prohibited`)
	has(t, over, `limit rate 3/second`)
	has(t, over, `prefix "fw:WAN>LAN:source-connection-rate "`)
	if d := setDecl(o, "pcr_WAN.LAN_20s_40_24_2048_v4"); !strings.Contains(d, "size 2048;") {
		t.Errorf("the set's size: %q", d)
	}

	o = compile(t, limitRows(false, map[string]any{"source-connection-rate": "30/minute", "source-connection-rate-family": "ipv6"}))
	text = chain(t, o, "pair_WAN.LAN")
	has(t, text, "update @pcr_WAN.LAN_30m_30_64_65536_v6 { ip6 saddr and ffff:ffff:ffff:ffff:: limit rate over 30/minute burst 30 packets }")
	hasNot(t, text, "ip saddr limit rate")
	// 30 a minute takes 60 s to refill a burst of 30, so its entries are kept a second longer.
	if d := setDecl(o, "pcr_WAN.LAN_30m_30_64_65536_v6"); !strings.Contains(d, "timeout 61s;") {
		t.Errorf("a slow rate's set: %q", d)
	}

	hasNot(t, chain(t, compile(t, limitRows(true, map[string]any{"source-connection-rate": "none"})), "pair_WAN.LAN"), "limit rate over")
	hasNot(t, chain(t, compile(t, limitRows(true, map[string]any{"tracking": "stateless"})), "pair_WAN.LAN"), "limit rate over")
	// The rate off leaves the count, and the count off leaves the rate.
	has(t, chain(t, compile(t, limitRows(true, map[string]any{"source-connection-rate": "none"})), "pair_WAN.LAN"), "ct count over 1024")
	has(t, chain(t, compile(t, limitRows(true, map[string]any{"source-connection-limit": "none"})), "pair_WAN.LAN"), "limit rate over")
}

// A source's element keeps the rate it was made with, so a new rate, burst, prefix or size is a new
// set; the control is the same rate, the same set.
func TestANewRateIsANewSet(t *testing.T) {
	name := func(v string, more ...string) string {
		pol := map[string]any{"source-connection-rate": v}
		if len(more) > 0 {
			pol["source-connection-rate-ipv4-prefix"] = 24
		}
		o := compile(t, limitRows(false, pol))
		for _, s := range o.Sets {
			if strings.HasPrefix(s.Name, "pcr_") && strings.HasSuffix(s.Name, "_v4") {
				return s.Name
			}
		}
		return ""
	}
	base := name("20/second:40")
	if base == "" || base != name("20/second:40") {
		t.Fatalf("the same rate, another set: %q", base)
	}
	for _, other := range []string{name("21/second:40"), name("20/second:41"), name("20/minute:40"), name("20/second:40", "24")} {
		if other == base {
			t.Errorf("%s shared by another rate", base)
		}
	}
}
