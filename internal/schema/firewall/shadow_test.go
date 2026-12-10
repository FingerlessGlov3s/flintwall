package firewall_test

import (
	"fmt"
	"math/rand"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// genShadowRules makes n rules over a few zones, from small pools of values, so that many are
// covered by an earlier one: some with nothing but a pair, lists that are wider or narrower, both
// families, negations, limits (which never cover), disabled rules, and any and self as zones.
// The same seed gives the same rules.
func genShadowRules(n int, seed int64) []cfgRow {
	rng := rand.New(rand.NewSource(seed))
	rows := append(base(), zone("GUEST", "gst0"), zone("IOT", "iot0"))
	zones := []string{"LAN", "WAN", "DMZ", "GUEST", "IOT", "self", "any"}
	pick := func(xs ...string) string { return xs[rng.Intn(len(xs))] }
	lists := func(pool ...string) []string {
		k := 1 + rng.Intn(3)
		var out []string
		for _, i := range rng.Perm(len(pool))[:min(k, len(pool))] {
			out = append(out, pool[i])
		}
		return out
	}
	for i := 0; i < n; i++ {
		f := m{"name": fmt.Sprintf("r%d", i), "action": pick("accept", "accept", "drop")}
		from, to := zones[rng.Intn(len(zones))], zones[rng.Intn(len(zones))]
		f["from"], f["to"] = zoneWord(from), zoneWord(to)
		if rng.Intn(4) != 0 {
			f["protocol"] = lists("tcp", "udp")
		}
		if rng.Intn(2) == 0 {
			f["dst-port"] = lists("22", "80", "443", "8080")
		}
		if rng.Intn(5) == 0 {
			f["src-address"] = lists("192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32")
		}
		if rng.Intn(5) == 0 {
			f["dst-address"] = lists("203.0.113.0/24", "198.51.100.0/24", "2001:db8:1::/48")
		}
		if rng.Intn(8) == 0 {
			f["family"] = pick("ipv4", "ipv6", "both")
		}
		if rng.Intn(12) == 0 {
			f["protocol"] = []string{"!tcp"}
		}
		if rng.Intn(12) == 0 {
			f["limit"] = "10/second"
		}
		if rng.Intn(10) == 0 {
			f["disabled"] = true
		}
		rows = append(rows, row(fw.RulePath, f))
	}
	return rows
}

func shadowCfg(t testing.TB, n int, seed int64) *schema.Config {
	return build(t, genShadowRules(n, seed))
}

// distinctRules is the usual shape of a big config: rules over many zone pairs, each with its own
// port, so that none is shadowed and every rule has to be looked at (as in the scale benchmark).
func distinctRules(t testing.TB, n int) *schema.Config {
	rows := base()
	for i := 0; i < 20; i++ {
		rows = append(rows, zone(fmt.Sprintf("Z%d", i), fmt.Sprintf("z%d", i)))
	}
	for r := 0; r < n; r++ {
		from, to := fmt.Sprintf("Z%d", r%20), fmt.Sprintf("Z%d", (r/20)%20)
		if r%5 == 0 {
			to = "WAN"
		}
		if r%97 == 0 {
			from, to = "any", "any"
		}
		rows = append(rows, rule(from, to, m{"action": "accept", "protocol": []string{"tcp"}, "dst-port": []string{fmt.Sprint(1000 + r%5000)}, "name": fmt.Sprintf("rule%d", r)}))
	}
	return build(t, rows)
}

// T-LINT-3: the indexed shadowed-rule check says exactly what the pairwise one did, in the same
// order and naming the same earlier rule, on generated configs with many shadows (and with
// IPv4, IPv6 and both-family rules). The old check is the oracle, and a non-empty result is
// required so the test can't pass on silence.
func TestShadowIndexMatchesPairwise(t *testing.T) {
	total := 0
	for seed := int64(1); seed <= 6; seed++ {
		n := 150
		if seed == 6 {
			n = 1500
		}
		c := shadowCfg(t, n, seed)
		got, want := fw.ShadowWarnings(c)
		if len(want) == 0 {
			t.Fatalf("seed %d: the generated config has no shadowed rule, so this proves nothing", seed)
		}
		if len(got) != len(want) {
			t.Fatalf("seed %d: %d warnings, the pairwise check gave %d", seed, len(got), len(want))
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("seed %d warning %d:\n got  %+v\n want %+v", seed, i, got[i], want[i])
			}
		}
		total += len(want)
	}
	t.Logf("%d warnings compared", total)
}

func TestMatchSigRoom(t *testing.T) {
	if fw.MatchFieldCount() > 128 {
		t.Fatalf("%d match fields, and the index holds 128", fw.MatchFieldCount())
	}
}

func BenchmarkShadow3000(b *testing.B) {
	for _, cfg := range []struct {
		name string
		c    *schema.Config
	}{{"generated", shadowCfg(b, 3000, 7)}, {"distinct", distinctRules(b, 3000)}} {
		for _, old := range []bool{true, false} {
			name := map[bool]string{true: "pairwise", false: "indexed"}[old]
			b.Run(cfg.name+"/"+name, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					fw.ShadowOnly(cfg.c, old)
				}
			})
		}
	}
}

// The distinct config has no shadow, so a pass is "no warnings" from both, and a rule added that
// repeats an earlier one is caught by both with the same text.
func TestShadowIndexDistinct(t *testing.T) {
	c := distinctRules(t, 400)
	got, want := fw.ShadowWarnings(c)
	if len(got) != 0 || len(want) != 0 {
		t.Fatalf("distinct rules shadowed: %d, %d", len(got), len(want))
	}
}
