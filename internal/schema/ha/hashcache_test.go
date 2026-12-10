package ha_test

import (
	"fmt"
	"testing"

	"flintwall.org/flintwall/internal/ha/hatest"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ha"
)

// withZones is cfg with n more zone rows of two fields each: a shared object and a firewall one.
func withZones(tb testing.TB, reg *schema.Registry, cfg *schema.Config, n int) *schema.Config {
	tb.Helper()
	b := cfg.Edit()
	o := reg.Object("/firewall/zone")
	for i := 0; i < n; i++ {
		name, err := o.Field("name").Type.Normalize(fmt.Sprintf("zone%05d", i))
		if err != nil {
			tb.Fatal(err)
		}
		b.Put("/firewall/zone", schema.NewRow(schema.NewID(), "").With("name", name))
	}
	return b.Done()
}

// What one heartbeat of a config primary computes: the shared hash twice and the ruleset's once.
func BenchmarkHeartbeatHashes(b *testing.B) {
	for _, n := range []int{2000, 20000} {
		reg, cfg := hatest.Pair().Config(b)
		cfg = withZones(b, reg, cfg, n)
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				ha.SharedHash(reg, cfg)
				ha.RulesetHash(reg, cfg)
				ha.SharedHash(reg, cfg)
			}
		})
	}
}

// A config's hashes are made once, and are those of the config they were asked of: a changed config
// changes them, the same config gives the same, and a different config of the same size does not
// take another's.
func TestHashesFollowTheConfig(t *testing.T) {
	reg, cfg := hatest.Pair().Config(t)
	a := withZones(t, reg, cfg, 3)
	b := withZones(t, reg, cfg, 3) // other row ids
	if ha.SharedHash(reg, a) != ha.SharedHash(reg, a) || ha.RulesetHash(reg, a) != ha.RulesetHash(reg, a) {
		t.Fatal("the same config hashed two ways")
	}
	if ha.SharedHash(reg, a) == ha.SharedHash(reg, b) || ha.RulesetHash(reg, a) == ha.RulesetHash(reg, b) {
		t.Error("two different configs share a hash")
	}
	if ha.SharedHash(reg, a) == ha.SharedHash(reg, cfg) {
		t.Error("a config with more rows has the hash of the one without")
	}
	// A cache that never evicts would hold every config of a long-running core.
	for i := 0; i < 50; i++ {
		ha.SharedHash(reg, withZones(t, reg, cfg, 1))
	}
	if n := ha.HashCacheSize(); n > 16 {
		t.Errorf("the cache holds %d configs", n)
	}
}
