package routing_test

import (
	"fmt"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// scaleConfig is one address and n static routes, each to its own /24 (or /64) by one gateway.
func scaleConfig(t testing.TB, n int, v6 bool) (*schema.Registry, *schema.Config) {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	put := func(b *schema.Builder, path string, i int, f map[string]any) {
		o := reg.Object(path)
		row := schema.NewRow(fmt.Sprintf("01J%023d", i), "")
		for name, v := range f {
			val, err := o.Field(name).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", path, name, err)
			}
			row = row.With(name, val)
		}
		b.Put(path, row)
	}
	b := schema.EmptyConfig().Edit()
	if v6 {
		put(b, "/ipv6/address", 0, map[string]any{"address": "2001:db8::2/64", "interface": "wan"})
	} else {
		put(b, "/ip/address", 0, map[string]any{"address": "198.51.100.2/24", "interface": "wan"})
	}
	for i := 1; i <= n; i++ {
		f := map[string]any{"gateway": []any{"198.51.100.1"}, "dst-address": fmt.Sprintf("10.%d.%d.0/24", i/250, i%250)}
		if v6 {
			f = map[string]any{"gateway": []any{"2001:db8::1"}, "dst-address": fmt.Sprintf("2001:db8:%x::/48", i)}
		}
		if v6 {
			put(b, "/ipv6/route", i, f)
		} else {
			put(b, "/ip/route", i, f)
		}
	}
	return reg, b.Done()
}

func validateTime(reg *schema.Registry, cfg *schema.Config) time.Duration {
	start := time.Now()
	schema.ValidateRows(reg, cfg)
	schema.ValidateConfig(reg, cfg, cfg, "")
	return time.Since(start)
}

// Validation of N static routes grows in step with N, not with its square. Doubling the
// routes may take a little over double the time; it took four times as long (1.1 s for 2,000).
func TestRouteValidationScales(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		reg, c1 := scaleConfig(t, 1000, v6)
		_, c2 := scaleConfig(t, 4000, v6)
		validateTime(reg, c1) // warm
		var t1, t2 time.Duration
		for i := 0; i < 3; i++ { // the least of three, against noise
			if d := validateTime(reg, scaleConfig2(c1)); t1 == 0 || d < t1 {
				t1 = d
			}
			if d := validateTime(reg, scaleConfig2(c2)); t2 == 0 || d < t2 {
				t2 = d
			}
		}
		t.Logf("v6=%v 1000 routes %v, 4000 routes %v (ratio %.1f)", v6, t1, t2, float64(t2)/float64(t1))
		// Four times the routes: linear is about 4, quadratic about 16.
		if float64(t2) > 8*float64(t1) {
			t.Errorf("v6=%v: 4000 routes took %v and 1000 took %v, which is more than linear", v6, t2, t1)
		}
	}
}

// scaleConfig2 is the same config with nothing derived from it yet, as each validation of a commit
// gets a config of its own.
func scaleConfig2(c *schema.Config) *schema.Config { return c.Edit().Done() }

func ruleConfig(t testing.TB, n int) (*schema.Registry, *schema.Config) {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	o := reg.Object("/routing/rule")
	for i := 1; i <= n; i++ {
		row := schema.NewRow(fmt.Sprintf("01J%023d", i), fmt.Sprintf("a%05d", i))
		set := map[string]any{"table": "main", "src-address": fmt.Sprintf("10.%d.%d.0/24", i/250, i%250)}
		if i%2 == 0 {
			set = map[string]any{"table": "main", "src-address": fmt.Sprintf("2001:db8:%x::/48", i)}
		}
		for name, v := range set {
			val, err := o.Field(name).Type.Normalize(v)
			if err != nil {
				t.Fatal(err)
			}
			row = row.With(name, val)
		}
		b.Put("/routing/rule", row)
	}
	return reg, b.Done()
}

// The same for rules, which each looked at every rule before them.
func TestRuleValidationScales(t *testing.T) {
	reg, c1 := ruleConfig(t, 500)
	_, c2 := ruleConfig(t, 2000)
	var t1, t2 time.Duration
	for i := 0; i < 3; i++ {
		if d := validateTime(reg, scaleConfig2(c1)); t1 == 0 || d < t1 {
			t1 = d
		}
		if d := validateTime(reg, scaleConfig2(c2)); t2 == 0 || d < t2 {
			t2 = d
		}
	}
	t.Logf("500 rules %v, 2000 rules %v (ratio %.1f)", t1, t2, float64(t2)/float64(t1))
	if float64(t2) > 8*float64(t1) {
		t.Errorf("2000 rules took %v and 500 took %v, which is more than linear", t2, t1)
	}
}
