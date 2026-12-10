package netdev

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// N-1. Building a rule set compared each rule with every earlier one, rebuilding the key of each.
// The digest is of every rule's key in order, taken from the code before the change (both
// families, source and destination selectors, lookup-only rules with their blackholes, and rows
// that name a service), so the change must give the same rule set.
const tblID = "01J000000000000000000000T1"

func rulesConfig(t testing.TB, n int) *schema.Effective {
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/routing/table", row(t, o["/routing/table"], tblID, map[string]any{"name": "vpn"}))
		for i := 0; i < n; i++ {
			f := map[string]any{"action": "blackhole"}
			switch i % 6 {
			case 0:
				f["src-address"] = fmt.Sprintf("192.0.2.%d/32", i%250)
			case 1:
				f["dst-address"] = fmt.Sprintf("2001:db8:%x::/48", i)
			case 2:
				f["action"] = "lookup-only-in-table"
				f["table"] = tblID
				f["src-address"] = fmt.Sprintf("198.51.100.%d/32", i%250)
			case 3:
				f["family"] = "ipv6"
				f["src-address"] = fmt.Sprintf("2001:db8:ffff:%x::/64", i)
			case 4:
				f["before-vrf"] = true
				f["dst-address"] = fmt.Sprintf("203.0.113.%d/32", i%250)
			}
			r := row(t, o["/routing/rule"], fmt.Sprintf("01J%023d", i), f)
			r.Pos = fmt.Sprintf("%08d", i)
			b.Put("/routing/rule", r)
		}
	})
	e.IDs = map[schema.PoolName]map[string]uint32{schema.PoolTable: {tblID: 1001}}
	return e
}

func rulesDigest(t testing.TB, n int) (string, int, time.Duration) {
	s := &Rules{k: &Kernel{}}
	t0 := time.Now()
	d, err := s.Desired(rulesConfig(t, n))
	el := time.Since(t0)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	rules := d.(*RulesDesired).Rules
	for i := range rules {
		fmt.Fprintln(h, rules[i].Key())
	}
	return hex.EncodeToString(h.Sum(nil)), len(rules), el
}

func TestRuleSetIsTheSameAfterTheDedupeChange(t *testing.T) {
	got, n, el := rulesDigest(t, 1200)
	t.Logf("%d rules built in %v", n, el)
	const want = "1445457ea000b81ace368b908d7aa2cfd83f3354c4df18cf16a9cfd31db1937c"
	if got != want {
		t.Errorf("digest of %d rules is %s, want %s", n, got, want)
	}
}

func BenchmarkRuleSetBuild(b *testing.B) {
	for _, n := range []int{1000, 4000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			e := rulesConfig(b, n)
			s := &Rules{k: &Kernel{}}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := s.Desired(e); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
