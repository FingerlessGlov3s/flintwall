package pools

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/wan"
)

// A-4005: the pool's waiting alert is kept from the running config's Prepare alone. A
// candidate with nothing waiting, prepared between two builds of the running config, leaves the
// alert; the control is the candidate prepared as the running one, which clears it.
func TestACandidatesPrepareLeavesThePoolAlert(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	cfg := func(rows map[string][]map[string]any) *schema.Config {
		b := schema.EmptyConfig().Edit()
		i := 0
		for path, list := range rows {
			for _, f := range list {
				x := schema.NewRow("01J0000000000000000000000"+string(rune('A'+i)), "")
				i++
				for k, v := range f {
					nv, err := reg.Object(path).Field(k).Type.Normalize(v)
					if err != nil {
						t.Fatal(err)
					}
					x = x.With(k, nv)
				}
				b.Put(path, x)
			}
		}
		return b.Done()
	}
	pool := map[string]any{"name": "isp", "prefix": "2001:db8:a00:10::/60"}
	waiting := cfg(map[string][]map[string]any{"/ipv6/pool": {pool},
		"/ipv6/address": {{"address": "::1/64", "interface": "lan1", "from-pool": "isp", "subnet-id": "ff"}}})
	fits := cfg(map[string][]map[string]any{"/ipv6/pool": {pool},
		"/ipv6/address": {{"address": "::1/64", "interface": "lan1", "from-pool": "isp", "subnet-id": "1"}}})
	s := New(wan.New(reg, slog.New(slog.DiscardHandler), func() time.Time { return time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC) }))
	prep := func(c *schema.Config, running bool) int {
		s.Prepare(context.Background(), &schema.Effective{Registry: reg, Config: c, Running: running})
		return len(s.Alerts(context.Background(), nil))
	}
	if n := prep(waiting, true); n != 1 {
		t.Fatalf("the control: a piece outside its pool raises %d alerts, want 1", n)
	}
	if n := prep(fits, false); n != 1 {
		t.Errorf("a candidate's Prepare cleared the running config's alert (%d)", n)
	}
	if n := prep(fits, true); n != 0 {
		t.Errorf("the control: the running config with nothing waiting keeps %d alerts", n)
	}
}
