package netdev

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// A route with ha-role is in the kernel only on that role, on both families: held otherwise.
func TestHARoleRoutes(t *testing.T) {
	for _, dst := range []string{"0.0.0.0/0", "::/0"} {
		gw := "198.51.100.1"
		if dst == "::/0" {
			gw = "fe80::1"
		}
		r := spec(dst, 1000, 0, 0, hop(gw, "wan"))
		r.HARole = "standby"
		for _, c := range []struct {
			role, want string
		}{{"standby", ""}, {"active", "held: ha-role standby"}, {"", "held: ha-role standby"}} {
			w := emptyWorld()
			w.HARole = c.role
			if got := newResolver(&RoutesDesired{Routes: []RouteSpec{r}}, w).resolve(&r).Reason; got != c.want {
				t.Errorf("%s on %q: %q, want %q", dst, c.role, got, c.want)
			}
		}
		// The control: no ha-role, installed whatever the role.
		plain := spec(dst, 1000, 0, 0, hop(gw, "wan"))
		w := emptyWorld()
		w.HARole = "active"
		if got := newResolver(&RoutesDesired{Routes: []RouteSpec{plain}}, w).resolve(&plain).Reason; got != "" {
			t.Errorf("%s with no ha-role: %q", dst, got)
		}
	}
}

// Desired sets ha-role only on a pair: with HA off it's ignored.
func TestHARoleOnlyOnAPair(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{true, false} {
		b := schema.EmptyConfig().Edit()
		norm := func(path, f string, v any) schema.Value {
			x, err := reg.Object(path).Field(f).Type.Normalize(v)
			if err != nil {
				t.Fatal(err)
			}
			return x
		}
		b.Put("/system/ha", schema.NewRow(schema.SingletonID, "").With("disabled", norm("/system/ha", "disabled", !on)))
		b.Put("/ip/route", schema.NewRow("01J0000000000000000000RT01", "").With("dst-address", norm("/ip/route", "dst-address", "0.0.0.0/0")).
			With("gateway", norm("/ip/route", "gateway", []any{"198.51.100.1"})).With("ha-role", norm("/ip/route", "ha-role", "active")))
		e := &schema.Effective{Registry: reg, Config: b.Done()}
		if got := haEnabled(e); got != on {
			t.Fatalf("haEnabled %v with enabled=%v", got, on)
		}
	}
}
