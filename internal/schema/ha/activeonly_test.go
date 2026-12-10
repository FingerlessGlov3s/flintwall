package ha_test

import (
	"testing"

	"flintwall.org/flintwall/internal/ha/hatest"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ha"
)

// The HA subsystem's claim is on each active-only row's disabled, and only while HA is on.
func TestActiveOnlyClaims(t *testing.T) {
	const ppp = "01J000000000000000000PPP01"
	rows := hatest.Pair().Set("/system/ha", hatest.M{"active-only": []any{"/interface/pppoe-client:wan", "/ipv6/nd:lan0"}}).
		With(hatest.Row{Path: "/interface/pppoe-client", ID: ppp, Fields: hatest.M{"name": "wan", "interface": "wan0", "user": "u"}},
			hatest.Row{Path: "/interface/pppoe-client", Fields: hatest.M{"name": "other", "interface": "wan1", "user": "u"}},
			hatest.Row{Path: "/ipv6/nd", Fields: hatest.M{"interface": "lan0"}})
	_, cfg := rows.Config(t)
	r, _ := cfg.Row(ha.Path, schema.SingletonID)
	claims := ha.HA.GrantsIn(r, cfg)
	if len(claims) != 2 {
		t.Fatalf("claims: %+v", claims)
	}
	if c := claims[0]; c.Owner != ha.ActiveOnlyOwner || c.Path != "/interface/pppoe-client" || c.ID != ppp || c.Fields[0] != "disabled" || !c.Overlay {
		t.Errorf("the PPPoE claim: %+v", c)
	}
	// The control: HA off, no claims.
	_, off := rows.Set("/system/ha", hatest.M{"disabled": true}).Config(t)
	r, _ = off.Row(ha.Path, schema.SingletonID)
	if c := ha.HA.GrantsIn(r, off); len(c) != 0 {
		t.Errorf("HA off still claims: %+v", c)
	}
}
