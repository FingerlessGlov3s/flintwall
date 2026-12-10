package fw

import (
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/listeners"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// What the simulator and the listener exposure say follows a trigger's hold on a rule, as
// the compiled ruleset does. The expected exposure is written from the rule by hand: an accept to
// tcp 8080 from LAN exposes the socket to LAN when it is in force and to nothing when it isn't. The
// controls are the same configs with no hold, so a hold that did nothing would fail one of them.
func TestExposureFollowsHolds(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	lk := Lookup{Alias: func(string, netip.Addr) AliasAnswer { return AliasAnswer{} }}
	w := listenWorld()
	hold := func(c *schema.Config, off bool) *schema.Effective {
		v, err := reg.Object(fwschema.RulePath).Field("disabled").Type.Normalize(off)
		if err != nil {
			t.Fatal(err)
		}
		fields := map[schema.RowKey]map[string]schema.LayerValue{}
		for _, r := range c.Rows(fwschema.RulePath) {
			fields[schema.RowKey{Path: fwschema.RulePath, ID: r.ID}] = map[string]schema.LayerValue{"disabled": {Value: v, Owner: "trigger"}}
		}
		return &schema.Effective{Registry: reg, Config: c, Managed: schema.Layer{Fields: fields}}
	}
	for _, s := range []struct{ name, addr string }{{"IPv4", "0.0.0.0"}, {"IPv6", "::"}} {
		sock := listeners.Socket{Proto: "tcp", Addr: netip.MustParseAddr(s.addr), Port: 8080}
		for _, c := range []struct {
			name      string
			cfgOff    bool
			held      *bool
			wantExpos string
		}{
			{"control: rule on in config", false, nil, "LAN"},
			{"control: rule off in config", true, nil, ""},
			{"config off, a hold turns it on", true, ptr(false), "LAN"},
			{"config on, a hold turns it off", false, ptr(true), ""},
		} {
			cfg := mustConfig(t, map[string][]map[string]any{
				fwschema.ZonePath: {{"name": "LAN", "interfaces": []string{"lan0"}}, {"name": "WAN", "interfaces": []string{"wan0"}, "role": "wan"}},
				fwschema.RulePath: {{"name": "lan-8080", "from": "LAN", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"8080"}, "disabled": c.cfgOff}},
			})
			use := cfg
			if c.held != nil {
				use = hold(cfg, *c.held).HeldConfig()
			}
			got := ExposureOf(use, nil, sock, w, lk).Exposed
			want := []string(nil)
			if c.wantExpos != "" {
				want = []string{c.wantExpos}
			}
			if len(got) != len(want) || len(got) == 1 && got[0] != want[0] {
				t.Errorf("%s, %s: exposed to %v, want %v", s.name, c.name, got, want)
			}
		}
	}
}

func ptr[T any](v T) *T { return &v }
