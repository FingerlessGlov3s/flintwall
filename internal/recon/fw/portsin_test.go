package fw

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// A-710: what set-ports left for a service counts only while its owner is still who set it and,
// for an addon, while the addon's row runs it. Otherwise the service has no ports and matches
// nothing, so a disabled addon's forwarded port closes. Each closing case has its open control.
func TestServicePortsFollowTheOwner(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	cfg := func(owner string, addon map[string]any) *schema.Config {
		b := schema.EmptyConfig().Edit()
		put := func(path, id string, f map[string]any) {
			row := schema.NewRow(id, "")
			for k, v := range f {
				val, err := reg.Object(path).Field(k).Type.Normalize(v)
				if err != nil {
					t.Fatalf("%s %s: %v", path, k, err)
				}
				row = row.With(k, val)
			}
			b.Put(path, row)
		}
		svc := map[string]any{"name": "vpn-port", "protocol": []any{"tcp", "udp"}}
		if owner != "" {
			svc["owner"] = owner
		}
		put(fwschema.ServicePath, "01J0000000000000000000SV01", svc)
		if addon != nil {
			put("/system/addon", "01J0000000000000000000AD01", addon)
		}
		return b.Done()
	}
	a := &Aliases{st: aliasStore{Services: map[string]ServiceState{"vpn-port": {Ports: []string{"41000"}, Who: "addon:vpn-manager"}}}}
	running := map[string]any{"name": "vpn-manager", "disabled": false}
	for _, c := range []struct {
		name string
		c    *schema.Config
		open bool
	}{
		{"the addon runs: open", cfg("addon:vpn-manager", running), true},
		{"the addon is disabled", cfg("addon:vpn-manager", map[string]any{"name": "vpn-manager", "disabled": true}), false},
		{"the addon's row says nothing of disabled, which is yes", cfg("addon:vpn-manager", map[string]any{"name": "vpn-manager"}), false},
		{"the addon has no row", cfg("addon:vpn-manager", nil), false},
		{"the service went to another owner", cfg("addon:other", running), false},
		{"the service is no one's now", cfg("", running), false},
	} {
		ports, ok := a.PortsIn(c.c)("vpn-port")
		if !ok {
			t.Errorf("%s: not dynamic", c.name)
			continue
		}
		if got := slices.Contains(ports, "41000"); got != c.open {
			t.Errorf("%s: ports %v, want open=%v", c.name, ports, c.open)
		}
	}
	// An owner that isn't an addon keeps what it set while it owns the service.
	b := &Aliases{st: aliasStore{Services: map[string]ServiceState{"vpn-port": {Ports: []string{"41000"}, Who: "script:x"}}}}
	if ports, _ := b.PortsIn(cfg("script:x", nil))("vpn-port"); !slices.Contains(ports, "41000") {
		t.Errorf("a non-addon owner's ports: %v", ports)
	}
	// A service nothing was set for isn't overridden: its own ports stand.
	if _, ok := a.PortsIn(cfg("addon:vpn-manager", running))("other"); ok {
		t.Error("a service with no set-ports is overridden")
	}
}
