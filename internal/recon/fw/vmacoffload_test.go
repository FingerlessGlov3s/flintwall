package fw

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// A-3176: the flowtable holds each virtual-MAC macvlan that exists, with its parent, as the hosts'
// packets arrive on it; with flow-offload-devices=auto and with a list naming the parent. A macvlan
// that doesn't exist (keepalived hasn't made it) is left out, as any missing device is. The control:
// no virtual MAC, the parent alone.
func TestOffloadDevicesHoldTheMacvlans(t *testing.T) {
	put := func(b *schema.Builder, o *schema.Object, path, id string, fields map[string]any) {
		r := schema.NewRow(id, "")
		for k, v := range fields {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", path, k, err)
			}
			r = r.With(k, val)
		}
		b.Put(path, r)
	}
	cfg := func(devs []any) *schema.Config {
		b := schema.EmptyConfig().Edit()
		s := map[string]any{"flow-offload": "software"}
		if devs != nil {
			s["flow-offload-devices"] = devs
		}
		put(b, &fwschema.Settings, fwschema.SetPath, schema.SingletonID, s)
		put(b, &fwschema.Zone, fwschema.ZonePath, "01J0000000000000000000000Z", map[string]any{"name": "LAN", "interfaces": []any{"lan0"}})
		put(b, &fwschema.Policy, fwschema.PolicyPath, "01J0000000000000000000000P", map[string]any{"from": "any", "to": "any", "offload": true})
		return b.Done()
	}
	w := World{MTU: map[string]int{"lan0": 1500, "fwv1-4": 1500}}
	vm := map[string][]string{"lan0": {"fwv1-4", "fwv1-6"}}
	for _, c := range []struct {
		what string
		devs []any
		vm   map[string][]string
		want []string
	}{
		{"auto", nil, vm, []string{"fwv1-4", "lan0"}},
		{"a list naming the parent", []any{"lan0"}, vm, []string{"fwv1-4", "lan0"}},
		{"control: no virtual MAC", nil, nil, []string{"lan0"}},
	} {
		if got := offloadDevices(cfg(c.devs), w, c.vm); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.what, got, c.want)
		}
	}
}
