package iface

import "testing"

// A veth's two names are both the config's: each end has its own, and neither can be another
// interface's. Each rule fires, beside a near miss that doesn't.
func TestVethRules(t *testing.T) {
	r := reg(t)
	veth := func(name, peer string) rowSpec {
		return rowSpec{"/interface/veth", map[string]any{"name": name, "peer-name": peer}}
	}
	if ps := problems(t, r, []rowSpec{veth("va", "va")}); !has(ps, "E-VETH-PEER") {
		t.Errorf("both ends named alike: %v", ps)
	}
	if ps := problems(t, r, []rowSpec{veth("va", "vb")}); has(ps, "E-VETH-PEER") || has(ps, "E-IF-NAME") {
		t.Errorf("a pair with two names: %v", ps)
	}
	if ps := problems(t, r, []rowSpec{veth("va", "lo9"), {"/interface/loopback", map[string]any{"name": "lo9"}}}); !has(ps, "E-IF-NAME") {
		t.Errorf("the other end named as a loopback is: %v", ps)
	}
	bridged := func(peerBridge string) []rowSpec {
		return []rowSpec{veth("va", "vb"), {"/interface/bridge", map[string]any{"name": "br1"}}, {"/interface/bridge", map[string]any{"name": "br2"}},
			{"/interface/bridge/port", map[string]any{"interface": "va", "bridge": "br1"}}, {"/interface/bridge/port", map[string]any{"interface": "vb", "bridge": peerBridge}}}
	}
	if ps := problems(t, r, bridged("br1")); !has(ps, "W-VETH-LOOP") {
		t.Errorf("both ends in one bridge: %v", ps)
	}
	if ps := problems(t, r, bridged("br2")); has(ps, "W-VETH-LOOP") {
		t.Errorf("each end in a bridge of its own: %v", ps)
	}
	// The kernel turns tso and gso off while sg is, so asking for both is refused, on a port too.
	for _, path := range []string{"/interface/veth", "/interface/ethernet"} {
		base := map[string]any{"name": "va", "peer-name": "vb"}
		if path == "/interface/ethernet" {
			base = map[string]any{"default-name": "eth9"}
		}
		with := func(more map[string]any) []rowSpec {
			f := map[string]any{}
			for k, v := range base {
				f[k] = v
			}
			for k, v := range more {
				f[k] = v
			}
			return []rowSpec{{path, f}}
		}
		if ps := problems(t, r, with(map[string]any{"tso": "yes", "sg": "no"})); !has(ps, "E-OFFLOAD-NEEDS") {
			t.Errorf("%s tso on, sg off: %v", path, ps)
		}
		if ps := problems(t, r, with(map[string]any{"gso": "yes", "sg": "no"})); !has(ps, "E-OFFLOAD-NEEDS") {
			t.Errorf("%s gso on, sg off: %v", path, ps)
		}
		if ps := problems(t, r, with(map[string]any{"tso": "driver", "sg": "no"})); has(ps, "E-OFFLOAD-NEEDS") {
			t.Errorf("%s tso left to the driver, sg off: %v", path, ps)
		}
	}
}
