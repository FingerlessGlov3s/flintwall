package iface

import "testing"

// An NCM driver setting on a row whose protocol never matches an NCM device can never take effect, so
// it's refused; with ncm or any it's taken (A-3082). The tether's name is an interface name like any.
func TestTetherNCMSettingNeedsNCM(t *testing.T) {
	r := reg(t)
	row := func(f map[string]any) []rowSpec {
		m := map[string]any{"name": "tether0"}
		for k, v := range f {
			m[k] = v
		}
		return []rowSpec{{"/interface/usb-tether", m}}
	}
	for _, p := range []string{"rndis", "ecm", "iphone"} {
		if ps := problems(t, r, row(map[string]any{"protocol": p, "ncm-tx-timer": 400})); !has(ps, "E-TETHER-NCM") {
			t.Errorf("protocol=%s with an NCM setting: %v", p, ps)
		}
	}
	for _, p := range []string{"ncm", "any"} {
		if ps := problems(t, r, row(map[string]any{"protocol": p, "ncm-tx-timer": 400})); has(ps, "E-TETHER-NCM") {
			t.Errorf("protocol=%s: %v", p, ps)
		}
	}
	if ps := problems(t, r, row(map[string]any{"ncm-tx-timer": 3})); !has(ps, "E-TETHER-NCM") {
		t.Errorf("a timer of 3: %v", ps)
	}
	if ps := problems(t, r, row(map[string]any{"ncm-tx-timer": 0})); has(ps, "E-TETHER-NCM") {
		t.Errorf("a timer of 0: %v", ps)
	}
	if ps := problems(t, r, append(row(nil), rowSpec{"/interface/loopback", map[string]any{"name": "tether0"}})); !has(ps, "E-IF-NAME") {
		t.Errorf("a tether named as a loopback is: %v", ps)
	}
}
