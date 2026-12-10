package fw

import (
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// The simulator answers for web and api as the compiler does (F3): the same port, the same state, the
// same allowed-from, on both families. Each refusal has the open port beside it as its control.
func TestSimulatorFollowsWebAndAPI(t *testing.T) {
	type pkt struct {
		src  string
		port int
	}
	cases := []struct {
		what  string
		zone  string
		rows  map[string][]map[string]any
		allow []pkt
		deny  []pkt
	}{
		{"web default", "web", nil,
			[]pkt{{"192.0.2.10", 443}, {"2001:db8::10", 443}}, []pkt{{"192.0.2.10", 80}, {"2001:db8::10", 80}, {"192.0.2.10", 8443}}},
		{"web on 8443", "web", map[string][]map[string]any{"/system/service/web": {{"port": 8443}}},
			[]pkt{{"192.0.2.10", 8443}, {"2001:db8::10", 8443}}, []pkt{{"192.0.2.10", 443}, {"2001:db8::10", 443}, {"192.0.2.10", 80}}},
		{"redirect on", "web", map[string][]map[string]any{"/system/service/web": {{"http-redirect": true, "http-port": 8080}}},
			[]pkt{{"192.0.2.10", 443}, {"2001:db8::10", 8080}}, []pkt{{"192.0.2.10", 80}}},
		{"web off", "web", map[string][]map[string]any{"/system/service/web": {{"disabled": true}}},
			nil, []pkt{{"192.0.2.10", 443}, {"2001:db8::10", 443}, {"192.0.2.10", 80}}},
		{"api off by default", "api", nil, nil, []pkt{{"192.0.2.10", 443}, {"2001:db8::10", 443}}},
		{"api on", "api", map[string][]map[string]any{"/system/service/api": {{"disabled": false, "force": true, "port": 8444}}},
			[]pkt{{"192.0.2.10", 8444}, {"2001:db8::10", 8444}}, []pkt{{"192.0.2.10", 443}, {"2001:db8::10", 443}}},
		{"allowed-from by family", "web", map[string][]map[string]any{"/system/service/web": {{"allowed-from": []string{"192.0.2.0/24", "2001:db8:1::/48"}}}},
			[]pkt{{"192.0.2.10", 443}, {"2001:db8:1::5", 443}}, []pkt{{"198.51.100.1", 443}, {"2001:db8::10", 443}}},
		{"allowed-from mapped prefix", "web", map[string][]map[string]any{"/system/service/web": {{"allowed-from": []string{"::ffff:192.0.2.0/120"}}}},
			[]pkt{{"192.0.2.10", 443}, {"::ffff:192.0.2.10", 443}}, []pkt{{"198.51.100.1", 443}, {"2001:db8::10", 443}}},
	}
	lk := Lookup{Alias: func(string, netip.Addr) AliasAnswer { return AliasAnswer{} }, Local: func(a netip.Addr) bool {
		return a == netip.MustParseAddr("192.0.2.1") || a == netip.MustParseAddr("2001:db8:1::1")
	}}
	// mgmtAllows is a walk of the compiled table: a new connection to the box on mgmt0, accepted by the
	// management row (A-2263).
	mgmtAllows := func(cfg *schema.Config, _ string, p Packet, lk Lookup) bool {
		t.Helper()
		p.Src = p.Src.Unmap()
		p.Dst = netip.MustParseAddr("192.0.2.1")
		if p.Src.Is6() {
			p.Dst = netip.MustParseAddr("2001:db8:1::1")
		}
		p.In, p.SPort = "mgmt0", 40000
		sim, err := Evaluate(cfg, p, lk)
		if err != nil {
			t.Fatal(err)
		}
		return sim.Verdict == "accepted" && sim.Rule == "management"
	}
	for _, c := range cases {
		rows := map[string][]map[string]any{fwschema.ZonePath: {{"name": "MGMT", "interfaces": []string{"mgmt0"}, "management": []string{c.zone}}}}
		cfg := withService(t, mustConfig(t, rows), c.rows)
		try := func(p pkt) bool {
			return mgmtAllows(cfg, "MGMT", Packet{Src: netip.MustParseAddr(p.src), Dst: netip.MustParseAddr("192.0.2.1"), Proto: "tcp", DPort: p.port}, lk)
		}
		for _, p := range c.allow {
			if !try(p) {
				t.Errorf("%s: %s -> %d refused", c.what, p.src, p.port)
			}
		}
		for _, p := range c.deny {
			if try(p) {
				t.Errorf("%s: %s -> %d allowed", c.what, p.src, p.port)
			}
		}
	}
	// A zone that does not name web: nothing, with the zone that does as the control.
	cfg := mustConfig(t, map[string][]map[string]any{fwschema.ZonePath: {{"name": "MGMT", "interfaces": []string{"mgmt0"}, "management": []string{"ssh"}}}})
	p := Packet{Src: netip.MustParseAddr("192.0.2.10"), Proto: "tcp", DPort: 443}
	if mgmtAllows(cfg, "MGMT", p, lk) {
		t.Error("443 allowed to a zone that names ssh only")
	}
	p.DPort = 22
	if !mgmtAllows(cfg, "MGMT", p, lk) {
		t.Error("control: ssh refused")
	}
}

// withService puts singleton rows, such as the web service's, into a config.
func withService(t *testing.T, cfg *schema.Config, rows map[string][]map[string]any) *schema.Config {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := cfg.Edit()
	for path, rs := range rows {
		for _, f := range rs {
			row := schema.NewRow(schema.SingletonID, "")
			for k, v := range f {
				if ss, ok := v.([]string); ok {
					as := make([]any, len(ss))
					for i, x := range ss {
						as[i] = x
					}
					v = as
				}
				val, err := reg.Object(path).Field(k).Type.Normalize(v)
				if err != nil {
					t.Fatalf("%s %s: %v", path, k, err)
				}
				row = row.With(k, val)
			}
			b.Put(path, row)
		}
	}
	return b.Done()
}
