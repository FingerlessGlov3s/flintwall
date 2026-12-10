package dns

import (
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	dnss "flintwall.org/flintwall/internal/schema/dns"
	"flintwall.org/flintwall/internal/schema/system"
)

// The resolver trusts a row that is enabled and marked trusted, and no other. The control is
// the same config with the row as it should be.
func TestResolverTrustsOnlyEnabledTrustedRows(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	const id = "01J0000000000000000000CA01"
	build := func(f map[string]any) string {
		t.Helper()
		b := schema.EmptyConfig().Edit()
		put := func(path, rid string, f map[string]any) {
			row := schema.NewRow(rid, "")
			for k, v := range f {
				if ss, ok := v.([]string); ok {
					as := make([]any, len(ss))
					for i, s := range ss {
						as[i] = s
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
		put(system.CertPath, id, f)
		put(dnss.Path, schema.SingletonID, map[string]any{"trusted-certs": []string{id}})
		r := Render(b.Done(), Paths{Dir: "/run/u", User: "unbound", CertBundle: "/etc/ca.crt"}, time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC), Inputs{})
		return r.BundleExtra
	}
	if got := build(map[string]any{"name": "ca", "source": "imported", "certificate": system.SamplePEM, "trusted": true}); !strings.Contains(got, "BEGIN CERTIFICATE") {
		t.Fatalf("control: the trusted row isn't in the bundle: %q", got)
	}
	if got := build(map[string]any{"name": "ca", "source": "imported", "certificate": system.SamplePEM, "trusted": true, "disabled": true}); got != "" {
		t.Errorf("a disabled row is in the bundle: %q", got)
	}
	if got := build(map[string]any{"name": "ca", "source": "imported", "certificate": system.SamplePEM}); got != "" {
		t.Errorf("a row that isn't trusted is in the bundle: %q", got)
	}
}

// A view takes the same trusted rows as the main resolver: enabled and marked trusted.
// The control is the trusted row, which both take.
func TestViewTrustsOnlyEnabledTrustedRows(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	const id = "01J0000000000000000000CA02"
	build := func(f map[string]any) string {
		t.Helper()
		b := schema.EmptyConfig().Edit()
		put := func(path, rid string, f map[string]any) {
			row := schema.NewRow(rid, "")
			for k, v := range f {
				if ss, ok := v.([]string); ok {
					as := make([]any, len(ss))
					for i, s := range ss {
						as[i] = s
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
		put(system.CertPath, id, f)
		put(dnss.Path, schema.SingletonID, map[string]any{"trusted-certs": []string{id}})
		put("/firewall/zone", "01J0000000000000000000ZN01", map[string]any{"name": "VZ", "interfaces": []string{"vz0"}})
		put("/ip/address", "01J0000000000000000000AD01", map[string]any{"address": "192.0.2.1/24", "interface": "vz0"})
		put("/ip/address", "01J0000000000000000000AD02", map[string]any{"address": "198.51.100.1/24", "interface": "vo0"})
		put("/ipv6/address", "01J0000000000000000000AD03", map[string]any{"address": "2001:db8:2::1/64", "interface": "vo0"})
		put(dnss.ViewPath, "01J0000000000000000000VW01", map[string]any{"name": "vz", "zone": "VZ", "outgoing-interface": "vo0", "use-tls": true, "servers": []string{"203.0.113.54#dns.example.net"}})
		e := &schema.Effective{Registry: reg, Config: b.Done()}
		vs := RenderViews(e, func(string) Paths { return Paths{Dir: "/run/u", User: "unbound", CertBundle: "/etc/ca.crt"} }, time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC))
		if len(vs) != 1 {
			t.Fatalf("%d views", len(vs))
		}
		return vs[0].BundleExtra
	}
	if got := build(map[string]any{"name": "ca", "source": "imported", "certificate": system.SamplePEM, "trusted": true}); !strings.Contains(got, "BEGIN CERTIFICATE") {
		t.Fatalf("control: the trusted row isn't in the view's bundle: %q", got)
	}
	if got := build(map[string]any{"name": "ca", "source": "imported", "certificate": system.SamplePEM, "trusted": true, "disabled": true}); got != "" {
		t.Errorf("a disabled row is in the view's bundle: %q", got)
	}
	if got := build(map[string]any{"name": "ca", "source": "imported", "certificate": system.SamplePEM}); got != "" {
		t.Errorf("a row that isn't trusted is in the view's bundle: %q", got)
	}
}

// Both resolvers start on an address that is still tentative: their start text asks for
// freebind, since a tentative address can't be bound otherwise and the whole apply would fail.
func TestResolversStartWithFreebind(t *testing.T) {
	e := effOf(t, map[string][]map[string]any{dnss.Path: {{"servers": []string{"192.0.2.53"}, "listen-address": []string{"2001:db8::1"}}}})
	r := Render(e.Config, Paths{Dir: "/run/u", User: "unbound", CertBundle: "/etc/ca.crt"}, time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC), Inputs{})
	if !strings.Contains(r.StartKey, "ip-freebind: yes") {
		t.Errorf("the main resolver's start text has no freebind:\n%s", r.StartKey)
	}
	// The view needs addresses to run: the fixture's VPN zone has one on each family.
	vs := RenderViews(viewEff(t, map[string]any{"name": "vpn", "zone": "VPN", "outgoing-interface": "vpn0"}, nil), testPaths, tNow)
	if len(vs) != 1 || !strings.Contains(vs[0].StartKey, "ip-freebind: yes") {
		t.Errorf("the view's start text has no freebind: %+v", vs)
	}
}
