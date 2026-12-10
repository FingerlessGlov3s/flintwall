package system_test

import (
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/system"
)

func web(f map[string]any) row { return row{system.WebServicePath, "singleton", f} }
func api(f map[string]any) row { return row{system.APIServicePath, "singleton", f} }
func zone(mgmt ...string) row {
	m := []any{}
	for _, s := range mgmt {
		m = append(m, s)
	}
	return row{fw.ZonePath, "01J0000000000000000000ZN01", map[string]any{"name": "MGMT", "interfaces": []any{"eth0"}, "management": m}}
}

// Each E-WEB and W-WEB code has a case that raises it and a near miss that does not (T-LINT-1/2).
func TestWebCodes(t *testing.T) {
	const nonAEAD = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
	cases := []struct {
		what    string
		code    string
		bad, ok []row
	}{
		{"E-WEB-1 no zone names it", "E-WEB-1", []row{web(map[string]any{"disabled": false})}, []row{web(map[string]any{"disabled": false}), zone("web")}},
		{"E-WEB-1 force", "E-WEB-1", []row{web(map[string]any{"disabled": false})}, []row{web(map[string]any{"disabled": false, "force": true})}},
		{"E-WEB-1 default on a fresh box", "E-WEB-1", []row{web(map[string]any{"disabled": false})}, []row{web(map[string]any{"port": 8443})}},
		{"E-WEB-2 unknown suite", "E-WEB-2", []row{web(map[string]any{"tls-ciphers": []any{"TLS_NOPE"}})}, []row{web(map[string]any{"tls-ciphers": []any{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}})}},
		{"E-WEB-2 insecure suite", "E-WEB-2", []row{web(map[string]any{"tls-ciphers": []any{"TLS_RSA_WITH_RC4_128_SHA"}})}, []row{web(map[string]any{"tls-ciphers": []any{"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"}})}},
		{"E-WEB-2 TLS 1.3 suite", "E-WEB-2", []row{web(map[string]any{"tls-ciphers": []any{"TLS_AES_128_GCM_SHA256"}})}, []row{web(map[string]any{"tls-ciphers": []any{"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"}})}},
		{"E-WEB-2 unknown curve", "E-WEB-2", []row{web(map[string]any{"tls-curves": []any{"Curve25518"}})}, []row{web(map[string]any{"tls-curves": []any{"X25519", "X25519MLKEM768"}})}},
		{"E-WEB-3 a trusted CA has no key", "E-WEB-3", []row{web(map[string]any{"certificate": "01J0000000000000000000CE01"}), {system.CertPath, "01J0000000000000000000CE01", map[string]any{"name": "ca1", "trusted": true}}},
			[]row{web(map[string]any{"certificate": "01J0000000000000000000CE01"}), {system.CertPath, "01J0000000000000000000CE01", map[string]any{"name": "ca1"}}}},
		{"E-WEB-4 no such alias", "E-WEB-4", []row{web(map[string]any{"allowed-from": []any{"admins"}})}, []row{web(map[string]any{"allowed-from": []any{"192.0.2.0/24", "2001:db8::/32"}})}},
		{"E-WEB-5 shared port, listen differs", "E-WEB-5",
			[]row{web(map[string]any{"listen-address": []any{"192.0.2.1"}}), api(map[string]any{"disabled": false, "force": true})},
			[]row{web(map[string]any{"listen-address": []any{"192.0.2.1"}}), api(map[string]any{"disabled": false, "force": true, "listen-address": []any{"192.0.2.1"}})}},
		{"E-WEB-5 family differs", "E-WEB-5",
			[]row{web(map[string]any{"address-family": "inet6"}), api(map[string]any{"disabled": false, "force": true})},
			[]row{web(map[string]any{"address-family": "inet6"}), api(map[string]any{"disabled": false, "force": true, "port": 8444})}},
		// A-1565: one handshake on a shared socket serves both, so the TLS settings and the certificate agree there;
		// on separate ports (the near-miss) each service has its own, and no code is raised.
		{"E-WEB-13 tls-version differs on a shared port", "E-WEB-13",
			[]row{web(map[string]any{"tls-version": "1.3"}), api(map[string]any{"disabled": false, "force": true})},
			[]row{web(map[string]any{"tls-version": "1.3"}), api(map[string]any{"disabled": false, "force": true, "port": 8444})}},
		{"E-WEB-13 tls-version agrees on a shared port", "E-WEB-13",
			[]row{web(map[string]any{"tls-version": "1.3"}), api(map[string]any{"disabled": false, "force": true})},
			[]row{web(map[string]any{"tls-version": "1.3"}), api(map[string]any{"disabled": false, "force": true, "tls-version": "1.3"})}},
		{"E-WEB-13 tls-ciphers differ on a shared port", "E-WEB-13",
			[]row{web(map[string]any{"tls-ciphers": []any{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}}), api(map[string]any{"disabled": false, "force": true})},
			[]row{web(map[string]any{"tls-ciphers": []any{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}}), api(map[string]any{"disabled": false, "force": true, "tls-ciphers": []any{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}})}},
		{"E-WEB-13 tls-curves differ on a shared IPv6 port", "E-WEB-13",
			[]row{web(map[string]any{"tls-curves": []any{"X25519MLKEM768"}, "listen-address": []any{"2001:db8::1"}}), api(map[string]any{"disabled": false, "force": true, "listen-address": []any{"2001:db8::1"}})},
			[]row{web(map[string]any{"tls-curves": []any{"X25519MLKEM768"}, "listen-address": []any{"2001:db8::1"}}), api(map[string]any{"disabled": false, "force": true, "listen-address": []any{"2001:db8::1"}, "port": 8444})}},
		{"E-WEB-13 api off, so the difference is nothing", "E-WEB-13",
			[]row{web(map[string]any{"tls-version": "1.3"}), api(map[string]any{"disabled": false, "force": true})},
			[]row{web(map[string]any{"tls-version": "1.3"}), api(map[string]any{"disabled": true})}},
		// A-2061: a shared port with a zone that names only one of the services; the same zone for both, or two ports, is the control.
		{"E-WEB-9 zone names web only", "E-WEB-9",
			[]row{web(map[string]any{}), api(map[string]any{"disabled": false, "force": true}), zone("web")},
			[]row{web(map[string]any{}), api(map[string]any{"disabled": false, "force": true}), zone("web", "api")}},
		{"E-WEB-9 IPv6 listeners", "E-WEB-9",
			[]row{web(map[string]any{"listen-address": []any{"2001:db8::1"}, "address-family": "inet6"}), api(map[string]any{"disabled": false, "force": true, "listen-address": []any{"2001:db8::1"}, "address-family": "inet6"}), zone("api")},
			[]row{web(map[string]any{"listen-address": []any{"2001:db8::1"}, "address-family": "inet6"}), api(map[string]any{"disabled": false, "force": true, "listen-address": []any{"2001:db8::1"}, "address-family": "inet6"}), zone("api", "web")}},
		{"E-WEB-9 zone names api only", "E-WEB-9",
			[]row{web(map[string]any{}), api(map[string]any{"disabled": false, "force": true}), zone("api")},
			[]row{web(map[string]any{}), api(map[string]any{"disabled": false, "force": true, "port": 8444}), zone("api")}},
		{"E-WEB-9 two zones, one each", "E-WEB-9",
			[]row{web(map[string]any{}), api(map[string]any{"disabled": false, "force": true}), zone("web"), {fw.ZonePath, "01J0000000000000000000ZN02", map[string]any{"name": "OPS", "interfaces": []any{"eth2"}, "management": []any{"api"}}}},
			[]row{web(map[string]any{}), api(map[string]any{"disabled": false, "force": true}), zone("web", "api"), {fw.ZonePath, "01J0000000000000000000ZN02", map[string]any{"name": "OPS", "interfaces": []any{"eth2"}, "management": []any{"api", "web"}}}}},
		{"E-WEB-9 the other zone is disabled", "E-WEB-9",
			[]row{web(map[string]any{}), api(map[string]any{"disabled": false, "force": true}), zone("web", "api"), {fw.ZonePath, "01J0000000000000000000ZN02", map[string]any{"name": "OPS", "interfaces": []any{"eth2"}, "management": []any{"api"}}}},
			[]row{web(map[string]any{}), api(map[string]any{"disabled": false, "force": true}), zone("web", "api"), {fw.ZonePath, "01J0000000000000000000ZN02", map[string]any{"name": "OPS", "interfaces": []any{"eth2"}, "management": []any{"api"}, "disabled": true}}}},
		{"E-WEB-6 same port", "E-WEB-6", []row{web(map[string]any{"http-redirect": true, "http-port": 443})}, []row{web(map[string]any{"http-redirect": true})}},
		{"E-WEB-6 redirect off", "E-WEB-6", []row{web(map[string]any{"http-redirect": true, "http-port": 443})}, []row{web(map[string]any{"http-port": 443})}},
		{"E-WEB-7 bad host", "E-WEB-7", []row{web(map[string]any{"allowed-hosts": []any{"not a host"}})}, []row{web(map[string]any{"allowed-hosts": []any{"fw.example.net", "2001:db8::1"}})}},
		{"E-WEB-8 no token", "E-WEB-8", []row{api(map[string]any{"disabled": false, "force": true})}, []row{api(map[string]any{"disabled": true})}},
		{"E-WEB-12 mcp while the api service is disabled", "E-WEB-12", []row{api(map[string]any{"mcp": true})}, []row{api(map[string]any{"mcp": true, "disabled": false, "force": true})}},
		{"E-WEB-12 mcp off while the api service is disabled", "E-WEB-12", []row{api(map[string]any{"mcp": true, "disabled": true})}, []row{api(map[string]any{"mcp": false})}},
		{"W-WEB-1 CBC suite on 1.2", "W-WEB-1", []row{web(map[string]any{"tls-ciphers": []any{nonAEAD}})}, []row{web(map[string]any{"tls-ciphers": []any{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}})}},
		{"W-WEB-2 wan zone", "W-WEB-2", []row{{fw.ZonePath, "01J0000000000000000000ZN01", map[string]any{"name": "WAN", "role": "wan", "interfaces": []any{"eth1"}, "management": []any{"web"}}}},
			[]row{zone("web")}},
		{"W-WEB-3 hsts with the box CA", "W-WEB-3", []row{web(map[string]any{"hsts": true})}, []row{web(map[string]any{"hsts": false})}},
		{"W-WEB-4 interface unknown", "W-WEB-4", []row{web(map[string]any{"listen-address": []any{"lan9"}})}, []row{web(map[string]any{"listen-address": []any{"192.0.2.1"}})}},
		{"W-WEB-5 no post-quantum curve", "W-WEB-5", []row{web(map[string]any{"tls-curves": []any{"X25519"}})}, []row{web(map[string]any{"tls-curves": []any{"X25519", "X25519MLKEM768"}})}},
		{"W-WEB-6 everywhere", "W-WEB-6", []row{web(map[string]any{"allowed-from": []any{"::/0"}})}, []row{web(map[string]any{"allowed-from": []any{"::/1"}})}},
		{"W-WEB-8 limits differ on a shared port", "W-WEB-8",
			[]row{web(map[string]any{"max-connections": 100}), api(map[string]any{"disabled": false, "force": true})},
			[]row{web(map[string]any{"max-connections": 100}), api(map[string]any{"disabled": false, "force": true, "max-connections": 100})}},
		{"W-WEB-8 login-rate differs on a shared IPv6 port", "W-WEB-8",
			[]row{web(map[string]any{"login-rate": 5, "listen-address": []any{"2001:db8::1"}}), api(map[string]any{"disabled": false, "force": true, "listen-address": []any{"2001:db8::1"}})},
			[]row{web(map[string]any{"login-rate": 5, "listen-address": []any{"2001:db8::1"}}), api(map[string]any{"disabled": false, "force": true, "listen-address": []any{"2001:db8::1"}, "login-rate": 5})}},
		{"W-WEB-8 request-log differs but the ports are separate", "W-WEB-8",
			[]row{web(map[string]any{"request-log": "all"}), api(map[string]any{"disabled": false, "force": true})},
			[]row{web(map[string]any{"request-log": "all"}), api(map[string]any{"disabled": false, "force": true, "port": 8444})}},
		{"W-WEB-7 address on no allowed interface", "W-WEB-7", []row{web(map[string]any{"listen-address": []any{"198.51.100.9"}}), zone("web")}, []row{web(map[string]any{"listen-address": []any{"127.0.0.1"}}), zone("web")}},
	}
	for _, c := range cases {
		if !has(lint(t, c.bad...), c.code) {
			t.Errorf("%s: %s was not raised", c.what, c.code)
		}
		if has(lint(t, c.ok...), c.code) {
			t.Errorf("%s: near miss raised %s", c.what, c.code)
		}
	}
}

// api has no web-only field, so the schema refuses one.
func TestAPIHasNoWebOnlyFields(t *testing.T) {
	reg := mustRegistry(t)
	for _, f := range []string{"max-sessions", "http-redirect", "http-port", "hsts", "hsts-max-age", "session-lifetime", "allowed-hosts"} {
		if reg.Object(system.APIServicePath).Field(f) != nil {
			t.Errorf("api has %s", f)
		}
		if reg.Object(system.WebServicePath).Field(f) == nil {
			t.Errorf("web lacks %s", f)
		}
	}
	if system.Default(&system.WebService, "disabled").Bool() || !reg.Object(system.APIServicePath).Field("disabled").DefaultValue().Bool() {
		t.Error("defaults: web on, api off")
	}
}

func mustRegistry(t *testing.T) *schema.Registry {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

// E-WEB-13 names both values and both services, so the operator sees what differs without a second look
// (A-1565). A certificate that differs on a shared port is refused the same way, and on separate ports it is
// each service's own, so nothing is raised (the control).
func TestWebSharedHandshakeNamesBothValues(t *testing.T) {
	ps := lint(t, web(map[string]any{"tls-version": "1.3"}), api(map[string]any{"disabled": false, "force": true}))
	var msgs []string
	for _, p := range ps {
		if p.Code == "E-WEB-13" {
			msgs = append(msgs, p.Path+" "+p.Field+": "+p.Message)
		}
	}
	joined := strings.Join(msgs, "\n")
	for _, want := range []string{"tls-version is 1.3 on web and 1.2 on api", "tls-version is 1.2 on api and 1.3 on web", "share port 443"} {
		if !strings.Contains(joined, want) {
			t.Errorf("E-WEB-13 does not say %q: %s", want, joined)
		}
	}
	cert := row{system.CertPath, "01J0000000000000000000CE02", map[string]any{"name": "apicert"}}
	shared := lint(t, web(map[string]any{}), api(map[string]any{"disabled": false, "force": true, "certificate": "01J0000000000000000000CE02"}), cert)
	if p := hasCode(shared, "E-WEB-13"); p == nil || p.Field != "certificate" {
		t.Errorf("a different certificate on a shared port: %v", shared)
	}
	apart := lint(t, web(map[string]any{}), api(map[string]any{"disabled": false, "force": true, "port": 8444, "certificate": "01J0000000000000000000CE02", "tls-version": "1.3"}), cert)
	if has(apart, "E-WEB-13") || has(apart, "E-WEB-5") {
		t.Errorf("control: separate ports with their own certificate and TLS version were refused: %v", apart)
	}
}

// The per-token request rate's range (A-5711): 0 is accepted (no limit), the burst is at least 1, and the
// defaults are the catalogue's.
func TestTokenRequestRateRange(t *testing.T) {
	f := system.APIService.Field("token-request-rate")
	b := system.APIService.Field("token-request-burst")
	if f == nil || b == nil {
		t.Fatal("the api service has no token-request-rate or token-request-burst")
	}
	if f.Default != 6000 || b.Default != 1000 {
		t.Errorf("defaults: rate %v burst %v, want 6000 and 1000", f.Default, b.Default)
	}
	for v, ok := range map[int]bool{0: true, 1: true, 100000: true, -1: false, 100001: false} {
		if _, err := f.Type.Normalize(v); (err == nil) != ok {
			t.Errorf("token-request-rate %d: accepted %v, want %v", v, err == nil, ok)
		}
	}
	for v, ok := range map[int]bool{1: true, 100000: true, 0: false} {
		if _, err := b.Type.Normalize(v); (err == nil) != ok {
			t.Errorf("token-request-burst %d: accepted %v, want %v", v, err == nil, ok)
		}
	}
	if system.WebService.Field("token-request-rate") != nil {
		t.Error("the web service has a token-request-rate: it is the API's")
	}
}
