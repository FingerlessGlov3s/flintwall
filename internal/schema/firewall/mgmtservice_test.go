package firewall

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

func webCfg(t *testing.T, fields map[string]schema.Value) *schema.Config {
	t.Helper()
	b := schema.EmptyConfig().Edit()
	row := schema.NewRow(schema.SingletonID, "")
	for k, v := range fields {
		row = row.With(k, v)
	}
	b.Put(WebServicePath, row)
	return b.Done()
}

func iv(n int) schema.Value {
	v, _ := schema.Int(1, 65535).Normalize(n)
	return v
}

func bv(b bool) schema.Value {
	v, _ := schema.Bool.Normalize(b)
	return v
}

// The redirect port is the web service's only while the service and the redirect are both on.
func TestWebRedirectPort(t *testing.T) {
	if p := WebRedirectPort(schema.EmptyConfig()); p != 0 {
		t.Errorf("defaults: %d, want 0: the redirect is off", p)
	}
	if p := WebRedirectPort(webCfg(t, map[string]schema.Value{"http-redirect": bv(true)})); p != 80 {
		t.Errorf("redirect on: %d", p)
	}
	if p := WebRedirectPort(webCfg(t, map[string]schema.Value{"http-redirect": bv(true), "http-port": iv(8080)})); p != 8080 {
		t.Errorf("another port: %d", p)
	}
	if p := WebRedirectPort(webCfg(t, map[string]schema.Value{"http-redirect": bv(true), "disabled": bv(true)})); p != 0 {
		t.Errorf("web off: %d", p)
	}
	if p := WebRedirectPort(webCfg(t, map[string]schema.Value{"http-redirect": bv(false), "http-port": iv(8080)})); p != 0 {
		t.Errorf("redirect off: %d", p)
	}
}
