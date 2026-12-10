package web

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/statuscheck"
	"flintwall.org/flintwall/internal/schema/system"
	webproc "flintwall.org/flintwall/internal/web"
)

// A-1565: the process is given each service's own values. The expected results are the two rows' values,
// set to differ, so the API's cannot pass by being the web service's.
func TestEachServiceGetsItsOwnValues(t *testing.T) {
	r := newRig(t)
	r.set(system.WebServicePath, map[string]any{"login-rate": 4, "max-connections": 64, "per-source-max-connections": 3, "request-log": "all", "tls-version": "1.2"})
	r.set(system.APIServicePath, map[string]any{"disabled": false, "force": true, "port": 8444, "login-rate": 9, "max-connections": 320,
		"per-source-max-connections": 7, "request-log": "none", "tls-version": "1.3", "tls-curves": []any{"X25519MLKEM768"}})
	s := r.desired(r.certA).Settings
	if s.LoginRate != 4 || s.MaxConnections != 64 || s.PerSourceMax != 3 || s.RequestLog != "all" || s.TLSVersion != "1.2" {
		t.Errorf("the web service's values: %+v", s)
	}
	want := webproc.ServiceValues{TLSVersion: "1.3", TLSCurves: []string{"X25519MLKEM768"}, MaxConnections: 320, PerSourceMax: 7, LoginRate: 9, RequestLog: "none"}
	got := s.API
	if got.TLSVersion != want.TLSVersion || len(got.TLSCurves) != 1 || got.TLSCurves[0] != "X25519MLKEM768" || got.MaxConnections != 320 || got.PerSourceMax != 7 || got.LoginRate != 9 || got.RequestLog != "none" {
		t.Errorf("the API's values: %+v, want %+v", got, want)
	}
	if got.OwnCertificate {
		t.Error("the same certificate on both, yet the API is told it has its own")
	}
	// With the web service off, the API alone: its values, and the certificate is the one served.
	r.set(system.WebServicePath, map[string]any{"disabled": true, "login-rate": 4})
	d := r.desired(r.certA)
	if d.Settings.API.LoginRate != 9 || d.Settings.LoginRate != 9 || d.Settings.API.OwnCertificate {
		t.Errorf("the API alone: %+v", d.Settings)
	}
}

// effWithCert is the rig's configuration with a second certificate, named apicert, whose key is key-b.
func (r *rig) effWithCert(cert, other string) *schema.Effective {
	r.t.Helper()
	e := r.eff(cert)
	b := e.Config.Edit()
	nm, _ := schema.String(64).Normalize("apicert")
	b.Put(system.CertPath, schema.NewRow("01J0000000000000000000CE09", "").With("name", nm))
	e.Config = b.Done()
	key := schema.RowKey{Path: system.CertPath, ID: "01J0000000000000000000CE09"}
	cv, _ := schema.Text(1 << 17).Normalize(other)
	pk, _ := schema.String(64).Normalize("key-b")
	e.Dynamic.Fields[key] = map[string]schema.LayerValue{"certificate": {Value: cv, Owner: "test"}, "private-key": {Value: pk, Owner: "test"}}
	return e
}

// On separate ports the API serves its own certificate: it is written beside the web service's, the process
// is told, the status shows the API's own, and once the two agree again the API's files are taken away. A
// shared port never gets one (the commit refuses it there, E-WEB-13).
func TestAPIOwnCertificate(t *testing.T) {
	r := newRig(t)
	other, _ := mkCert(t, "api.example.net", "192.0.2.1", "2001:db8::1")
	r.set(system.APIServicePath, map[string]any{"disabled": false, "force": true, "port": 8444, "certificate": "01J0000000000000000000CE09"})
	st, err := r.s.Desired(r.effWithCert(r.certA, other))
	if err != nil {
		t.Fatal(err)
	}
	d := st.(Desired)
	if !d.Settings.API.OwnCertificate || d.APICert != other || d.APIKeyRef != "key-b" || d.APICertName != "apicert" {
		t.Fatalf("the API's own certificate: own %v name %q ref %q", d.Settings.API.OwnCertificate, d.APICertName, d.APIKeyRef)
	}
	if err := r.apply(d); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]string{webproc.APICertFile: other, webproc.APIKeyFile: "key b", webproc.CertFile: r.certA} {
		if b, err := os.ReadFile(filepath.Join(r.dir, f)); err != nil || string(b) != want {
			t.Errorf("%s: %v, %.40q", f, err, b)
		}
	}
	// The same desired state plans nothing more: the API's file is part of what is compared.
	a, _ := r.s.Actual(context.Background())
	if ops := r.s.Plan(d, a); len(ops) != 0 {
		t.Errorf("an unchanged state plans %v", kinds(ops))
	}
	row := func(path string) schema.EffRow { return r.effWithCert(r.certA, other).Rows(path)[0] }
	sa, _ := r.s.Status(context.Background(), row(system.APIServicePath))
	sw, _ := r.s.Status(context.Background(), row(system.WebServicePath))
	if sa["certificate-name"] != "apicert" || sw["certificate-name"] != system.Management || sa["certificate-fingerprint"] == sw["certificate-fingerprint"] {
		t.Errorf("status certificates: api %v %v, web %v %v", sa["certificate-name"], sa["certificate-fingerprint"], sw["certificate-name"], sw["certificate-fingerprint"])
	}
	// The API's certificate back to the web service's: its own files go, and a reload says so.
	r.set(system.APIServicePath, map[string]any{"disabled": false, "force": true, "port": 8444})
	st, _ = r.s.Desired(r.effWithCert(r.certA, other))
	d = st.(Desired)
	if d.Settings.API.OwnCertificate {
		t.Fatal("the API still has its own certificate with the same as the web service's")
	}
	a, _ = r.s.Actual(context.Background())
	if ops := r.s.Plan(d, a); len(ops) != 1 || ops[0].Kind != "reload" {
		t.Errorf("dropping the API's certificate plans %v, want a reload", kinds(ops))
	}
	if err := r.apply(d); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{webproc.APICertFile, webproc.APIKeyFile} {
		if _, err := os.Stat(filepath.Join(r.dir, f)); !os.IsNotExist(err) {
			t.Errorf("%s is still there: %v", f, err)
		}
	}
	// A shared port: never its own, whatever the row says (the commit refuses the difference).
	r.set(system.APIServicePath, map[string]any{"disabled": false, "force": true, "certificate": "01J0000000000000000000CE09"})
	st, _ = r.s.Desired(r.effWithCert(r.certA, other))
	if st.(Desired).Settings.API.OwnCertificate {
		t.Error("a shared port: the API was given a certificate of its own, which no socket of its own would serve")
	}
}

// The status shows which values hold each service's sockets and requests: on separate ports each its own,
// on a shared port each its own limits per request, the larger at accept, and shared-with naming the other.
func TestStatusShowsAppliedValues(t *testing.T) {
	r := newRig(t)
	r.set(system.WebServicePath, map[string]any{"login-rate": 4, "max-connections": 64, "per-source-max-connections": 3, "request-log": "all"})
	r.set(system.APIServicePath, map[string]any{"disabled": false, "force": true, "port": 8444, "login-rate": 9, "max-connections": 320, "per-source-max-connections": 7,
		"request-log": "none", "tls-version": "1.3"})
	if err := r.apply(r.desired(r.certA)); err != nil {
		t.Fatal(err)
	}
	row := func(path string) schema.EffRow { return r.eff(r.certA).Rows(path)[0] }
	sw, _ := r.s.Status(context.Background(), row(system.WebServicePath))
	sa, _ := r.s.Status(context.Background(), row(system.APIServicePath))
	check := func(what string, st map[string]any, want map[string]any) {
		t.Helper()
		for k, v := range want {
			if st[k] != v {
				t.Errorf("%s: %s = %v (%T), want %v", what, k, st[k], st[k], v)
			}
		}
	}
	check("web, own port", sw, map[string]any{"effective-login-rate": 4, "effective-max-connections": 64, "effective-per-source-max-connections": 3,
		"accept-max-connections": 64, "accept-per-source-max-connections": 3, "effective-request-log": "all", "effective-tls-version": "1.2"})
	check("api, own port", sa, map[string]any{"effective-login-rate": 9, "effective-max-connections": 320, "effective-per-source-max-connections": 7,
		"accept-max-connections": 320, "accept-per-source-max-connections": 7, "effective-request-log": "none", "effective-tls-version": "1.3"})
	if _, ok := sw["shared-with"]; ok {
		t.Error("separate ports, yet the web service says it shares")
	}
	// One port: each keeps its own limits per request, the sockets take the larger at accept.
	r.set(system.APIServicePath, map[string]any{"disabled": false, "force": true, "login-rate": 9, "max-connections": 320, "per-source-max-connections": 7, "request-log": "none"})
	if err := r.apply(r.desired(r.certA)); err != nil {
		t.Fatal(err)
	}
	sw, _ = r.s.Status(context.Background(), row(system.WebServicePath))
	sa, _ = r.s.Status(context.Background(), row(system.APIServicePath))
	check("web, shared", sw, map[string]any{"shared-with": "api", "effective-max-connections": 64, "accept-max-connections": 320, "accept-per-source-max-connections": 7, "effective-login-rate": 4})
	check("api, shared", sa, map[string]any{"shared-with": "web", "effective-max-connections": 320, "effective-per-source-max-connections": 7, "accept-max-connections": 320, "effective-login-rate": 9, "effective-tls-version": "1.2"})
	// Each service's own counters from the process's report, and the core's token-rate count on the API.
	r.s.SetTokenRateLimited(func() int64 { return 5 })
	r.s.Report(json.RawMessage(`{"counters":{"rate":7,"connection-limit":2},"services":{"web":{"rate":3,"connection-limit":0},"api":{"rate":4,"connection-limit":2}}}`))
	sw, _ = r.s.Status(context.Background(), row(system.WebServicePath))
	sa, _ = r.s.Status(context.Background(), row(system.APIServicePath))
	if sw["refused-rate"] != int64(3) || sa["refused-rate"] != int64(4) || sa["refused-connection-limit"] != int64(2) || sa["refused-token-rate"] != int64(5) {
		t.Errorf("counters: web rate %v, api rate %v conns %v token-rate %v", sw["refused-rate"], sa["refused-rate"], sa["refused-connection-limit"], sa["refused-token-rate"])
	}
	if _, ok := sw["refused-token-rate"]; ok {
		t.Error("the web service shows the API's token-rate count")
	}
	// Every value is held to the type its object declares.
	statuscheck.Check(t, r.eff(r.certA).Registry.Object(system.WebServicePath), sw)
	statuscheck.Check(t, r.eff(r.certA).Registry.Object(system.APIServicePath), sa)
}
