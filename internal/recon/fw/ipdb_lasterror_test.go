package fw

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// M8-IPDB-STALE-ERROR: a download that succeeds clears the last failure from the status and its alarm, whether the
// background check or the update action made it. The failure first (a 401, as the provider answers a refused
// key) shows, so a status that never showed one could not pass.
func TestADownloadThatSucceedsClearsTheLastError(t *testing.T) {
	w := newMMWriter("GeoLite2-Country")
	for _, p := range []string{"198.51.100.0/24", "2001:db8:1001::/48"} {
		w.add(p, countryRecord("GB"))
	}
	var tgz bytes.Buffer
	gz := gzip.NewWriter(&tgz)
	tw := tar.NewWriter(gz)
	body := w.bytes()
	tw.WriteHeader(&tar.Header{Name: "GeoLite2-Country_20261101/GeoLite2-Country.mmdb", Mode: 0o644, Size: int64(len(body))})
	tw.Write(body)
	tw.Close()
	gz.Close()
	var refuse atomic.Bool
	refuse.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if refuse.Load() {
			http.Error(rw, "no", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet {
			rw.Write(tgz.Bytes())
		}
	}))
	defer srv.Close()
	d := newIPDB(Options{Now: time.Now, DBURL: srv.URL + "/{edition}", DBDir: t.TempDir()}, nil)
	t.Cleanup(func() { d.DeleteData(schema.EmptyConfig()) })
	o := portMapObject(fwschema.DBPath)
	row := schema.NewRow(schema.SingletonID, "")
	for k, v := range map[string]any{"provider": "maxmind", "account-id": "123456", "asn-edition": "none", "allow-http": true} {
		val, err := o.Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatalf("%s=%v: %v", k, v, err)
		}
		row = row.With(k, val)
	}
	b := schema.EmptyConfig().Edit()
	b.Put(fwschema.DBPath, row)
	cfg := b.Done()
	lastErr := func() any { return d.Status(cfg)["last-error"] }

	if err := d.updateNow(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("a refused key: %v", err)
	}
	if got, _ := lastErr().(string); !strings.Contains(got, "401") {
		t.Fatalf("the failure is not in the status: %q", got)
	}
	if len(d.Alerts()) == 0 {
		t.Error("the failure has no alarm")
	}
	refuse.Store(false)
	if err := d.updateNow(context.Background(), cfg); err != nil {
		t.Fatalf("the download that works: %v", err)
	}
	if got, _ := lastErr().(string); got != "" {
		t.Errorf("last-error after a download that succeeded: %q", got)
	}
	for _, a := range d.Alerts() {
		if strings.Contains(a.Detail, "download failed") {
			t.Errorf("the failure's alarm is still raised: %+v", a)
		}
	}
}
