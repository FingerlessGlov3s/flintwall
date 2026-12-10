package fw

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// dbConfig points /firewall/ip-database at files.
func dbConfig(t *testing.T, country, asn string) *schema.Config {
	t.Helper()
	b := schema.EmptyConfig().Edit()
	o := portMapObject(fwschema.DBPath)
	r := schema.NewRow(schema.SingletonID, "")
	for k, v := range map[string]any{"provider": "file", "file": country, "asn-file": asn} {
		val, err := o.Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatalf("%s=%v: %v", k, v, err)
		}
		r = r.With(k, val)
	}
	b.Put(fwschema.DBPath, r)
	return b.Done()
}

func writeGeo(t *testing.T, dir, cc string, as uint32, org string, mod time.Time) (string, string) {
	t.Helper()
	c, a := newMMWriter("GeoLite2-Country"), newMMWriter("GeoLite2-ASN")
	for _, p := range []string{"198.51.100.0/24", "2001:db8:1001::/48"} {
		c.add(p, countryRecord(cc))
		a.add(p, asnRecord(as, org))
	}
	cp, ap := filepath.Join(dir, "country.mmdb"), filepath.Join(dir, "asn.mmdb")
	for path, w := range map[string]*mmWriter{cp: c, ap: a} {
		if err := os.WriteFile(path, w.bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
	return cp, ap
}

// A-759, A-802: a database swapped for a new release moves GeoSource's number, which is what sends
// the helper the new files (connHelper.tick), and the new release's answers are the ones read, on
// both families. The control is the number and the answers before the swap, which are the old
// release's, and a load with nothing new, which leaves the number where it was.
func TestADatabaseSwapIsSentToTheHelper(t *testing.T) {
	dir := t.TempDir()
	d := newIPDB(Options{Now: time.Now}, nil)
	t.Cleanup(func() { d.DeleteData(dbConfig(t, "", "")) })
	day := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	cp, ap := writeGeo(t, dir, "GB", 64500, "Example Networks A", day)
	c := dbConfig(t, cp, ap)
	if !d.load(c) {
		t.Fatal("nothing loaded")
	}
	answers := func(cc string, as uint, org string) {
		t.Helper()
		for _, s := range []string{"198.51.100.7", "2001:db8:1001::7"} {
			i := d.Info(netip.MustParseAddr(s))
			if i["country"] != cc || i["as-number"] != as || i["organisation"] != org {
				t.Errorf("%s: %v, want %s AS%d %s", s, i, cc, as, org)
			}
		}
	}
	answers("GB", 64500, "Example Networks A")
	gotC, gotA, _, gen := d.GeoSource()
	if gotC != cp || gotA != ap {
		t.Errorf("the helper would be sent %q and %q", gotC, gotA)
	}
	if m := d.memoryWords(); !strings.Contains(m, "country: 0.0 MB") || !strings.Contains(m, "asn: 0.0 MB") || !strings.Contains(m, "city: read in, not locked") {
		t.Errorf("memory: %s", m)
	}
	if d.load(c) {
		t.Error("a load with nothing new said it changed")
	}
	if _, _, _, g := d.GeoSource(); g != gen {
		t.Errorf("nothing new moved the number from %d to %d, so the helper would be sent the files again", gen, g)
	}
	writeGeo(t, dir, "FR", 64501, "Example Networks B", day.Add(72*time.Hour))
	if !d.load(c) {
		t.Fatal("the new release wasn't loaded")
	}
	if _, _, _, g := d.GeoSource(); g == gen {
		t.Error("the swap left the number where it was, so the helper keeps the old release")
	}
	answers("FR", 64501, "Example Networks B")
}

// Delete-data moves GeoSource's number and clears its paths, so the helper is sent no files and
// stops writing country and AS fields from its own copies. The control is the same loaded database before
// the delete, which has paths.
func TestDeleteDataTellsTheHelper(t *testing.T) {
	dir := t.TempDir()
	d := newIPDB(Options{Now: time.Now}, nil)
	day := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	cp, ap := writeGeo(t, dir, "GB", 64500, "Example Networks A", day)
	c := dbConfig(t, cp, ap)
	if !d.load(c) {
		t.Fatal("nothing loaded")
	}
	gotC, gotA, _, gen := d.GeoSource()
	if gotC != cp || gotA != ap {
		t.Fatalf("control: the helper would be sent %q and %q", gotC, gotA)
	}
	if err := d.DeleteData(c); err != nil {
		t.Fatal(err)
	}
	gotC, gotA, _, g := d.GeoSource()
	if gotC != "" || gotA != "" || g == gen {
		t.Errorf("after delete-data: paths %q %q, number %d (was %d); the helper keeps its copies", gotC, gotA, g, gen)
	}
	if i := d.Info(netip.MustParseAddr("198.51.100.7")); i["country"] != nil && i["country"] != "" {
		t.Errorf("the core still answers from the deleted database: %v", i)
	}
}

// A database's date is the build time in its own metadata, not its file's time. A database built
// two months ago and copied to the box today is stale (and raises the stale and old alarms), and its date
// says so. The control is a fresh build, whose file time is the same: ok, no alarm, today's date.
func TestDatabaseDateIsItsBuildTime(t *testing.T) {
	now := time.Now()
	write := func(built time.Time) (*ipdb, *schema.Config) {
		dir := t.TempDir()
		cw, aw := newMMWriter("GeoLite2-Country"), newMMWriter("GeoLite2-ASN")
		cw.built, aw.built = built, built
		for _, p := range []string{"198.51.100.0/24", "2001:db8:1001::/48"} {
			cw.add(p, countryRecord("GB"))
			aw.add(p, asnRecord(64500, "Example Networks A"))
		}
		cp, ap := filepath.Join(dir, "country.mmdb"), filepath.Join(dir, "asn.mmdb")
		for path, w := range map[string]*mmWriter{cp: cw, ap: aw} {
			if err := os.WriteFile(path, w.bytes(), 0o644); err != nil { // its file time is now
				t.Fatal(err)
			}
		}
		d := newIPDB(Options{Now: time.Now}, nil)
		t.Cleanup(func() { d.DeleteData(dbConfig(t, "", "")) })
		c := dbConfig(t, cp, ap)
		d.load(c)
		return d, c
	}
	old := now.AddDate(0, 0, -60)
	d, c := write(old)
	st := d.Status(c)
	if s, _ := st["state"].(string); !strings.Contains(s, "country: stale") || !strings.Contains(s, "asn: stale") {
		t.Errorf("a 60 day old build copied in today: state %q", s)
	}
	if s, _ := st["database-date"].(string); !strings.Contains(s, old.UTC().Format("2006-01-02")) {
		t.Errorf("the date is %q, want the build's %s", s, old.UTC().Format("2006-01-02"))
	}
	d.Refresh(context.Background(), c, func() {})
	got := map[string]bool{}
	for _, a := range d.Alerts() {
		got[a.Kind] = true
	}
	if !got["ip-database-stale:country"] {
		t.Errorf("no stale alarm for the old build: %v", got)
	}
	d, c = write(now)
	if s, _ := d.Status(c)["state"].(string); !strings.Contains(s, "country: ok") || !strings.Contains(s, "asn: ok") {
		t.Errorf("control, a fresh build: state %q", s)
	}
	d.Refresh(context.Background(), c, func() {})
	for _, a := range d.Alerts() {
		if strings.HasPrefix(a.Kind, "ip-database-stale") {
			t.Errorf("control: %s raised for a fresh build", a.Kind)
		}
	}
}
