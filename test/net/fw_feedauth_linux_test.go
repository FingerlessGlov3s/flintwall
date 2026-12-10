//go:build linux

package nettest

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// seen reads what a fake feed server was asked, one request a line.
func (f *fakeFeed) seen() string {
	b, _ := os.ReadFile(filepath.Join(f.dir, "seen"))
	return string(b)
}

// T-ALIAS-* for url-auth, A-174, on both families. A feed that answers only with the right
// Authorization gives its data to the alias that sends it, which then lets traffic in, and an alias
// of the same URL without it gets 401, no data and an alarm, as the control. The header is what was
// written, read at the server. The secret is in no reply, export or file on the box.
func TestFeedWithItsOwnAuthorization(t *testing.T) {
	l := newAliasLab(t)
	feed := startFeed(t, l.wan.ns, joinPort(l.wan.addr4, 8000))
	feed.set(t, l.lan.addr4+"\n"+l.lan.addr6+"\n")
	token := "Bearer planted-feed-token-value"
	if err := os.WriteFile(filepath.Join(feed.dir, "auth"), []byte(token), 0o644); err != nil {
		t.Fatal(err)
	}
	x := l.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "authed", "type": "url-refresh", "url": feed.url, "allow-http": true, "url-auth": token})
	x.Add("/firewall/alias-list", obj{"name": "anon", "type": "url-refresh", "url": feed.url, "allow-http": true})
	id := l.acceptRule(x, "authed", "src-alias")
	if r := x.commitAcked(); r.Status != "applied" || !r.hasProblem("W-FW-54", "warning") {
		t.Fatalf("url-auth over plain HTTP should apply, with W-FW-54: %s", r)
	}
	eventually(t, 15*time.Second, "the feed's data is in the set", func() bool {
		return strings.Contains(nftSet(t, l.b.NS, "l_authed_v4"), l.lan.addr4)
	})
	for _, f := range fams {
		l.checkAccept(t, f, "a feed fetched with url-auth", true)
	}
	if !strings.Contains(feed.seen(), fmt.Sprintf("auth=%q", token)) {
		t.Errorf("the server never saw the header as written:\n%s", feed.seen())
	}
	// The control: the same URL with no url-auth is refused, has nothing, and says so.
	y := l.b.Begin()
	y.Set("/firewall/rule", id, obj{"src-alias": "anon"})
	y.apply()
	eventually(t, 15*time.Second, "the alias without url-auth says it failed", func() bool {
		return strings.Contains(fmt.Sprint(l.b.Status("/firewall/alias-list", "anon")["last-error"]), "401")
	})
	l.b.NS.Try("conntrack", "-F")
	for _, f := range fams {
		l.checkAccept(t, f, "the same feed with no url-auth", false)
	}
	if !strings.Contains(strings.Join(l.b.alarms(), "\n"), "anon") {
		t.Errorf("no alarm for the feed that failed: %v", l.b.alarms())
	}
	// The secret goes nowhere it shouldn't.
	if row := l.b.Get("/rest/firewall/alias-list/authed"); strings.Contains(fmt.Sprint(row), "planted-feed-token") {
		t.Errorf("the row shows the secret: %v", row)
	}
	code, data := l.b.do("GET", "/rest/export", "", nil)
	if code >= 300 || strings.Contains(string(data), "planted-feed-token") {
		t.Errorf("export: %d, or it has the secret", code)
	}
	if l.b.onDisk("planted-feed-token") || strings.Contains(l.b.Log(), "planted-feed-token") {
		t.Error("the secret is on disk in the clear, or in the log")
	}
}

// mmArray writes an array.
func mmArray(items ...[]byte) []byte {
	out := []byte{byte(len(items)), 4}
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

// placeRecord is a country with its continent, and optionally a city and a region, as MaxMind's
// country and city databases lay them out.
func placeRecord(country, continent, city, region, code string) []byte {
	kv := []any{"continent", mmMap("code", continent), "country", mmMap("iso_code", country, "names", mmMap("en", "Name of "+country))}
	if city != "" {
		kv = append(kv, "city", mmMap("names", mmMap("en", city)), "subdivisions", mmArray(mmMap("iso_code", code, "names", mmMap("en", region))))
	}
	return mmMap(kv...)
}

// T-ALIAS-* for geoip-continent, A-174, on both families, from a database built here. The client is
// in GB, in Europe: an alias of Europe lets it in, one of North America doesn't, against the control
// port, and one of a country elsewhere and Europe lets it in by the continent. The set holds what the
// continent selects, and nothing of the other's, read from nft.
func TestContinentAliases(t *testing.T) {
	dir := t.TempDir()
	l := newAliasLab(t)
	c := newMMWriter("GeoLite2-Country")
	c.add("10.1.0.0/24", placeRecord("GB", "EU", "", "", ""))
	c.add("2001:db8:1001::/48", placeRecord("GB", "EU", "", "", ""))
	c.add("10.200.0.0/24", placeRecord("US", "NA", "", "", ""))
	c.add("2001:db8:f000::/36", placeRecord("US", "NA", "", "", ""))
	file := filepath.Join(dir, "country.mmdb")
	if err := os.WriteFile(file, c.bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	x := l.b.Begin()
	x.Set("/firewall/ip-database", "", obj{"provider": "file", "file": file})
	x.Add("/firewall/alias-list", obj{"name": "eu", "type": "geoip", "geoip-continent": []string{"EU"}})
	x.Add("/firewall/alias-list", obj{"name": "na", "type": "geoip", "geoip-continent": []string{"NA"}})
	x.Add("/firewall/alias-list", obj{"name": "fr-or-eu", "type": "geoip", "geoip-country": []string{"FR"}, "geoip-continent": []string{"EU"}})
	id := l.acceptRule(x, "eu", "src-alias")
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	eventually(t, 10*time.Second, "the continent's networks are in the set", func() bool {
		return strings.Contains(nftSet(t, l.b.NS, "l_eu_v4"), "10.1.0.0/24")
	})
	if got := nftSet(t, l.b.NS, "l_eu_v6"); !strings.Contains(got, "2001:db8:1001::/48") || strings.Contains(got, "2001:db8:f000") {
		t.Errorf("Europe's set: %s", got)
	}
	for _, cs := range []struct {
		alias string
		want  bool
	}{{"eu", true}, {"na", false}, {"fr-or-eu", true}, {"!na", true}} {
		y := l.b.Begin()
		y.Set("/firewall/rule", id, obj{"src-alias": cs.alias})
		y.apply()
		l.b.NS.Try("conntrack", "-F")
		for _, f := range fams {
			l.checkAccept(t, f, "src-alias="+cs.alias, cs.want)
		}
	}
}

// T-ALIAS-* for the database from a private mirror, and city-edition, A-175, on both families. With
// url set, every edition comes from there by its name, with the licence key in the header, read at the
// server, and nothing is asked of anywhere else. With city-edition off, info has no city, as the
// control. On, it downloads the city database too, and info has the city and region it holds, for
// an address of each family, with its own state.
func TestDatabaseFromAMirrorWithCities(t *testing.T) {
	dir := t.TempDir()
	dbDir := filepath.Join(dir, "db")
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	feed := startFeed(t, wan.ns, joinPort(wan.addr4, 8000))
	b.Args = append(b.Args, "--ip-database-dir", dbDir)
	b.Start()
	write := func(edition string, w *mmWriter) {
		writeTarGz(t, filepath.Join(feed.dir, "mirror", edition+".tar.gz"), edition+".mmdb", w.bytes())
	}
	os.MkdirAll(filepath.Join(feed.dir, "mirror"), 0o755)
	c := newMMWriter("GeoLite2-Country")
	c.add(lan.addr4+"/32", placeRecord("GB", "EU", "", "", ""))
	c.add(lan.addr6+"/128", placeRecord("GB", "EU", "", "", ""))
	write("GeoLite2-Country", c)
	a := newMMWriter("GeoLite2-ASN")
	a.add(lan.addr4+"/32", asnRecord(64500, "Example"))
	write("GeoLite2-ASN", a)
	ci := newMMWriter("GeoLite2-City")
	ci.add(lan.addr4+"/32", placeRecord("GB", "EU", "Testville", "Testshire", "TS"))
	ci.add(lan.addr6+"/128", placeRecord("GB", "EU", "Sixton", "Sixshire", "SX"))
	write("GeoLite2-City", ci)
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	mirror := "http://" + joinPort(wan.addr4, 8000) + "/mirror/{edition}.tar.gz"
	x.Set("/firewall/ip-database", "", obj{"provider": "maxmind", "account-id": "12345", "license-key": "planted-licence-key-value", "url": mirror, "allow-http": true})
	if r := x.commitAcked(); r.Status != "applied" || !r.hasProblem("W-FW-54", "warning") {
		t.Fatalf("a mirror over plain HTTP should apply, with W-FW-54: %s", r)
	}
	info := func() []obj {
		t.Helper()
		out := b.Action("/rest/firewall/ip-database/action/info", obj{"addresses": []string{lan.addr4, lan.addr6}})
		var got []obj
		list, _ := out["addresses"].([]any)
		if list == nil {
			list, _ = out["results"].([]any)
		}
		for _, it := range list {
			got = append(got, it.(obj))
		}
		if len(got) != 2 {
			t.Fatalf("info: %v", out)
		}
		return got
	}
	eventually(t, 20*time.Second, "the mirror's country data is in use", func() bool {
		return strings.Contains(fmt.Sprint(b.Action("/rest/firewall/ip-database/action/info", obj{"addresses": []string{lan.addr4}})), "GB")
	})
	for _, r := range info() {
		if r["country"] != "GB" || r["city"] != nil || r["region"] != nil {
			t.Errorf("with city-edition off, info should have the country and no city: %v", r)
		}
	}
	y := b.Begin()
	y.Set("/firewall/ip-database", "", obj{"city-edition": "GeoLite2-City"})
	if r := y.commitAcked(); r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	b.Action("/rest/firewall/ip-database/action/update", obj{})
	eventually(t, 20*time.Second, "the city database is in use", func() bool {
		return strings.Contains(fmt.Sprint(b.Action("/rest/firewall/ip-database/action/info", obj{"addresses": []string{lan.addr4}})), "Testville")
	})
	got := info()
	for i, want := range []map[string]string{{"city": "Testville", "region": "Testshire", "region-code": "TS"}, {"city": "Sixton", "region": "Sixshire", "region-code": "SX"}} {
		for k, v := range want {
			if fmt.Sprint(got[i][k]) != v {
				t.Errorf("info for %v: %s is %v, wanted %s", got[i]["address"], k, got[i][k], v)
			}
		}
	}
	if st := fmt.Sprint(b.Status("/firewall/ip-database", "")["state"]); !strings.Contains(st, "city: ok") {
		t.Errorf("state: %s", st)
	}
	seen := feed.seen()
	auth := fmt.Sprintf("auth=%q", "Basic "+base64.StdEncoding.EncodeToString([]byte("12345:planted-licence-key-value")))
	for _, e := range []string{"GeoLite2-Country", "GeoLite2-ASN", "GeoLite2-City"} {
		if !strings.Contains(seen, "GET /mirror/"+e+".tar.gz "+auth) {
			t.Errorf("the mirror wasn't asked for %s with the licence key:\n%s", e, seen)
		}
	}
	if files, _ := os.ReadDir(dbDir); len(files) != 3 {
		t.Errorf("after the downloads, %d files: %v", len(files), files)
	}
}
