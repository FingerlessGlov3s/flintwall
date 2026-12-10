//go:build linux

package nettest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// A tiny MMDB writer, so a test's database holds only documentation ranges and private AS numbers.
// Nothing from a real database goes in a fixture.

type mmNode struct {
	kids [2]*mmNode
	data int // offset into the data section, plus one. Zero means none
}

// mmWriter builds a database from prefixes.
type mmWriter struct {
	root  *mmNode
	data  []byte
	typ   string
	count int
}

func newMMWriter(typ string) *mmWriter { return &mmWriter{root: &mmNode{}, typ: typ} }

func mmString(s string) []byte {
	if len(s) >= 29 {
		return append([]byte{byte(2<<5 | 29), byte(len(s) - 29)}, s...)
	}
	return append([]byte{byte(2<<5 | len(s))}, s...)
}

func mmUint32(n uint32) []byte {
	b := binary.BigEndian.AppendUint32(nil, n)
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	return append([]byte{byte(6<<5 | len(b))}, b...)
}

// mmMap writes a map. Keys go in the order given.
func mmMap(kv ...any) []byte {
	out := []byte{byte(7<<5 | len(kv)/2)}
	for i := 0; i < len(kv); i += 2 {
		out = append(out, mmString(kv[i].(string))...)
		switch v := kv[i+1].(type) {
		case string:
			out = append(out, mmString(v)...)
		case uint32:
			out = append(out, mmUint32(v)...)
		case []byte:
			out = append(out, v...)
		}
	}
	return out
}

func (w *mmWriter) add(prefix string, value []byte) {
	p := netip.MustParsePrefix(prefix)
	off := len(w.data)
	w.data = append(w.data, value...)
	bits := p.Bits()
	addr := p.Addr().As16()
	if p.Addr().Is4() {
		bits += 96
		v4 := p.Addr().As4()
		addr = [16]byte{}
		copy(addr[12:], v4[:])
	}
	n := w.root
	for i := 0; i < bits; i++ {
		b := addr[i/8] >> (7 - i%8) & 1
		if n.kids[b] == nil {
			n.kids[b] = &mmNode{}
		}
		n = n.kids[b]
	}
	n.data = off + 1
	w.count++
}

// bytes writes the file: a search tree of 32-bit records, the data section and the metadata.
func (w *mmWriter) bytes() []byte {
	var nodes []*mmNode
	var walk func(*mmNode)
	index := map[*mmNode]int{}
	walk = func(n *mmNode) {
		if n == nil || n.data != 0 {
			return
		}
		index[n] = len(nodes)
		nodes = append(nodes, n)
		walk(n.kids[0])
		walk(n.kids[1])
	}
	walk(w.root)
	count := len(nodes)
	rec := func(n *mmNode) uint32 {
		switch {
		case n == nil:
			return uint32(count) // no data
		case n.data != 0:
			return uint32(count + 16 + n.data - 1)
		}
		return uint32(index[n])
	}
	var out []byte
	for _, n := range nodes {
		out = binary.BigEndian.AppendUint32(out, rec(n.kids[0]))
		out = binary.BigEndian.AppendUint32(out, rec(n.kids[1]))
	}
	out = append(out, make([]byte, 16)...)
	out = append(out, w.data...)
	out = append(out, 0xab, 0xcd, 0xef)
	out = append(out, "MaxMind.com"...)
	meta := mmMap("node_count", uint32(count), "record_size", uint16Word(32), "ip_version", uint16Word(6),
		"database_type", w.typ, "languages", []byte{0, 4}, "binary_format_major_version", uint16Word(2),
		"binary_format_minor_version", uint16Word(0), "build_epoch", mmUint64(uint64(time.Now().Unix())), "description", mmMap("en", "test"))
	return append(out, meta...)
}

func uint16Word(n uint16) []byte {
	b := binary.BigEndian.AppendUint16(nil, n)
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	return append([]byte{byte(5<<5 | len(b))}, b...)
}

func mmUint64(n uint64) []byte {
	b := binary.BigEndian.AppendUint64(nil, n)
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	// Extended type: 0 in the top bits, then 9 - 7.
	return append([]byte{byte(len(b)), 2}, b...)
}

func countryRecord(code string) []byte {
	return mmMap("country", mmMap("iso_code", code, "names", mmMap("en", "Name of "+code)))
}

func asnRecord(n uint32, org string) []byte {
	return mmMap("autonomous_system_number", n, "autonomous_system_organization", org)
}

// testDatabases writes a country and an ASN file, holding documentation ranges and private AS numbers.
func testDatabases(t *testing.T, dir string, country map[string][]string, asn map[uint32][]string) (countryFile, asnFile string) {
	t.Helper()
	c := newMMWriter("GeoLite2-Country")
	var keys []string
	for k := range country {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, p := range country[k] {
			c.add(p, countryRecord(k))
		}
	}
	a := newMMWriter("GeoLite2-ASN")
	var nums []int
	for k := range asn {
		nums = append(nums, int(k))
	}
	sort.Ints(nums)
	for _, n := range nums {
		for _, p := range asn[uint32(n)] {
			a.add(p, asnRecord(uint32(n), fmt.Sprintf("Example Networks %d", n)))
		}
	}
	countryFile, asnFile = filepath.Join(dir, "country.mmdb"), filepath.Join(dir, "asn.mmdb")
	if err := os.WriteFile(countryFile, c.bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(asnFile, a.bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return countryFile, asnFile
}

// T-ALIAS-1 for geoip, with one country, two and negated, and for bgp-asn, on both families. Lookups
// of IPv6 addresses, including inside a larger network. An update changes the sets with no commit.
func TestCountryAndASAliases(t *testing.T) {
	dir := t.TempDir()
	l := newAliasLab(t)
	cf, af := testDatabases(t, dir,
		map[string][]string{"GB": {"10.1.0.0/24", "2001:db8:1001::/48"}, "FR": {"10.200.0.0/24", "2001:db8:f000::/36"}},
		map[uint32][]string{64500: {"10.1.0.0/24", "2001:db8:1000::/36"}, 64501: {"10.201.0.0/24", "2001:db8:f000::/36"}})
	x := l.b.Begin()
	x.Set("/firewall/ip-database", "", obj{"provider": "file", "file": cf, "asn-file": af})
	x.Add("/firewall/alias-list", obj{"name": "uk", "type": "geoip", "geoip-country": []string{"GB"}})
	x.Add("/firewall/alias-list", obj{"name": "fr", "type": "geoip", "geoip-country": []string{"FR"}})
	x.Add("/firewall/alias-list", obj{"name": "uk-fr", "type": "geoip", "geoip-country": []string{"GB", "FR"}})
	x.Add("/firewall/alias-list", obj{"name": "as500", "type": "bgp-asn", "asn": []int{64500}})
	x.Add("/firewall/alias-list", obj{"name": "as501", "type": "bgp-asn", "asn": []int{64501}})
	id := l.acceptRule(x, "uk", "src-alias")
	r := x.commitAcked()
	if r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	eventually(t, 10*time.Second, "the database's data is in the set", func() bool {
		return strings.Contains(nftSet(t, l.b.NS, "l_uk_v4"), "10.1.0.0/24")
	})
	for _, c := range []struct {
		alias string
		want  bool
	}{{"uk", true}, {"fr", false}, {"uk-fr", true}, {"!fr", true}, {"!uk", false}, {"as500", true}, {"as501", false}, {"!as501", true}} {
		y := l.b.Begin()
		y.Set("/firewall/rule", id, obj{"src-alias": c.alias})
		y.apply()
		l.b.NS.Try("conntrack", "-F")
		for _, f := range fams {
			l.checkAccept(t, f, "src-alias="+c.alias, c.want)
		}
	}
	// Only what a rule uses is in the kernel, so back to the first.
	y := l.b.Begin()
	y.Set("/firewall/rule", id, obj{"src-alias": "uk"})
	y.apply()
	// A deny of one country, on the same path. The set in the kernel holds only what it selects.
	if got := nftSet(t, l.b.NS, "l_uk_v6"); !strings.Contains(got, "2001:db8:1001::/48") || strings.Contains(got, "2001:db8:f000") {
		t.Errorf("the country's set: %s", got)
	}
	// A lookup of an IPv6 address, inside a larger network, and an address it has no data for.
	info := l.b.Action("/rest/firewall/ip-database/action/info", obj{"addresses": []string{"2001:db8:1001:ab::1", "2001:db8:1fff::1", "2001:db8:eeee::1", "10.201.0.5"}})
	rows := info["addresses"].([]any)
	if len(rows) != 4 {
		t.Fatalf("info: %v", info)
	}
	first := rows[0].(obj)
	if first["country"] != "GB" || fmt.Sprint(first["as-number"]) != "64500" || first["organisation"] != "Example Networks 64500" || first["network"] != "2001:db8:1000::/36" {
		t.Errorf("an IPv6 address inside a larger network: %v", first)
	}
	if rows[1].(obj)["as-number"] == nil || rows[1].(obj)["country"] != nil {
		t.Errorf("an address in the AS network and no country's: %v", rows[1])
	}
	if rows[2].(obj)["country"] != nil || rows[2].(obj)["as-number"] != nil {
		t.Errorf("an address the data has nothing for: %v", rows[2])
	}
	if fmt.Sprint(rows[3].(obj)["as-number"]) != "64501" {
		t.Errorf("an IPv4 address: %v", rows[3])
	}
	if !strings.Contains(fmt.Sprint(info["attribution"]), "MaxMind") {
		t.Errorf("no attribution: %v", info)
	}
	// Lookup in aliases names why, by country and by AS.
	look := l.b.Action("/rest/firewall/alias-list/action/lookup", obj{"address": "2001:db8:1001:ab::1"})
	if look["country"] != "GB" || !strings.Contains(fmt.Sprint(look["aliases"]), "country GB") || !strings.Contains(fmt.Sprint(look["aliases"]), "as500") {
		t.Errorf("lookup: %v", look)
	}
	// An update changes the sets, with no commit.
	rev := l.b.revisions()
	testDatabases(t, dir,
		map[string][]string{"GB": {"10.1.0.0/24", "2001:db8:1001::/48", "2001:db8:2222::/48"}, "FR": {"10.200.0.0/24"}},
		map[uint32][]string{64500: {"10.1.0.0/24"}})
	eventually(t, 15*time.Second, "the set follows the file", func() bool {
		return strings.Contains(nftSet(t, l.b.NS, "l_uk_v6"), "2001:db8:2222::/48")
	})
	if got := l.b.revisions(); got != rev {
		t.Errorf("a database update made a revision: %d to %d", rev, got)
	}
	// With its file gone, a deny treats it as everything, and an accept as nothing, and an alarm says so.
	os.Remove(cf)
	eventually(t, 15*time.Second, "a missing database raises an alarm", func() bool {
		l.b.Action("/rest/system/drift/action/repair", obj{})
		return strings.Contains(fmt.Sprint(l.b.alarms()), "ip-database-unreadable")
	})
	l.b.NS.Try("conntrack", "-F")
	for _, f := range fams {
		l.checkAccept(t, f, "an accept on a country with no database", false)
	}
}

// T-ALIAS-3 and T-ALIAS-5 for a download: what's bad is refused, and the last good stays. A superseded
// version is gone. What a download uses never goes in an export, and nor does the key.
func TestDatabaseDownload(t *testing.T) {
	dir := t.TempDir()
	dbDir := filepath.Join(dir, "db")
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	serveAll(t, wan, []int{443, 80}, nil)
	feed := startFeed(t, wan.ns, joinPort(wan.addr4, 8000))
	b.Args = append(b.Args, "--ip-database-dir", dbDir, "--ip-database-url", "http://"+joinPort(wan.addr4, 8000)+"/{edition}.tar.gz")
	b.Start()
	l := &aliasLab{b, lan, wan}
	publish := func(networks int) {
		t.Helper()
		c := newMMWriter("GeoLite2-Country")
		c.add(lan.addr4+"/32", countryRecord("GB"))
		c.add(lan.addr6+"/128", countryRecord("GB"))
		for i := 0; i < networks; i++ {
			c.add(fmt.Sprintf("11.%d.%d.0/24", i>>8, i&0xff), countryRecord("FR"))
		}
		writeTarGz(t, filepath.Join(feed.dir, "GeoLite2-Country.tar.gz"), "GeoLite2-Country.mmdb", c.bytes())
		a := newMMWriter("GeoLite2-ASN")
		a.add(lan.addr4+"/32", asnRecord(64500, "Example"))
		writeTarGz(t, filepath.Join(feed.dir, "GeoLite2-ASN.tar.gz"), "GeoLite2-ASN.mmdb", a.bytes())
	}
	publish(10)
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"80"}})
	x.Set("/firewall/ip-database", "", obj{"provider": "maxmind", "account-id": "12345", "license-key": "planted-licence-key-value"})
	x.Add("/firewall/alias-list", obj{"name": "uk", "type": "geoip", "geoip-country": []string{"GB"}})
	l.acceptRule(x, "uk", "src-alias")
	x.apply()
	eventually(t, 15*time.Second, "the download's data is in the set", func() bool {
		return strings.Contains(nftSet(t, b.NS, "l_uk_v4"), lan.addr4)
	})
	l.checkAccept(t, ipv4, "from the downloaded database", true)
	st := b.Status("/firewall/ip-database", "")
	if !strings.Contains(fmt.Sprint(st["state"]), "ok") || !strings.Contains(fmt.Sprint(st["attribution"]), "MaxMind") {
		t.Errorf("status: %v", st)
	}
	files, _ := os.ReadDir(dbDir)
	if len(files) != 2 {
		t.Errorf("after a download, %d files: %v", len(files), files)
	}
	// Each bad download is refused, and the last good stays.
	update := func() error {
		code, data := b.do("POST", "/rest/firewall/ip-database/action/update", "", obj{})
		if code >= 300 {
			return fmt.Errorf("%s", data)
		}
		return nil
	}
	for _, c := range []struct {
		what string
		set  func()
	}{
		{"HTTP 429", func() { feed.status(t, 429) }},
		{"not gzip", func() {
			os.Remove(filepath.Join(feed.dir, "status"))
			os.WriteFile(filepath.Join(feed.dir, "GeoLite2-Country.tar.gz"), []byte("an error page"), 0o644)
		}},
		{"no database in it", func() {
			writeTarGz(t, filepath.Join(feed.dir, "GeoLite2-Country.tar.gz"), "readme.txt", []byte("nothing"))
		}},
		{"not a database", func() {
			writeTarGz(t, filepath.Join(feed.dir, "GeoLite2-Country.tar.gz"), "GeoLite2-Country.mmdb", []byte("rubbish"))
		}},
		{"the wrong edition", func() {
			a := newMMWriter("Something-Else")
			a.add(lan.addr4+"/32", countryRecord("GB"))
			writeTarGz(t, filepath.Join(feed.dir, "GeoLite2-Country.tar.gz"), "GeoLite2-Country.mmdb", a.bytes())
		}},
		{"far too few networks", func() {
			a := newMMWriter("GeoLite2-Country")
			a.add("192.0.2.0/24", countryRecord("FR"))
			writeTarGz(t, filepath.Join(feed.dir, "GeoLite2-Country.tar.gz"), "GeoLite2-Country.mmdb", a.bytes())
		}},
	} {
		c.set()
		if err := update(); err == nil {
			t.Errorf("%s: the download was taken", c.what)
		}
		if !strings.Contains(nftSet(t, b.NS, "l_uk_v4"), lan.addr4) {
			t.Errorf("%s: the last good data went", c.what)
		}
		files, _ := os.ReadDir(dbDir)
		for _, fi := range files {
			if strings.HasSuffix(fi.Name(), ".new") {
				t.Errorf("%s left %s", c.what, fi.Name())
			}
		}
		publish(10)
	}
	// A new version replaces the old, with no second file left.
	publish(20)
	time.Sleep(1100 * time.Millisecond)
	if err := update(); err != nil {
		t.Errorf("a good update: %v", err)
	}
	files, _ = os.ReadDir(dbDir)
	if len(files) != 2 {
		t.Errorf("a superseded version stayed: %v", files)
	}
	// Export holds the codes and not the prefixes, and no key.
	code, data := b.do("GET", "/rest/export", "", nil)
	if code != 200 {
		t.Fatalf("export: %d", code)
	}
	if strings.Contains(string(data), "planted-licence-key-value") {
		t.Error("the licence key is in an export")
	}
	if strings.Contains(string(data), lan.addr4+"/32") {
		t.Error("a database's prefix is in an export")
	}
	if b.onDisk("planted-licence-key-value") {
		t.Error("the licence key is on disk in the clear")
	}
	// delete-data takes them.
	b.Action("/rest/firewall/ip-database/action/delete-data", obj{})
	files, _ = os.ReadDir(dbDir)
	if len(files) != 0 {
		t.Errorf("delete-data left %v", files)
	}
}

func writeTarGz(t *testing.T, path, name string, data []byte) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "dir/" + name, Mode: 0o644, Size: int64(len(data))})
	tw.Write(data)
	tw.Close()
	gz.Close()
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}
