package fw

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/store"
)

// Attribution is what MaxMind's terms require wherever its data is shown.
const Attribution = "This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com."

// ipdb holds the country and AS databases. Files are read directly, as they arrive in address
// order, so one pass merges them (D-56).
type ipdb struct {
	o   Options
	dir *store.Dir

	// mu is held for reading by a lookup and for writing to swap a database, so lookups don't wait on
	// each other (A-759). loadMu lets one load open files at a time, outside mu.
	mu        sync.RWMutex
	loadMu    sync.Mutex
	setMu     sync.Mutex // the set caches, written by Countries and ASNs under mu held for reading
	mem       map[string]dbMem
	country   *maxminddb.Reader
	asn       *maxminddb.Reader
	city      *maxminddb.Reader // for the address details only
	countryAt time.Time
	asnAt     time.Time
	cityAt    time.Time
	// loadedFrom is the path each open database was read from: a file at another path with the same
	// modification time is another file, and is loaded (R8-RUNNING-IPDB-1).
	loadedFrom map[string]string
	// built is each database's own build time (its metadata), which is the date it has and what the
	// stale and old judgements read; the file's modification time is only for noticing a change.
	built     map[string]time.Time
	cacheC    map[string][2][]nft.Range
	cacheA    map[string][2][]nft.Range
	matchOn   string
	counts    map[string][2]int
	lastCheck time.Time
	lastDL    time.Time
	lastErr   string
	nextCheck time.Time
	busy      bool
	// started is the first Refresh, the core's start, and failures the background checks failed in a row:
	// a failed check is tried again soon, and one that only found no route in the first minutes after the
	// start is not an alarm (A-5531).
	started  time.Time
	failures int
	// updateFn is update, which a test replaces.
	updateFn func(ctx context.Context, c *schema.Config, force bool) error
	alerts    map[string]string
	provider  string
	secrets   SecretReader

	// The files country and AS were read from, and a number that moves whenever either changes, for
	// the connection log's helper, which reads them itself (A-765).
	countryPath, asnPath string
	geoGen               uint64
}

// SecretReader resolves a secret reference, only ever when it's needed.
type SecretReader interface {
	Get(ref string) ([]byte, error)
}

func newIPDB(o Options, dir *store.Dir) *ipdb {
	d := &ipdb{o: o, dir: dir, cacheC: map[string][2][]nft.Range{}, cacheA: map[string][2][]nft.Range{}, counts: map[string][2]int{}, alerts: map[string]string{},
		mem: map[string]dbMem{}}
	if o.Now != nil {
		d.started = o.Now() // the core's start: a database configured later gets no grace
	}
	return d
}

// dbMem is a database held in memory: country and AS, which every connection record reads. City is
// read in and not locked, as only the details action uses it.
type dbMem struct {
	mem     []byte
	lockErr string
}

// SetSecrets gives the database a way to its licence key.
func (d *ipdb) SetSecrets(s SecretReader) {
	d.mu.Lock()
	d.secrets = s
	d.mu.Unlock()
}

// HasCountry says whether there's data to use.
func (d *ipdb) HasCountry() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.country != nil
}

// HasASN says whether there's data to use.
func (d *ipdb) HasASN() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.asn != nil
}

// Alerts lists what's wrong with the data.
func (d *ipdb) Alerts() []recon.Alert {
	d.mu.Lock()
	defer d.mu.Unlock()
	keys := make([]string, 0, len(d.alerts))
	for k := range d.alerts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []recon.Alert
	for _, k := range keys {
		out = append(out, recon.Alert{Kind: k, Detail: d.alerts[k]})
	}
	return out
}

// otherwise it's read in and left unlocked. Neither is mapped from the file.
// otherwise it's mapped, and read as lookups need it.
func (d *ipdb) openFile(path string, held bool) (*maxminddb.Reader, time.Time, dbMem, error) {
	// Before any open that could wait: this runs in the firewall's pass, under its lock.
	if err := checkDatabaseFile(path); err != nil {
		return nil, time.Time{}, dbMem{}, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, time.Time{}, dbMem{}, err
	}
	if !held {
		// Read in, not mapped: a file copied over in place would fault a mapping.
		b, err := readDatabaseFile(path)
		if err != nil {
			return nil, time.Time{}, dbMem{}, err
		}
		r, err := maxminddb.OpenBytes(b)
		return r, fi.ModTime(), dbMem{}, err
	}
	mem, lockErr, err := mapDatabase(path)
	if err != nil {
		return nil, time.Time{}, dbMem{}, err
	}
	r, err := maxminddb.OpenBytes(mem)
	if err != nil {
		unmapDatabase(mem)
		return nil, time.Time{}, dbMem{}, err
	}
	m := dbMem{mem: mem}
	if lockErr != nil {
		m.lockErr = lockErr.Error()
	}
	return r, fi.ModTime(), m, nil
}

func (d *ipdb) paths(c *schema.Config) (country, asn, city string) {
	row := fwschema.Singleton(c, fwschema.DBPath)
	switch fwschema.Get(&fwschema.Database, row, "provider").Str() {
	case "file":
		return row.Get("file").Str(), row.Get("asn-file").Str(), row.Get("city-file").Str()
	case "maxmind":
		base := d.o.DBDir
		if base == "" {
			base = d.dir.Path()
		}
		cty := filepath.Join(base, fwschema.Get(&fwschema.Database, row, "country-edition").Str()+".mmdb")
		as := ""
		if e := fwschema.Get(&fwschema.Database, row, "asn-edition").Str(); e != "none" {
			as = filepath.Join(base, e+".mmdb")
		}
		ci := ""
		if e := fwschema.Get(&fwschema.Database, row, "city-edition").Str(); e != "none" {
			ci = filepath.Join(base, e+".mmdb")
		}
		return cty, as, ci
	}
	return "", "", ""
}

// load opens what the config points at, if it's changed. It reports whether anything moved. A new
// file is opened, read through, and for country and AS read into memory and locked there, before it
// takes the old one's place; the swap holds the lock for writing only to change pointers, so a
// lookup waits that long at most, and the old file is released after, when no lookup can still be
// reading it (A-759).
func (d *ipdb) load(c *schema.Config) bool {
	d.loadMu.Lock()
	defer d.loadMu.Unlock()
	cty, as, ci := d.paths(c)
	row := fwschema.Singleton(c, fwschema.DBPath)
	matchOn := fwschema.Get(&fwschema.Database, row, "match-on").Str()
	// What to do with each. Only load and DeleteData change the readers, both under loadMu, so they
	// can be read here without mu.
	type step struct {
		what    string
		cur     **maxminddb.Reader
		at      *time.Time
		keep    bool // unchanged
		drop    bool // gone: close what's there
		alert   string
		r       *maxminddb.Reader
		mod     time.Time
		mem     dbMem
		counted [2]int
		path    string
	}
	plan := func(path string, cur **maxminddb.Reader, at *time.Time, what string) step {
		s := step{what: what, cur: cur, at: at, path: path}
		if path == "" {
			s.drop = true
			return s
		}
		fi, err := os.Stat(path)
		if err != nil {
			s.drop = true
			s.alert = "the " + what + " database isn't there, so aliases using it have no data: " + err.Error()
			return s
		}
		if *cur != nil && fi.ModTime().Equal(*at) && d.loadedFrom[what] == path {
			s.keep = true
			return s
		}
		r, mod, mem, err := d.openFile(path, what != "city")
		var counted [2]int
		if err == nil {
			// All of it is read now, so a damaged file isn't found half way through a lookup, and it's
			// the right kind of file: another kind opens, and has nothing to say about countries.
			if !databaseSuits(r, what) {
				err = fmt.Errorf("it's a %s database", r.Metadata.DatabaseType)
			} else {
				counted, err = countNetworks(r)
			}
			if err != nil {
				r.Close()
				unmapDatabase(mem.mem)
			}
		}
		if err != nil {
			s.keep = true
			if *cur != nil {
				s.alert = "the " + what + " database can't be read, and the last good stays in use: " + err.Error()
			} else {
				s.alert = "the " + what + " database can't be read, so aliases using it have no data: " + err.Error()
			}
			return s
		}
		s.r, s.mod, s.mem, s.counted = r, mod, mem, counted
		return s
	}
	steps := []step{plan(cty, &d.country, &d.countryAt, "country"), plan(as, &d.asn, &d.asnAt, "asn"), plan(ci, &d.city, &d.cityAt, "city")}

	type old struct {
		r   *maxminddb.Reader
		mem []byte
	}
	var release []old
	d.mu.Lock()
	moved := false
	for _, s := range steps {
		key := "ip-database-unreadable:" + s.what
		if s.alert != "" {
			d.alerts[key] = s.alert
		} else {
			delete(d.alerts, key)
		}
		if s.keep || (s.drop && *s.cur == nil) {
			continue
		}
		if *s.cur != nil {
			release = append(release, old{*s.cur, d.mem[s.what].mem})
		}
		delete(d.mem, s.what)
		if s.drop {
			*s.cur = nil
			delete(d.built, s.what)
			delete(d.loadedFrom, s.what)
		} else {
			*s.cur, *s.at = s.r, s.mod
			if d.loadedFrom == nil {
				d.loadedFrom = map[string]string{}
			}
			d.loadedFrom[s.what] = s.path
			if d.built == nil {
				d.built = map[string]time.Time{}
			}
			d.built[s.what] = buildTime(s.r, s.mod)
			d.counts[s.what] = s.counted
			if s.mem.mem != nil {
				if d.mem == nil {
					d.mem = map[string]dbMem{}
				}
				d.mem[s.what] = s.mem
			}
		}
		if s.what == "city" && !s.drop {
			continue // Shown in the details, and in no alias's set or record
		}
		moved = true
		d.cacheC, d.cacheA = map[string][2][]nft.Range{}, map[string][2][]nft.Range{}
	}
	if matchOn != d.matchOn {
		d.matchOn = matchOn
		d.cacheC = map[string][2][]nft.Range{}
		moved = true
	}
	if moved {
		// The helper is sent the new files (connHelper.tick), so a record's answer is the loaded
		// database's, never one kept from before the swap.
		d.countryPath, d.asnPath = "", ""
		if d.country != nil {
			d.countryPath = cty
		}
		if d.asn != nil {
			d.asnPath = as
		}
		d.geoGen++
	}
	d.mu.Unlock()
	for _, o := range release {
		o.r.Close()
		unmapDatabase(o.mem)
	}
	return moved
}

// buildTime is when a database says it was built, or the file's time if it doesn't say.
func buildTime(r *maxminddb.Reader, fallback time.Time) time.Time {
	if r != nil && r.Metadata.BuildEpoch > 0 {
		return time.Unix(int64(r.Metadata.BuildEpoch), 0)
	}
	return fallback
}

// dateOf is a database's date: its build time, or its file's time while nothing says. Called with mu held.
func (d *ipdb) dateOf(what string, at time.Time) time.Time {
	if b, ok := d.built[what]; ok {
		return b
	}
	return at
}

// databaseSuits says a file holds what it's being asked for.
func databaseSuits(r *maxminddb.Reader, what string) bool {
	t := strings.ToLower(r.Metadata.DatabaseType)
	switch what {
	case "asn":
		return strings.Contains(t, "asn") || strings.Contains(t, "isp")
	case "city":
		return strings.Contains(t, "city") || strings.Contains(t, "enterprise")
	}
	return strings.Contains(t, "country") || strings.Contains(t, "city") || strings.Contains(t, "enterprise")
}

func countNetworks(r *maxminddb.Reader) ([2]int, error) {
	var n [2]int
	for res := range r.Networks() {
		if err := res.Err(); err != nil {
			return n, err
		}
		if res.Prefix().Addr().Unmap().Is4() {
			n[0]++
		} else {
			n[1]++
		}
	}
	return n, nil
}

// countryOf reads a network's country by the setting, falling back as match-on says.
func countryOf(res maxminddb.Result, matchOn string) string {
	var code string
	switch matchOn {
	case "registered":
		_ = res.DecodePath(&code, "registered_country", "iso_code")
	case "represented":
		_ = res.DecodePath(&code, "represented_country", "iso_code")
		if code == "" {
			_ = res.DecodePath(&code, "country", "iso_code")
		}
	default:
		_ = res.DecodePath(&code, "country", "iso_code")
		if code == "" {
			_ = res.DecodePath(&code, "registered_country", "iso_code")
		}
	}
	return code
}

func prefixRange(p netip.Prefix) nft.Range {
	a := p.Addr()
	if a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return nft.Range{First: p.Masked().Addr(), Last: schema.PrefixLast(p)}
}

// Countries is every network in these countries or continents, merged in one pass, and kept until the
// file changes. A continent is where the network is, by its continent code, as the database gives no
// continent for a registered or represented country.
//
// It reads what is loaded and loads nothing: the running config's databases are opened by Prepare and
// the refresh, and a candidate's compile must not swap them (A-4007).
func (d *ipdb) Countries(c *schema.Config, codes, continents []string) (v4, v6 []nft.Range) {
	// A walk of the whole file shares the lock with lookups; setMu keeps the set caches to one writer.
	d.mu.RLock()
	defer d.mu.RUnlock()
	d.setMu.Lock()
	defer d.setMu.Unlock()
	if d.country == nil {
		return nil, nil
	}
	sorted := slices.Clone(codes)
	sort.Strings(sorted)
	conts := slices.Clone(continents)
	sort.Strings(conts)
	key := strings.Join(sorted, ",") + "|" + strings.Join(conts, ",")
	if got, ok := d.cacheC[key]; ok {
		return got[0], got[1]
	}
	want := map[string]bool{}
	for _, x := range codes {
		want[x] = true
	}
	wantCont := map[string]bool{}
	for _, x := range continents {
		wantCont[x] = true
	}
	var four, six []nft.Range
	for res := range d.country.Networks() {
		if res.Err() != nil {
			break
		}
		code := countryOf(res, d.matchOn)
		if code == "" {
			code = "unknown"
		}
		if !want[code] {
			var cont string
			if len(wantCont) > 0 {
				_ = res.DecodePath(&cont, "continent", "code")
			}
			if !wantCont[cont] {
				continue
			}
		}
		r := prefixRange(res.Prefix())
		if r.Family() == 4 {
			four = append(four, r)
		} else {
			six = append(six, r)
		}
	}
	v4, v6 = nft.Canonical(four), nft.Canonical(six)
	d.cacheC[key] = [2][]nft.Range{v4, v6} // running-state: a memo of the loaded file, keyed by the codes asked
	return v4, v6
}

// ASNs is every network announced by these AS numbers.
func (d *ipdb) ASNs(numbers []uint32) (v4, v6 []nft.Range) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	d.setMu.Lock()
	defer d.setMu.Unlock()
	if d.asn == nil {
		return nil, nil
	}
	sorted := slices.Clone(numbers)
	slices.Sort(sorted)
	key := fmt.Sprint(sorted)
	if got, ok := d.cacheA[key]; ok {
		return got[0], got[1]
	}
	var four, six []nft.Range
	for res := range d.asn.Networks() {
		if res.Err() != nil {
			break
		}
		var n uint32
		if err := res.DecodePath(&n, "autonomous_system_number"); err != nil || !slices.Contains(numbers, n) {
			continue
		}
		r := prefixRange(res.Prefix())
		if r.Family() == 4 {
			four = append(four, r)
		} else {
			six = append(six, r)
		}
	}
	v4, v6 = nft.Canonical(four), nft.Canonical(six)
	d.cacheA[key] = [2][]nft.Range{v4, v6} // running-state: a memo of the loaded file, keyed by the numbers asked
	return v4, v6
}

// GeoSource says which files the connection log's helper is sent now, and a number that moves when
// they change.
func (d *ipdb) GeoSource() (country, asn, matchOn string, gen uint64) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.countryPath, d.asnPath, d.matchOn, d.geoGen
}

// Info is what the local files say about one address. Nothing leaves the box.
func (d *ipdb) Info(a netip.Addr) map[string]any {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := map[string]any{"address": a.String()}
	if d.country != nil {
		res := d.country.Lookup(a)
		if res.Found() {
			out["country"] = countryOf(res, d.matchOn)
			var name string
			if err := res.DecodePath(&name, "country", "names", "en"); err == nil && name != "" {
				out["country-name"] = name
			}
			out["country-network"] = res.Prefix().String()
		}
	}
	if d.asn != nil {
		res := d.asn.Lookup(a)
		if res.Found() {
			var n uint
			var org string
			_ = res.DecodePath(&n, "autonomous_system_number")
			_ = res.DecodePath(&org, "autonomous_system_organization")
			if n != 0 {
				out["as-number"] = n
				out["organisation"] = org
				out["network"] = res.Prefix().String()
			}
		}
	}
	// city-edition: a city and the first subdivision, for display only.
	if d.city != nil {
		res := d.city.Lookup(a)
		if res.Found() {
			var city, region, code string
			_ = res.DecodePath(&city, "city", "names", "en")
			_ = res.DecodePath(&region, "subdivisions", 0, "names", "en")
			_ = res.DecodePath(&code, "subdivisions", 0, "iso_code")
			for k, v := range map[string]string{"city": city, "region": region, "region-code": code} {
				if v != "" {
					out[k] = v
				}
			}
			if city != "" || region != "" {
				out["city-network"] = res.Prefix().String()
			}
		}
	}
	return out
}

// Status reads what the fields in /firewall/ip-database want.
func (d *ipdb) Status(c *schema.Config) map[string]any {
	row := fwschema.Singleton(c, fwschema.DBPath)
	provider := fwschema.Get(&fwschema.Database, row, "provider").Str()
	d.mu.Lock()
	defer d.mu.Unlock()
	state := func(r *maxminddb.Reader, at time.Time) string {
		switch {
		case provider == "none":
			return "off"
		case r == nil:
			return "no-database"
		}
		maxAge, _ := schema.ParseDuration(fwschema.Get(&fwschema.Database, row, "max-age").Str())
		if d.o.Now().Sub(at) > time.Duration(maxAge) {
			return "stale"
		}
		return "ok"
	}
	date := func(at time.Time) string {
		if at.IsZero() {
			return ""
		}
		return at.UTC().Format(time.RFC3339)
	}
	loaded := 0
	for _, v := range d.cacheC {
		loaded += len(v[0]) + len(v[1])
	}
	for _, v := range d.cacheA {
		loaded += len(v[0]) + len(v[1])
	}
	cityState, cityDate := "off", ""
	if _, _, ci := d.paths(c); ci != "" {
		cityState, cityDate = state(d.city, d.dateOf("city", d.cityAt)), date(d.dateOf("city", d.cityAt))
	}
	out := map[string]any{
		"state":           "country: " + state(d.country, d.dateOf("country", d.countryAt)) + ", asn: " + state(d.asn, d.dateOf("asn", d.asnAt)) + ", city: " + cityState,
		"database-date":   "country: " + date(d.dateOf("country", d.countryAt)) + ", asn: " + date(d.dateOf("asn", d.asnAt)) + ", city: " + cityDate,
		"edition":         "",
		"networks-v4":     d.counts["country"][0] + d.counts["asn"][0],
		"networks-v6":     d.counts["country"][1] + d.counts["asn"][1],
		"prefixes-loaded": loaded,
		"attribution":     Attribution,
		"last-error":      d.lastErr,
		"memory":          d.memoryWords(),
	}
	var editions []string
	for _, r := range []*maxminddb.Reader{d.country, d.asn, d.city} {
		if r != nil {
			editions = append(editions, r.Metadata.DatabaseType)
		}
	}
	out["edition"] = strings.Join(editions, ", ")
	if !d.lastCheck.IsZero() {
		out["last-check"] = d.lastCheck.UTC().Format(time.RFC3339)
	}
	if !d.lastDL.IsZero() {
		out["last-download"] = d.lastDL.UTC().Format(time.RFC3339)
	}
	if !d.nextCheck.IsZero() && fwschema.Get(&fwschema.Database, fwschema.Singleton(c, fwschema.DBPath), "provider").Str() == "maxmind" {
		out["next-check"] = d.nextCheck.UTC().Format(time.RFC3339)
	}
	return out
}

// memoryWords says how each database is held: country and AS read in and locked, or why not locked,
// and city read in and not locked. Called with mu held.
func (d *ipdb) memoryWords() string {
	var out []string
	for _, what := range []string{"country", "asn"} {
		m, ok := d.mem[what]
		switch {
		case !ok:
			out = append(out, what+": not loaded")
		case m.lockErr != "":
			out = append(out, fmt.Sprintf("%s: %.1f MB in memory, not locked (%s)", what, float64(len(m.mem))/1e6, m.lockErr))
		default:
			out = append(out, fmt.Sprintf("%s: %.1f MB locked in memory", what, float64(len(m.mem))/1e6))
		}
	}
	return strings.Join(append(out, "city: read in, not locked"), ", ")
}

// Refresh keeps files current, and tells when what's loaded has moved.
func (d *ipdb) Refresh(ctx context.Context, c *schema.Config, changed func()) {
	if d.load(c) {
		changed()
	}
	row := fwschema.Singleton(c, fwschema.DBPath)
	if maxAge, err := schema.ParseDuration(fwschema.Get(&fwschema.Database, row, "max-age").Str()); err == nil && maxAge > 0 {
		d.mu.Lock()
		for what, at := range map[string]time.Time{"country": d.dateOf("country", d.countryAt), "asn": d.dateOf("asn", d.asnAt), "city": d.dateOf("city", d.cityAt)} {
			key := "ip-database-stale:" + what
			if !at.IsZero() && d.o.Now().Sub(at) > time.Duration(maxAge) {
				d.alerts[key] = "the " + what + " database is older than max-age, and is still in use"
			} else {
				delete(d.alerts, key)
			}
		}
		d.mu.Unlock()
	}
	if fwschema.Get(&fwschema.Database, row, "provider").Str() != "maxmind" {
		d.mu.Lock()
		delete(d.alerts, "ip-database-old")
		d.mu.Unlock()
		return
	}
	now := d.o.Now()
	every, _ := schema.ParseDuration(fwschema.Get(&fwschema.Database, row, "check-interval").Str())
	d.mu.Lock()
	if d.started.IsZero() {
		d.started = now
	}
	due := !d.busy && !now.Before(d.nextCheck)
	if due {
		d.busy = true
		d.nextCheck = now.Add(time.Duration(every))
	}
	if cd := d.dateOf("country", d.countryAt); !cd.IsZero() && now.Sub(cd) > 30*24*time.Hour {
		d.alerts["ip-database-old"] = "the database is over 30 days old, and MaxMind's terms require it to be destroyed once a new release has been out that long. Check the download"
	} else {
		delete(d.alerts, "ip-database-old")
	}
	d.mu.Unlock()
	if !due {
		return
	}
	update := d.update
	if d.updateFn != nil {
		update = d.updateFn
	}
	go func() {
		err := update(ctx, c, false)
		d.mu.Lock()
		d.busy = false
		d.recordCheck(err, time.Duration(every))
		d.mu.Unlock()
		if d.load(c) {
			changed()
		}
	}()
}

// Retrying a failed background check (A-5531). The boot's first check can run before the routes are in,
// and before this it then waited a whole check-interval with its alarm up; now it is tried again after
// retryFirst, doubling to retryMost (or check-interval if shorter). A failure that is only "no route yet"
// (the network or host unreachable, or the name server not reached) within startGrace of the core's start
// is said in last-error and the log, and tried again, with no alarm; after the grace, or any other
// failure, it is the alarm as before, and the retries clear it once one works.
const (
	retryFirst  = 30 * time.Second
	retryMost   = time.Hour
	startGrace  = 5 * time.Minute
	tooManyCode = "429"
)

// retryAfter is when the n-th failed check in a row is tried again.
func retryAfter(n int, every time.Duration) time.Duration {
	most := retryMost
	if every > 0 && every < most {
		most = every
	}
	r := retryFirst
	for i := 1; i < n && r < most; i++ {
		r *= 2
	}
	return min(r, most)
}

// notReady says a failure is only the box having no way out yet: every edition's error is a network or
// host unreachable, or a name server that could not be reached, on either family.
func notReady(err error) bool {
	if err == nil {
		return false
	}
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		errs := j.Unwrap()
		for _, e := range errs {
			if !notReady(e) {
				return false
			}
		}
		return len(errs) > 0
	}
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return true
	}
	var dns *net.DNSError
	if errors.As(err, &dns) && !dns.IsNotFound {
		// The resolver's own error keeps only the words of what stopped it reaching the server.
		return dns.IsTimeout || strings.Contains(dns.Err, "network is unreachable") || strings.Contains(dns.Err, "no route to host")
	}
	return false
}

// recordCheck is a background check's end: recordOutcome, with when the next check runs. d.mu is held.
func (d *ipdb) recordCheck(err error, every time.Duration) {
	now := d.o.Now()
	if err == nil {
		d.failures = 0
		d.recordOutcome(nil)
		return
	}
	d.failures++
	if !strings.Contains(err.Error(), tooManyCode) {
		// A provider that says too many requests is asked again at check-interval, not sooner.
		d.nextCheck = now.Add(retryAfter(d.failures, every))
	}
	if notReady(err) && now.Sub(d.started) < startGrace {
		d.lastCheck = now
		d.lastErr = err.Error() + " (no route yet since the start; tried again at " + d.nextCheck.UTC().Format(time.RFC3339) + ")"
		if d.o.Log != nil {
			d.o.Log.Info("the IP database's check found no route yet since the start, and is tried again", "error", err.Error(), "next", d.nextCheck.UTC().Format(time.RFC3339))
		}
		return
	}
	d.recordOutcome(err)
}

// recordOutcome is what a download's end says in the status: the failure while the last one failed, and nothing once
// one has succeeded, whichever of the background check or the update action made it (M8-IPDB-STALE-ERROR). d.mu is held.
func (d *ipdb) recordOutcome(err error) {
	d.lastCheck = d.o.Now()
	if err != nil {
		d.lastErr = err.Error()
		d.alerts["ip-database-failed"] = "a database download failed, and the last good stays in use: " + err.Error()
		return
	}
	d.lastErr = ""
	d.failures = 0
	delete(d.alerts, "ip-database-failed")
}

// updateNow is the update action. It takes the same turn as the background check, as both write the
// same temporary file.
func (d *ipdb) updateNow(ctx context.Context, c *schema.Config) error {
	d.mu.Lock()
	if d.busy {
		d.mu.Unlock()
		return errors.New("a download is already running")
	}
	d.busy = true
	d.mu.Unlock()
	err := d.update(ctx, c, true)
	d.mu.Lock()
	d.busy = false
	d.recordOutcome(err)
	d.mu.Unlock()
	return err
}

// MaxMindURL is MaxMind's own download address, with {edition} for each edition's name.
const MaxMindURL = "https://download.maxmind.com/geoip/databases/{edition}/download?suffix=tar.gz"

// dbURL is where an edition comes from: the url setting, for a private mirror, or the daemon's own
// flag, which only a test sets, or MaxMind.
func (d *ipdb) dbURL(row schema.Row, edition string) string {
	u := MaxMindURL
	switch {
	case row.Get("url").Str() != "":
		u = row.Get("url").Str()
	case d.o.DBURL != "":
		u = d.o.DBURL
	}
	return strings.ReplaceAll(u, "{edition}", edition)
}

// update downloads what's newer, one edition at a time, checks it, and only then replaces the old,
// so a superseded version doesn't stay (MaxMind's terms).
func (d *ipdb) update(ctx context.Context, c *schema.Config, force bool) error {
	row := fwschema.Singleton(c, fwschema.DBPath)
	d.mu.Lock()
	secrets := d.secrets
	d.mu.Unlock()
	var key []byte
	if ref := row.Get("license-key").Str(); ref != "" && secrets != nil {
		var err error
		if key, err = secrets.Get(ref); err != nil {
			return err
		}
	}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(row.Get("account-id").Str()+":"+string(key)))
	base := d.o.DBDir
	if base == "" {
		base = d.dir.Path()
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return err
	}
	shrink := fwschema.Get(&fwschema.Database, row, "max-shrink").Int()
	var errs editionErrors
	for _, field := range []string{"country-edition", "asn-edition", "city-edition"} {
		edition := fwschema.Get(&fwschema.Database, row, field).Str()
		if edition == "none" {
			continue
		}
		if err := d.updateOne(ctx, d.dbURL(row, edition), edition, base, auth, shrink, force); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", edition, err))
		}
	}
	if len(errs) > 0 {
		return errs
	}
	return nil
}

// editionErrors is each edition's failure, said as one line and kept apart for notReady.
type editionErrors []error

func (e editionErrors) Error() string {
	out := make([]string, len(e))
	for i, x := range e {
		out[i] = x.Error()
	}
	return strings.Join(out, "; ")
}

func (e editionErrors) Unwrap() []error { return e }

// maxDownload bounds a download, so a stalled server can't stop checks for good.
const maxDownload = 30 * time.Minute

func (d *ipdb) updateOne(ctx context.Context, url, edition, base, auth string, shrink int64, force bool) error {
	ctx, cancel := context.WithTimeout(ctx, maxDownload)
	defer cancel()
	path := filepath.Join(base, edition+".mmdb")
	// A HEAD doesn't count against the download limit.
	head, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return err
	}
	head.Header.Set("Authorization", auth)
	resp, err := fetchClient(strings.HasPrefix(url, "http:")).Do(head)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the server said %s", resp.Status)
	}
	lastMod, _ := http.ParseTime(resp.Header.Get("Last-Modified"))
	if fi, err := os.Stat(path); err == nil && !force && !lastMod.IsZero() && !lastMod.After(fi.ModTime()) {
		return nil
	}
	get, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	get.Header.Set("Authorization", auth)
	resp, err = fetchClient(strings.HasPrefix(url, "http:")).Do(get)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the server said %s", resp.Status)
	}
	tmp := path + ".new"
	defer os.Remove(tmp)
	if err := extractMMDB(resp.Body, tmp); err != nil {
		return err
	}
	r, err := maxminddb.Open(tmp)
	if err != nil {
		return fmt.Errorf("it isn't a database: %w", err)
	}
	defer r.Close()
	if !strings.Contains(r.Metadata.DatabaseType, strings.TrimPrefix(strings.TrimPrefix(edition, "GeoLite2-"), "GeoIP2-")) {
		return fmt.Errorf("it's a %s database", r.Metadata.DatabaseType)
	}
	n, err := countNetworks(r)
	if err != nil {
		return fmt.Errorf("it's damaged: %w", err)
	}
	if old, err := maxminddb.Open(path); err == nil {
		was, werr := countNetworks(old)
		old.Close()
		if total := was[0] + was[1]; werr == nil && total > n[0]+n[1] && int64(total-(n[0]+n[1]))*100 >= shrink*int64(total) {
			return fmt.Errorf("it has %d networks, down from %d, over max-shrink", n[0]+n[1], total)
		}
	}
	if !lastMod.IsZero() {
		_ = os.Chtimes(tmp, lastMod, lastMod)
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d.mu.Lock()
	d.lastDL = d.o.Now()
	d.mu.Unlock()
	return nil
}

// maxDatabaseBytes limits what's unpacked and what is mapped, so a bad file can't fill the dataset, and
// so the helper, which holds each file in its frame, in its locked copy and, while one replaces the
// other, twice, stays inside its address-space limit with two files of this size. It is
// derived from that limit in the helper's source (MAX_DATABASE_FILE), and a test holds the two equal.
const maxDatabaseBytes = 384 << 20

func extractMMDB(in io.Reader, to string) error {
	gz, err := gzip.NewReader(in)
	if err != nil {
		return fmt.Errorf("it isn't gzip: %w", err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("no MMDB file in it")
		}
		if err != nil {
			return err
		}
		if !strings.HasSuffix(h.Name, ".mmdb") {
			continue
		}
		if h.Size > maxDatabaseBytes {
			return fmt.Errorf("the database is %d bytes, over the limit of %d MiB a file that the connection log helper can hold", h.Size, maxDatabaseBytes>>20)
		}
		out, err := os.OpenFile(to, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, io.LimitReader(tr, maxDatabaseBytes)); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	}
}

// DeleteData removes every database file.
func (d *ipdb) DeleteData(c *schema.Config) error {
	cty, as, ci := d.paths(c)
	d.loadMu.Lock()
	d.mu.Lock()
	for _, r := range []**maxminddb.Reader{&d.country, &d.asn, &d.city} {
		if *r != nil {
			(*r).Close()
			*r = nil
		}
	}
	for what, m := range d.mem {
		unmapDatabase(m.mem)
		delete(d.mem, what)
	}
	d.cacheC, d.cacheA = map[string][2][]nft.Range{}, map[string][2][]nft.Range{}
	d.countryAt, d.asnAt, d.cityAt = time.Time{}, time.Time{}, time.Time{}
	d.loadedFrom = nil
	d.built = nil
	// The helper is sent no files now (connHelper.tick), as load does when a database goes: it keeps its
	// own locked copies until it is told, and writes their answers into every record.
	d.countryPath, d.asnPath = "", ""
	d.geoGen++
	d.mu.Unlock()
	d.loadMu.Unlock()
	row := fwschema.Singleton(c, fwschema.DBPath)
	if fwschema.Get(&fwschema.Database, row, "provider").Str() != "maxmind" {
		return nil // An operator's own file isn't ours to delete
	}
	for _, p := range []string{cty, as, ci} {
		if p != "" {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}

// helperMemlock is what the connection log helper may lock in memory: the IP database's country and AS
// files, which it locks (A-759), each up to maxDatabaseBytes, so both at the cap fit (IPDB-MEMLOCK-1).
// Unlocked, they still work: a failed lock is counted and said.
const helperMemlock = 2 * maxDatabaseBytes
