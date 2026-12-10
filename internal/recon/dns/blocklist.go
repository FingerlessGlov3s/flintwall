package dns

// /ip/dns/blocklist (A-310): feeds fetched like alias feeds, each kept as its last good list of
// names on disk and written for unbound as an RPZ zone file in its chroot, read with fast_reload.
// The allowlist is an RPZ zone of passthru records ahead of the feeds, as unbound applies RPZ zones
// in the order the config lists them and the first that matches decides.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// feedMeta is a feed's state, kept beside its list.
type feedMeta struct {
	// Name is the row's name when it last looked, for the alarm's words. The files and the table are
	// keyed by the row's id, so a rename keeps the list (A-3954).
	Name        string    `json:"name,omitempty"`
	URL         string    `json:"url"`
	Format      string    `json:"format"`
	ETag        string    `json:"etag,omitempty"`
	Modified    string    `json:"modified,omitempty"`
	Entries     int       `json:"entries"`
	Skipped     int       `json:"skipped"`
	// ZoneDropped is how many list lines the last zone file left out as not names or records (A-1161).
	ZoneDropped int `json:"zone-dropped,omitempty"`
	// ZonePassthru is how many of the list's own passthru lines the last zone file left out because the
	// feed's action blocks (A-3955). They count in skipped-lines.
	ZonePassthru int `json:"zone-passthru,omitempty"`
	Serial      int64     `json:"serial"`
	HaveData    bool      `json:"have-data"`
	LastFetch   time.Time `json:"last-fetch,omitzero"`
	LastSuccess time.Time `json:"last-success,omitzero"`
	LastError   string    `json:"last-error,omitempty"`
	NextFetch   time.Time `json:"-"`
	busy        bool
}

type blocklists struct {
	mu sync.Mutex
	// feeds is by the row's id. A row that is gone keeps its entry and its files until Settle: the
	// commit that removed it may still be reverted (A-3954).
	feeds map[string]*feedMeta
	// prev is a feed whose url or format a commit changed: the list it had, set aside until the commit
	// is final. A row that goes back to that url and format takes it back.
	prev   map[string]*feedMeta
	env    *recon.ActionEnv
	alerts map[string]string
	// alertBy is the feed, by row id, that raised each alarm.
	alertBy map[string]string
	loaded  bool
}

// FeedData is what Render needs of a feed: whether there's a list, and which.
type FeedData struct {
	Serial  int64
	Entries int
}

// FeedZone is one feed as unbound's config has it.
type FeedZone struct {
	// Key is the row's id: the files are named by it (A-3954).
	Key, Name, Zone, File string
	// Stamp is what the zone file is written from: the list's serial and how it's answered. A
	// different stamp rewrites the file.
	Stamp   string
	Action  string
	Subs    bool
	Log     bool
	Entries int
}

func (p Paths) blocklistDir() string { return p.Dir + "/blocklist" }

func (p Paths) feedFile(name, ext string) string { return p.blocklistDir() + "/" + name + "." + ext }

// AllowZone is the allowlist's zone and file.
const allowZoneName = "allow.rpz.flintwall."

func feedZoneName(name string) string { return name + ".rpz.flintwall." }

// loadFeeds reads what was saved, once, so the last good lists stand from the first pass.
func (s *Subsystem) loadFeeds() {
	s.bl.mu.Lock()
	defer s.bl.mu.Unlock()
	if s.bl.loaded {
		return
	}
	s.bl.loaded = true // running-state: what was saved on disk is read once, whatever the config
	if s.bl.feeds == nil {
		// running-state: what was saved on disk is read once, whatever the config
		s.bl.feeds, s.bl.alerts, s.bl.alertBy = map[string]*feedMeta{}, map[string]string{}, map[string]string{}
	}
	names, _ := filepath.Glob(s.o.blocklistDir() + "/*.json")
	for _, n := range names {
		var m feedMeta
		b, err := os.ReadFile(n)
		if err != nil || json.Unmarshal(b, &m) != nil {
			continue
		}
		name := strings.TrimSuffix(filepath.Base(n), ".json")
		if _, err := os.Stat(s.o.feedFile(name, "list")); err != nil {
			m.HaveData = false
		}
		s.bl.feeds[name] = &m // running-state: what was saved on disk is read once, whatever the config
	}
}

// feedInputs is each feed's list, for Render.
func (s *Subsystem) feedInputs() map[string]FeedData {
	s.loadFeeds()
	s.bl.mu.Lock()
	defer s.bl.mu.Unlock()
	out := map[string]FeedData{}
	for n, m := range s.bl.feeds {
		if m.HaveData {
			out[n] = FeedData{Serial: m.Serial, Entries: m.Entries}
		}
	}
	return out
}

// renderBlocklists is the RPZ clauses, the allowlist's zone text, and the feeds' zones, for a
// config. A feed with no list yet has no zone: it blocks nothing until it has one.
func renderBlocklists(c *schema.Config, get func(string) schema.Value, p Paths, feeds map[string]FeedData) (clauses string, allow string, zones []FeedZone) {
	var b strings.Builder
	line := func(f string, a ...any) { fmt.Fprintf(&b, "\t"+f+"\n", a...) }
	if items := get("blocklist-allow").Items(); len(items) > 0 {
		var z strings.Builder
		fmt.Fprintf(&z, "$TTL 60\n@ SOA localhost. nobody.invalid. 1 3600 600 86400 60\n@ NS localhost.\n")
		for _, it := range items {
			fmt.Fprintf(&z, "%s CNAME rpz-passthru.\n*.%s CNAME rpz-passthru.\n", it.Str(), it.Str())
		}
		allow = z.String()
		b.WriteString("rpz:\n")
		line("name: %q", allowZoneName)
		line("zonefile: %q", p.feedFile("allow", "rpz"))
		sum := sha256.Sum256([]byte(allow))
		line("# allowlist %s", hex.EncodeToString(sum[:8]))
	}
	rows := enabled(c.Rows(dnss.BlocklistPath))
	sort.Slice(rows, func(i, j int) bool { return rows[i].Get("name").Str() < rows[j].Get("name").Str() })
	for _, r := range rows {
		g := func(n string) schema.Value { return dnss.Get(&dnss.Blocklist, r, n) }
		name := r.Get("name").Str()
		d, ok := feeds[r.ID]
		if !ok {
			continue
		}
		z := FeedZone{Key: r.ID, Name: name, Zone: feedZoneName(name), File: p.feedFile(r.ID, "rpz"), Action: g("action").Str(), Subs: g("include-subdomains").Bool(),
			Log: g("log").Bool(), Entries: d.Entries}
		z.Stamp = fmt.Sprintf("%d %s %v %s", d.Serial, z.Action, z.Subs, g("format").Str())
		zones = append(zones, z)
		b.WriteString("rpz:\n")
		line("name: %q", z.Zone)
		line("zonefile: %q", z.File)
		line("rpz-log: %s", yn(z.Log))
		line("rpz-log-name: %q", name)
		line("# list %s", z.Stamp)
	}
	return b.String(), allow, zones
}

// writeZones writes the allowlist's zone, and each feed's zone whose stamp has changed, from its
// list, so a reload reads them. Called before unbound-checkconf and before applying.
func (s *Subsystem) writeZones(r Rendered) error {
	dir := s.o.blocklistDir()
	if r.AllowZone == "" && len(r.FeedZones) == 0 {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if r.AllowZone != "" {
		if err := writeAtomic(s.o.feedFile("allow", "rpz"), []byte(r.AllowZone)); err != nil {
			return err
		}
	}
	for _, z := range r.FeedZones {
		stamp := s.o.feedFile(z.Key, "stamp")
		if b, err := os.ReadFile(stamp); err == nil && string(b) == z.Stamp {
			if _, err := os.Stat(z.File); err == nil {
				continue
			}
		}
		dropped, passthru, err := s.writeFeedZone(z)
		if err != nil {
			return fmt.Errorf("blocklist %s: %w", z.Name, err)
		}
		s.zoneDropped(z.Key, dropped, passthru)
		if err := writeAtomic(stamp, []byte(z.Stamp)); err != nil {
			return err
		}
	}
	return nil
}

// answer is the records a blocked name gets.
func answer(action string) []string {
	switch action {
	case "nodata":
		return []string{"CNAME *."}
	case "null":
		return []string{"A 0.0.0.0", "AAAA ::"}
	}
	return []string{"CNAME ."}
}

// zoneDropped keeps how many of a feed's list lines the last zone written left out, for status,
// and logs it when there were any.
func (s *Subsystem) zoneDropped(name string, n, passthru int) {
	s.loadFeeds()
	s.bl.mu.Lock()
	defer s.bl.mu.Unlock()
	m := s.bl.feeds[name]
	if m == nil || m.ZoneDropped == n && m.ZonePassthru == passthru {
		return
	}
	m.ZoneDropped, m.ZonePassthru = n, passthru
	if b, e := json.Marshal(m); e == nil {
		writeAtomic(s.o.feedFile(name, "json"), b)
	}
	if n > 0 && s.o.Log != nil {
		s.o.Log.Warn("dns blocklist zone: lines left out of the zone file", "topic", "dns", "blocklist", m.Name, "dropped", n)
	}
}

// writeFeedZone writes a feed's zone from its list: a line per name, or, from an RPZ feed with
// action=as-feed, the record the feed gave. Every name and record is checked again as it is
// written, and a line that fails is left out and counted in the result, so raw feed text never
// reaches a zone file (A-1161).
func (s *Subsystem) writeFeedZone(z FeedZone) (dropped, passthru int, err error) {
	in, err := os.Open(s.o.feedFile(z.Key, "list"))
	if err != nil {
		return 0, 0, err
	}
	defer in.Close()
	tmp := z.File + ".tmp"
	out, err := os.Create(tmp)
	if err != nil {
		return 0, 0, err
	}
	w := bufio.NewWriterSize(out, 1<<20)
	fmt.Fprintf(w, "$TTL 60\n@ SOA localhost. nobody.invalid. %d 3600 600 86400 60\n@ NS localhost.\n", uint32(time.Now().Unix()))
	br := bufio.NewReaderSize(in, 64<<10)
	for {
		text, tooLong, e := readLine(br, maxFeedLine)
		if e == io.EOF {
			break
		}
		if e != nil {
			out.Close()
			return dropped, passthru, e
		}
		if text = strings.TrimSpace(text); text == "" {
			continue
		}
		f := strings.SplitN(text, " ", 2)
		owner := f[0]
		base := strings.TrimPrefix(owner, "*.")
		if c, e := dnss.CanonName(base); tooLong || e != nil || c == "." || c != base || strings.Contains(base, "*") {
			dropped++
			continue
		}
		recs := answer(z.Action)
		if z.Action != "as-feed" && len(f) == 2 && isPassthru(f[1]) {
			// The feed's author marked the name as never to block: with a block action of the
			// row's own it is left out, not blocked (A-3955).
			passthru++
			continue
		}
		if z.Action == "as-feed" && len(f) == 2 {
			typ, data, _ := strings.Cut(f[1], " ")
			rec, ok := rpzRecord(typ, data)
			if !ok {
				dropped++
				continue
			}
			recs = []string{rec}
		}
		owners := []string{owner}
		if z.Subs && !strings.HasPrefix(owner, "*.") {
			owners = append(owners, "*."+owner)
		}
		for _, o := range owners {
			for _, rr := range recs {
				fmt.Fprintf(w, "%s %s\n", o, rr)
			}
		}
	}
	if err := w.Flush(); err != nil {
		out.Close()
		return dropped, passthru, err
	}
	if err := out.Close(); err != nil {
		return dropped, passthru, err
	}
	os.Chmod(tmp, 0o644)
	return dropped, passthru, os.Rename(tmp, z.File)
}

// isPassthru says a list line's record is the RPZ passthru action.
func isPassthru(record string) bool {
	typ, data, _ := strings.Cut(record, " ")
	return strings.EqualFold(typ, "CNAME") && strings.EqualFold(strings.TrimSpace(data), "rpz-passthru.")
}

// hostsSkip are names hosts files hold for the machine itself, never a block.
var hostsSkip = map[string]bool{"localhost": true, "localhost.localdomain": true, "local": true, "broadcasthost": true, "ip6-localhost": true,
	"ip6-loopback": true, "ip6-localnet": true, "ip6-mcastprefix": true, "ip6-allnodes": true, "ip6-allrouters": true, "ip6-allhosts": true, "0.0.0.0": true}

// rpzTypes are the records an RPZ QNAME trigger may carry that are taken as they are.
var rpzTypes = map[string]bool{"CNAME": true, "A": true, "AAAA": true, "TXT": true}

// maxFeedLine is the longest line taken from a feed. A longer one is dropped and counted, without
// losing the lines around it (A-1161).
const maxFeedLine = 16 << 10

// feedParser reads a feed's lines in its format, one at a time, keeping what a later line needs.
type feedParser struct {
	format, origin string
}

// line gives one line's list lines to emit, and returns how many parts of it held nothing usable.
// Someone else's data: a name has to be a DNS name, and a record has to be one (rpzRecord).
func (p *feedParser) line(l string, emit func(string)) (skipped int) {
	l = strings.TrimSpace(l)
	cut := "#"
	if p.format == "domains" {
		cut = "#!"
	} else if p.format == "rpz" {
		cut = ";"
	}
	if i := strings.IndexAny(l, cut); i >= 0 {
		l = strings.TrimSpace(l[:i])
	}
	if l == "" {
		return 0
	}
	f := strings.Fields(l)
	switch p.format {
	case "hosts":
		if len(f) < 2 {
			return 1
		}
		for _, n := range f[1:] {
			if c, err := dnss.CanonName(n); err == nil && !hostsSkip[c] && c != "." && !strings.HasPrefix(c, "*") {
				emit(c)
			} else if !hostsSkip[strings.ToLower(n)] {
				skipped++
			}
		}
	case "domains":
		if len(f) != 1 {
			return 1
		}
		n := strings.TrimSuffix(strings.TrimPrefix(f[0], "||"), "^")
		n = strings.TrimPrefix(n, "*.")
		if c, err := dnss.CanonName(n); err == nil && c != "." && !strings.Contains(c, "*") {
			emit(c)
		} else {
			skipped++
		}
	case "rpz":
		if f[0] == "$ORIGIN" && len(f) > 1 {
			p.origin = strings.ToLower(strings.TrimSuffix(f[1], "."))
			return 0
		}
		if strings.HasPrefix(f[0], "$") {
			return 0
		}
		owner, rest := strings.ToLower(f[0]), f[1:]
		// [ttl] [IN] TYPE RDATA
		for len(rest) > 0 && (rest[0] == "IN" || rest[0] == "in" || isNum(rest[0])) {
			rest = rest[1:]
		}
		if len(rest) < 2 {
			return 1
		}
		typ, rdata := strings.ToUpper(rest[0]), strings.Join(rest[1:], " ")
		if typ == "SOA" || typ == "NS" || owner == "@" {
			return 0
		}
		if strings.HasSuffix(owner, ".") {
			owner = strings.TrimSuffix(owner, ".")
			if p.origin == "" || !strings.HasSuffix(owner, "."+p.origin) {
				return 1
			}
			owner = strings.TrimSuffix(owner, "."+p.origin)
		}
		// QNAME triggers only: the IP, NSDNAME and client triggers sit under their own labels.
		if strings.Contains(owner, "rpz-ip") || strings.Contains(owner, "rpz-nsdname") || strings.Contains(owner, "rpz-nsip") || strings.Contains(owner, "rpz-client-ip") {
			return 1
		}
		base := strings.TrimPrefix(owner, "*.")
		rec, ok := rpzRecord(typ, rdata)
		if c, err := dnss.CanonName(base); err != nil || c == "." || !ok {
			return 1
		}
		emit(owner + " " + rec)
	}
	return skipped
}

// rpzRecord checks a record's type and data and writes it as the zone file will have it: "TYPE
// RDATA". A is an IPv4 address, AAAA an IPv6 address, CNAME one name that ends in a dot (or "." or
// "*." for the RPZ actions), and TXT up to 255 characters of letters, digits and . _ : / = + @ , -
// and spaces, in quotes. Nothing else is written to a zone, so no feed can put a parenthesis, a
// comment, a quote or an $INCLUDE in one (A-1161). It takes its own output back unchanged.
func rpzRecord(typ, rdata string) (string, bool) {
	rdata = strings.TrimSpace(rdata)
	switch strings.ToUpper(typ) {
	case "A":
		if a, err := netip.ParseAddr(rdata); err == nil && a.Is4() {
			return "A " + a.String(), true
		}
	case "AAAA":
		if a, err := netip.ParseAddr(rdata); err == nil && a.Is6() && a.Zone() == "" {
			return "AAAA " + a.String(), true
		}
	case "CNAME":
		switch strings.ToLower(rdata) {
		case ".", "*.":
			return "CNAME " + strings.ToLower(rdata), true
		}
		if strings.ContainsAny(rdata, " \t*") {
			return "", false
		}
		if c, err := dnss.CanonName(rdata); err == nil && c != "." {
			return "CNAME " + c + ".", true
		}
	case "TXT":
		if len(rdata) >= 2 && rdata[0] == '"' && rdata[len(rdata)-1] == '"' {
			rdata = rdata[1 : len(rdata)-1]
		}
		if rdata == "" || len(rdata) > 255 {
			return "", false
		}
		for _, r := range rdata {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(" ._:/=+@,-", r)) {
				return "", false
			}
		}
		return `TXT "` + strings.Join(strings.Fields(rdata), " ") + `"`, true
	}
	return "", false
}

// readLine reads one line of at most max bytes. A longer one is read to its end and not kept, and
// tooLong is true. A last line with no newline is still a line.
func readLine(br *bufio.Reader, max int) (line string, tooLong bool, err error) {
	var buf []byte
	for {
		chunk, e := br.ReadSlice('\n')
		if !tooLong {
			if len(buf)+len(chunk) > max+1 {
				tooLong, buf = true, nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		switch e {
		case bufio.ErrBufferFull:
			continue
		case nil:
			return strings.TrimRight(string(buf), "\r\n"), tooLong, nil
		default: // io.EOF or a read error: what's left is the last line
			if len(chunk) == 0 && len(buf) == 0 && !tooLong {
				return "", false, e
			}
			if e == io.EOF {
				return strings.TrimRight(string(buf), "\r\n"), tooLong, nil
			}
			return "", false, e
		}
	}
}

// spoolFeed reads a feed as a stream and writes its list lines to w, each once. names is how many
// distinct names it holds (an RPZ name with two records is one), and skipped how many lines or
// parts held nothing usable or were over maxFeedLine. It stops with an error at more than max
// names (0 is no limit), without reading the rest, so a feed's size never sits in memory: only a
// 64-bit hash of each list line does, to drop repeats (A-1161). Two different lines with the same
// hash would be taken as one, which at the 5,000,000 names allowed is a chance of about one in a
// million for the whole feed.
func spoolFeed(format string, r io.Reader, max int, w io.Writer) (names, skipped int, err error) {
	p := &feedParser{format: format}
	seed := maphash.MakeSeed()
	seen := map[uint64]struct{}{}
	var owners map[uint64]struct{}
	if format == "rpz" {
		owners = map[uint64]struct{}{}
	}
	bw := bufio.NewWriterSize(w, 1<<20)
	br := bufio.NewReaderSize(r, 64<<10)
	var werr error
	emit := func(l string) {
		h := maphash.String(seed, l)
		if _, dup := seen[h]; dup {
			return
		}
		seen[h] = struct{}{}
		if owners != nil {
			o := maphash.String(seed, strings.SplitN(l, " ", 2)[0])
			if _, dup := owners[o]; !dup {
				owners[o] = struct{}{}
				names++
			}
		} else {
			names++
		}
		if _, e := bw.WriteString(l + "\n"); e != nil && werr == nil {
			werr = e
		}
	}
	for {
		line, tooLong, e := readLine(br, maxFeedLine)
		if e != nil {
			if e == io.EOF {
				break
			}
			return names, skipped, e
		}
		if tooLong {
			skipped++
			continue
		}
		skipped += p.line(line, emit)
		if werr != nil {
			return names, skipped, werr
		}
		if max > 0 && names > max {
			return names, skipped, fmt.Errorf("more than %d names is over max-entries, %d, so the rest was not read", max, max)
		}
	}
	if err := bw.Flush(); err != nil {
		return names, skipped, err
	}
	return names, skipped, werr
}

// ParseFeed reads a whole feed into list lines, for the tests and anything small: a name, or for
// RPZ, a name and its record. skipped counts lines that held nothing usable.
func ParseFeed(format string, body []byte) (lines []string, skipped int) {
	var out strings.Builder
	_, skipped, _ = spoolFeed(format, strings.NewReader(string(body)), 0, &out)
	if out.Len() > 0 {
		lines = strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	}
	return lines, skipped
}

func isNum(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil
}

// entries counts the names in list lines: an RPZ name with two records is one.
func entries(lines []string) int {
	seen := map[string]bool{}
	for _, l := range lines {
		seen[strings.SplitN(l, " ", 2)[0]] = true
	}
	return len(seen)
}

// checkFeed refuses what looks wrong, as an alias feed does: nothing in it, more junk than names,
// over max-entries, or shrunk past max-shrink against the last good list.
func checkFeed(r schema.Row, n, skipped, old int) error {
	g := func(f string) schema.Value { return dnss.Get(&dnss.Blocklist, r, f) }
	if n == 0 {
		return errors.New("no names in it, so it isn't what it should be")
	}
	if skipped > n {
		return fmt.Errorf("%d lines with no name in them, against %d with one, so it looks corrupt, or isn't in format %s", skipped, n, g("format").Str())
	}
	if max := int(g("max-entries").Int()); n > max {
		return fmt.Errorf("%d names is over max-entries, %d", n, max)
	}
	if shrink := g("max-shrink").Int(); old > 0 && n < old && int64(old-n)*100 >= shrink*int64(old) {
		return fmt.Errorf("%d names, down from %d, is over max-shrink, %d%%", n, old, shrink)
	}
	return nil
}

// maxFeedBytes is the most a feed may download. It is a variable so a test can lower it.
var maxFeedBytes int64 = 256 << 20

// Run fetches feeds as they fall due, and asks for a reconcile when a list changes, until ctx ends.
func (s *Subsystem) Run(ctx context.Context, env *recon.ActionEnv) {
	s.loadFeeds()
	t := time.NewTicker(leaseTick)
	defer t.Stop()
	for {
		s.refresh(ctx, env)
		s.refreshLeases(ctx, false)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
			// A burst of lease events is one reload.
			time.Sleep(100 * time.Millisecond)
		}
	}
}

func (s *Subsystem) refresh(ctx context.Context, env *recon.ActionEnv) {
	s.loadFeeds()
	if env == nil || env.Running == nil {
		return
	}
	eff := env.Running()
	if eff == nil {
		return
	}
	c := eff.Config
	now := s.o.Now()
	rows := map[string]schema.Row{}
	for _, r := range c.Rows(dnss.BlocklistPath) {
		rows[r.ID] = r
	}
	s.bl.mu.Lock()
	defer s.bl.mu.Unlock()
	s.bl.env = env
	// A feed whose row is gone keeps its list and its files until Settle: the commit that removed it
	// may still lapse or be rolled back, and the row comes back to its list (A-3954). Its alarm is
	// not kept: nothing fetches it.
	for id, m := range s.bl.feeds {
		if _, ok := rows[id]; !ok {
			s.dropAlert(id, m.Name)
		}
	}
	for id, r := range rows {
		name := r.Get("name").Str()
		if s.bl.feeds[id] == nil {
			s.adoptByName(id, name)
		}
		if m := s.bl.feeds[id]; m != nil && m.Name != name {
			s.dropAlert(id, m.Name)
			m.Name = name
		}
		if r.Get("disabled").Bool() {
			continue
		}
		g := func(f string) schema.Value { return dnss.Get(&dnss.Blocklist, r, f) }
		m := s.bl.feeds[id]
		if m == nil || m.URL != g("url").Str() || m.Format != g("format").Str() {
			m = s.changeSource(id, m, g("url").Str(), g("format").Str())
			m.Name = name
			s.bl.feeds[id] = m
		}
		if !m.busy && !now.Before(m.NextFetch) {
			m.busy = true
			go s.fetchFeed(ctx, env, r, m)
		}
	}
}

// dropAlert takes away a feed's failure alarm, which is by its name, if that feed raised it (A-5751). Another
// row of the same name, as one commit that removes a blocklist and adds one of its name makes, has its own
// feed, and the alarm that feed raised stays until that feed fetches again. Called with s.bl.mu held.
func (s *Subsystem) dropAlert(id, name string) {
	if name == "" {
		return
	}
	key := "dns-blocklist-failed:" + name
	if by, ok := s.bl.alertBy[key]; ok && by != id {
		return
	}
	delete(s.bl.alerts, key)
	delete(s.bl.alertBy, key)
}

// adoptByName moves the files a feed had when they were named by the row's name to the row's id, once.
// Row ids are 26 characters of a fixed alphabet and a name can't be one, so a name never matches an id
// (A-3954).
func (s *Subsystem) adoptByName(id, name string) {
	m := s.bl.feeds[name]
	if m == nil || name == id {
		return
	}
	for _, ext := range []string{"list", "rpz", "stamp", "json"} {
		os.Rename(s.o.feedFile(name, ext), s.o.feedFile(id, ext))
	}
	delete(s.bl.feeds, name)
	s.bl.feeds[id] = m
}

// changeSource is the feed a row has from a new url or format. Nothing of the old list stands for it,
// but the old list is set aside, not destroyed, until the commit is final: a row that goes back to the
// old source takes it back (A-3954). A row with no feed yet gets a clean one.
func (s *Subsystem) changeSource(id string, old *feedMeta, url, format string) *feedMeta {
	if p := s.bl.prev[id]; p != nil && p.URL == url && p.Format == format {
		// Back to the source the set-aside list came from.
		os.Remove(s.o.feedFile(id, "list"))
		os.Rename(s.o.feedFile(id, "list")+".prev", s.o.feedFile(id, "list"))
		delete(s.bl.prev, id)
		os.Remove(s.o.feedFile(id, "json") + ".prev")
		os.Remove(s.o.feedFile(id, "stamp"))
		restored := *p
		restored.busy = false
		restored.NextFetch = time.Time{}
		return &restored
	}
	if old != nil && old.HaveData {
		if s.bl.prev == nil {
			s.bl.prev = map[string]*feedMeta{}
		}
		if s.bl.prev[id] == nil {
			// The first source of a run of changes is the one a rollback goes back to.
			cp := *old
			cp.busy = false
			s.bl.prev[id] = &cp
			os.Rename(s.o.feedFile(id, "list"), s.o.feedFile(id, "list")+".prev")
			if b, err := json.Marshal(&cp); err == nil {
				writeAtomic(s.o.feedFile(id, "json")+".prev", b)
			}
		} else {
			os.Remove(s.o.feedFile(id, "list"))
		}
	}
	return &feedMeta{URL: url, Format: format}
}

// Settle makes final what the running config removed from the blocklists, once the commit that removed
// it can no longer be reverted (A-3954, A-2952): a feed whose row is gone, with its list and files, and
// a list set aside by a change of url or format. Until then they are kept, so a confirm that lapses
// brings the blocklist back as it was.
func (s *Subsystem) Settle(ctx context.Context) error {
	s.loadFeeds()
	env := recon.ActionEnvFrom(ctx)
	s.bl.mu.Lock()
	defer s.bl.mu.Unlock()
	if env == nil {
		env = s.bl.env
	}
	if env == nil || env.Running == nil {
		return nil
	}
	eff := env.Running()
	if eff == nil {
		return nil
	}
	rows := map[string]schema.Row{}
	for _, r := range eff.Config.Rows(dnss.BlocklistPath) {
		rows[r.ID] = r
	}
	for id, m := range s.bl.feeds {
		if _, ok := rows[id]; ok {
			continue
		}
		if m.busy {
			continue // its fetch ends first; the next Settle takes it
		}
		delete(s.bl.feeds, id)
		s.dropAlert(id, m.Name)
		for _, ext := range []string{"json", "list", "rpz", "stamp"} {
			os.Remove(s.o.feedFile(id, ext))
		}
		os.Remove(s.o.feedFile(id, "list") + ".prev")
		os.Remove(s.o.feedFile(id, "json") + ".prev")
		delete(s.bl.prev, id)
	}
	for id, p := range s.bl.prev {
		// A row that went back to the set-aside source in this commit's revert takes its list back now,
		// before the pass that would have.
		if r, ok := rows[id]; ok {
			g := func(f string) schema.Value { return dnss.Get(&dnss.Blocklist, r, f) }
			if cur := s.bl.feeds[id]; cur != nil && p.URL == g("url").Str() && p.Format == g("format").Str() && (cur.URL != p.URL || cur.Format != p.Format) {
				s.bl.feeds[id] = s.changeSource(id, cur, p.URL, p.Format)
				s.bl.feeds[id].Name = r.Get("name").Str()
				continue
			}
		}
		delete(s.bl.prev, id)
		os.Remove(s.o.feedFile(id, "list") + ".prev")
		os.Remove(s.o.feedFile(id, "json") + ".prev")
	}
	// Files a run before this one set aside and nothing now holds.
	left, _ := filepath.Glob(s.o.blocklistDir() + "/*.prev")
	for _, f := range left {
		os.Remove(f)
	}
	return nil
}

var _ recon.Settler = (*Subsystem)(nil)

func (s *Subsystem) fetchFeed(ctx context.Context, env *recon.ActionEnv, r schema.Row, m *feedMeta) {
	g := func(f string) schema.Value { return dnss.Get(&dnss.Blocklist, r, f) }
	name := r.Get("name").Str()
	id := r.ID
	// The feed streams through the parser into a new list file, so its size never sits in memory
	// (A-1161). It replaces the last good list only once it passes checkFeed.
	tmp := s.o.feedFile(id, "list") + ".new"
	defer os.Remove(tmp)
	var names, skipped int
	etag, mod, notMod, err := s.fetchURL(ctx, r, m.ETag, m.Modified, func(rd io.Reader) error {
		if err := os.MkdirAll(s.o.blocklistDir(), 0o755); err != nil {
			return err
		}
		f, err := os.Create(tmp)
		if err != nil {
			return err
		}
		names, skipped, err = spoolFeed(g("format").Str(), rd, int(g("max-entries").Int()), f)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		return err
	})
	s.bl.mu.Lock()
	m.busy = false
	if s.bl.feeds[id] != m {
		s.bl.mu.Unlock()
		return
	}
	interval, _ := schema.ParseDuration(g("refresh-interval").Str())
	m.LastFetch = s.o.Now()
	m.NextFetch = m.LastFetch.Add(interval)
	old := m.Entries
	if !m.HaveData {
		old = 0
	}
	changed := false
	if err == nil && !notMod {
		n := names
		if err = checkFeed(r, n, skipped, old); err == nil {
			os.Chmod(tmp, 0o644)
			if err = os.Rename(tmp, s.o.feedFile(id, "list")); err == nil {
				m.Entries, m.Skipped, m.ETag, m.Modified, m.HaveData = n, skipped, etag, mod, true
				m.Serial++
				changed = true
			}
		}
	}
	key := "dns-blocklist-failed:" + name
	_, alerted := s.bl.alerts[key]
	if err != nil {
		// A failure keeps the last good list, and retries sooner than the interval.
		m.LastError = err.Error()
		m.NextFetch = m.LastFetch.Add(time.Minute)
		s.bl.alerts[key] = fmt.Sprintf("DNS blocklist %s's feed failed, and the last good list stays in use: %v", name, err)
		if s.bl.alertBy == nil {
			s.bl.alertBy = map[string]string{}
		}
		s.bl.alertBy[key] = id
	} else {
		m.LastError, m.LastSuccess = "", m.LastFetch
		delete(s.bl.alerts, key)
		delete(s.bl.alertBy, key)
	}
	if b, e := json.Marshal(m); e == nil {
		os.MkdirAll(s.o.blocklistDir(), 0o755)
		writeAtomic(s.o.feedFile(id, "json"), b)
	}
	s.bl.mu.Unlock()
	// A new list is applied, and a failure or a recovery changes the alarms, which a pass gathers.
	if env.Reconcile != nil {
		switch {
		case changed:
			env.Reconcile(ctx, "dns blocklist "+name+" has a new list")
		case err != nil || alerted:
			env.Reconcile(ctx, "dns blocklist "+name+": "+m.LastFetch.Format(time.RFC3339))
		}
	}
}

// fetchURL downloads a feed, using what the last answer said, as an alias feed does.
func (s *Subsystem) fetchURL(ctx context.Context, r schema.Row, etag, modified string, consume func(io.Reader) error) (newTag, newMod string, notModified bool, err error) {
	allowHTTP := dnss.Get(&dnss.Blocklist, r, "allow-http").Bool()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.Get("url").Str(), nil)
	if err != nil {
		return "", "", false, err
	}
	if ref := r.Get("url-auth").Str(); ref != "" {
		if s.o.Secrets == nil {
			return "", "", false, errors.New("url-auth can't be read yet")
		}
		v, err := s.o.Secrets.Get(ref)
		if err != nil {
			return "", "", false, fmt.Errorf("url-auth: %w", err)
		}
		req.Header.Set("Authorization", string(v))
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if modified != "" {
		req.Header.Set("If-Modified-Since", modified)
	}
	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "https" && !allowHTTP {
			return fmt.Errorf("it redirects to %s, and allow-http is off", req.URL.Scheme)
		}
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return etag, modified, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", false, fmt.Errorf("the server said %s", resp.Status)
	}
	// The body goes to consume as it arrives, cut at maxFeedBytes, and is never held whole here.
	cr := &capReader{r: resp.Body, left: maxFeedBytes}
	if err := consume(cr); err != nil {
		return "", "", false, err
	}
	if cr.over {
		return "", "", false, fmt.Errorf("over %d bytes", maxFeedBytes)
	}
	return resp.Header.Get("ETag"), resp.Header.Get("Last-Modified"), false, nil
}

// capReader gives at most left bytes, and then an error, with over set.
type capReader struct {
	r    io.Reader
	left int64
	over bool
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.over {
		return 0, errors.New("the feed is over its size limit")
	}
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	if int64(n) > c.left {
		c.over = true
		n = int(c.left)
		err = fmt.Errorf("over %d bytes", maxFeedBytes)
	}
	c.left -= int64(n)
	return n, err
}

// blocklistAlerts are the feeds that failed.
func (s *Subsystem) blocklistAlerts() []recon.Alert {
	s.bl.mu.Lock()
	defer s.bl.mu.Unlock()
	keys := make([]string, 0, len(s.bl.alerts))
	for k := range s.bl.alerts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []recon.Alert
	for _, k := range keys {
		out = append(out, recon.Alert{Kind: k, Detail: s.bl.alerts[k]})
	}
	return out
}

// blocklistStatus is one feed's status: its state, and the serial unbound loaded.
func (s *Subsystem) blocklistStatus(ctx context.Context, r schema.Row) map[string]any {
	s.loadFeeds()
	name := r.Get("name").Str()
	out := map[string]any{"state": "waiting for its first fetch", "entries": 0, "loaded-serial": "", "last-fetch": "", "last-success": "", "next-fetch": "",
		"last-error": "", "skipped-lines": 0, "zone-dropped-lines": 0}
	if r.Get("disabled").Bool() {
		out["state"] = "disabled"
	}
	at := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	s.bl.mu.Lock()
	if m := s.bl.feeds[r.ID]; m != nil {
		out["entries"], out["skipped-lines"], out["zone-dropped-lines"] = m.Entries, m.Skipped+m.ZonePassthru, m.ZoneDropped
		out["last-fetch"], out["last-success"], out["next-fetch"], out["last-error"] = at(m.LastFetch), at(m.LastSuccess), at(m.NextFetch), m.LastError
		switch {
		case m.LastError != "" && m.HaveData:
			out["state"] = "failed, the last good list in use: " + m.LastError
		case m.LastError != "":
			out["state"] = "failed, with no list yet: " + m.LastError
		case m.HaveData:
			out["state"] = "ok"
		}
	}
	s.bl.mu.Unlock()
	written := zoneSerial(s.o.feedFile(r.ID, "rpz"))
	for _, l := range strings.Split(s.authZoneList(ctx), "\n") {
		if f := strings.Fields(l); len(f) >= 3 && f[0] == feedZoneName(name) && f[1] == "serial" {
			out["loaded-serial"] = f[2]
			if written != "" && f[2] != written {
				out["loaded-serial"] = f[2] + ", and " + written + " is written: unbound hasn't read it yet"
			}
		}
	}
	return out
}

// zoneSerial is the serial a feed's zone file was written with: its second line, read alone. A feed
// near max-entries is a file of hundreds of MiB, and status asks for each row on each read, so the
// file is never read whole.
func zoneSerial(file string) string {
	f, err := os.Open(file)
	if err != nil {
		return ""
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 4<<10)
	for i := 0; i < 2; i++ {
		l, tooLong, err := readLine(br, 1<<10)
		if err != nil || tooLong {
			return ""
		}
		if i == 1 {
			if fl := strings.Fields(l); len(fl) >= 5 {
				return fl[4]
			}
		}
	}
	return ""
}

// authZones is one read of unbound's authoritative zones, kept for localViewFor while the applied
// config is the same.
type authZones struct {
	at   time.Time
	last string
	text string
	ok   bool
}

// authZoneList is list_auth_zones, asked once for a page of feed rows.
func (s *Subsystem) authZoneList(ctx context.Context) string {
	s.mu.Lock()
	cur, last := s.azones, s.last
	s.mu.Unlock()
	now := s.o.Now()
	if cur.ok && cur.last == last && now.Sub(cur.at) < localViewFor && now.Sub(cur.at) >= 0 {
		return cur.text
	}
	text, err := s.control(ctx, nil, "list_auth_zones")
	if err != nil {
		return ""
	}
	s.mu.Lock()
	s.azones = authZones{at: now, last: last, text: text, ok: true}
	s.mu.Unlock()
	return text
}

// fetchNow makes a feed due.
func (s *Subsystem) fetchNow(id, name string) error {
	s.loadFeeds()
	s.bl.mu.Lock()
	defer s.bl.mu.Unlock()
	m := s.bl.feeds[id]
	if m == nil {
		return recon.Refused("E-DNS-32", "no feed %s is running yet", name)
	}
	m.NextFetch = time.Time{}
	return nil
}
