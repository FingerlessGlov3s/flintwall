package dns

import (
	"context"
	"errors"
	"net/netip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/liveaddr"
	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// feedWorld is a feed served from a test server and the pieces to run a blocklist refresh against it.
type feedWorld struct {
	t      *testing.T
	s      *Subsystem
	dir    string
	good   *httptest.Server
	bad    *httptest.Server
	cfg    *schema.Config
	id     string
	env    *recon.ActionEnv
	runMu  sync.Mutex
	runCfg *schema.Config
}

func newFeedWorld(t *testing.T) *feedWorld {
	t.Helper()
	w := &feedWorld{t: t, dir: t.TempDir()}
	w.good = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(rw, "ads.example.com\ntrack.example.net\nmore.example.org\n")
	}))
	w.bad = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { http.Error(rw, "no", 500) }))
	t.Cleanup(w.good.Close)
	t.Cleanup(w.bad.Close)
	w.cfg = cfg(t, map[string][]map[string]any{dnss.BlocklistPath: {{"name": "ads", "url": w.good.URL, "format": "domains", "allow-http": true}}})
	w.id = w.cfg.Rows(dnss.BlocklistPath)[0].ID
	w.runCfg = w.cfg
	w.s = New(Options{Paths: Paths{Dir: w.dir}, Exec: func(context.Context, []byte, string, ...string) ([]byte, error) { return []byte("ok"), nil }})
	w.env = &recon.ActionEnv{Running: func() *schema.Effective {
		w.runMu.Lock()
		defer w.runMu.Unlock()
		reg, _ := all.Registry()
		return &schema.Effective{Registry: reg, Config: w.runCfg}
	}, Reconcile: func(context.Context, string) error { return nil }}
	return w
}

func (w *feedWorld) run(c *schema.Config) {
	w.runMu.Lock()
	w.runCfg = c
	w.runMu.Unlock()
	w.s.refresh(context.Background(), w.env)
}

func (w *feedWorld) settle() {
	if err := w.s.Settle(recon.WithActionEnv(context.Background(), w.env)); err != nil {
		w.t.Fatal(err)
	}
}

// edited is the config with the feed row changed, or gone.
func (w *feedWorld) edited(set map[string]any, remove bool) *schema.Config {
	w.t.Helper()
	b := w.cfg.Edit()
	if remove {
		b.Delete(dnss.BlocklistPath, w.id)
		return b.Done()
	}
	r, _ := w.cfg.Row(dnss.BlocklistPath, w.id)
	for k, v := range set {
		val, err := dnss.Blocklist.Field(k).Type.Normalize(v)
		if err != nil {
			w.t.Fatal(err)
		}
		r = r.With(k, val)
	}
	b.Put(dnss.BlocklistPath, r)
	return b.Done()
}

// wait polls for a condition on the feed table.
func (w *feedWorld) wait(what string, ok func(m *feedMeta) bool) {
	w.t.Helper()
	for i := 0; i < 500; i++ {
		w.s.bl.mu.Lock()
		m := w.s.bl.feeds[w.id]
		done := m != nil && !m.busy && ok(m)
		w.s.bl.mu.Unlock()
		if done {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	w.t.Fatalf("timed out waiting for %s", what)
}

func (w *feedWorld) has(ext string) bool {
	_, err := os.Stat(w.s.o.feedFile(w.id, ext))
	return err == nil
}

// A-3954: a feed's last good list is kept until the commit that removed or changed its row is
// final, and the files are named by the row's id, so a rename keeps them. A rolled-back or lapsed commit
// brings the blocklist back as it was, with no fetch. Controls: the list is fetched in the first place,
// and Settle, which is the commit being final, does remove what a removal left.
func TestFeedListSurvivesRemovalRenameAndChangeUntilSettled(t *testing.T) {
	w := newFeedWorld(t)
	w.run(w.cfg)
	w.wait("the first fetch", func(m *feedMeta) bool { return m.HaveData })
	if !w.has("list") || w.s.feedInputs()[w.id].Entries != 3 {
		t.Fatalf("control: no list after the first fetch: %+v", w.s.feedInputs())
	}
	before, _ := os.ReadFile(w.s.o.feedFile(w.id, "list"))

	// Removed in a commit, rolled back: the list is there as it was.
	w.run(w.edited(nil, true))
	if !w.has("list") || !w.s.feedInputs()[w.id].hasList() {
		t.Fatal("the removal destroyed the list inside the confirm window")
	}
	w.run(w.cfg)
	if after, _ := os.ReadFile(w.s.o.feedFile(w.id, "list")); string(after) != string(before) || !w.s.feedInputs()[w.id].hasList() {
		t.Fatal("the rolled-back feed did not get its list back")
	}

	// A rename keeps the list: the same feed under another name, with no new fetch.
	w.run(w.edited(map[string]any{"name": "renamed"}, false))
	w.s.bl.mu.Lock()
	m := w.s.bl.feeds[w.id]
	nm, have := m.Name, m.HaveData
	w.s.bl.mu.Unlock()
	if nm != "renamed" || !have || !w.has("list") {
		t.Errorf("a rename lost the list: name %q have %v", nm, have)
	}

	// A change of url sets the old list aside, and the old url takes it back.
	bad := w.edited(map[string]any{"url": w.bad.URL}, false)
	w.run(bad)
	if w.s.feedInputs()[w.id].hasList() || !w.has("list.prev") {
		t.Errorf("the changed feed has the old list, or it was not set aside: %v", w.s.feedInputs())
	}
	w.wait("the failing fetch", func(m *feedMeta) bool { return m.LastError != "" })
	w.run(w.cfg)
	if after, _ := os.ReadFile(w.s.o.feedFile(w.id, "list")); string(after) != string(before) || !w.s.feedInputs()[w.id].hasList() {
		t.Error("a feed back at its old url did not get the old list back")
	}
	// Settle with the row at the old url keeps it, and a revert that settles first still gets it back.
	w.run(bad)
	w.wait("the failing fetch again", func(m *feedMeta) bool { return m.LastError != "" })
	w.runMu.Lock()
	w.runCfg = w.cfg
	w.runMu.Unlock()
	w.settle()
	if !w.s.feedInputs()[w.id].hasList() || w.has("list.prev") {
		t.Error("settling after a revert lost the list")
	}

	// Control: a removal that is final removes everything.
	w.run(w.edited(nil, true))
	w.settle()
	w.s.bl.mu.Lock()
	left := len(w.s.bl.feeds)
	w.s.bl.mu.Unlock()
	if left != 0 || w.has("list") || w.has("json") {
		t.Errorf("control: a settled removal left %d feeds, list %v, meta %v", left, w.has("list"), w.has("json"))
	}
}

func (d FeedData) hasList() bool { return d.Entries > 0 }

// A-3955: with action nxdomain, nodata or null an RPZ feed's own passthru lines are left out
// of the zone and counted in skipped-lines, where they were blocked like the rest. With as-feed they
// stay the feed's passthru. Controls: the feed's other names are blocked in each action, and the count
// is what the status adds up (Skipped plus ZonePassthru). Both families: the feed carries an A and an AAAA line.
func TestRPZPassthruIsLeftOutOfABlockingAction(t *testing.T) {
	dir := t.TempDir()
	p := Paths{Dir: dir}
	os.MkdirAll(p.blocklistDir(), 0o755)
	list := "bad.example.com CNAME .\ngood.example.com CNAME rpz-passthru.\nv4.example.com A 192.0.2.7\nv6.example.com AAAA 2001:db8::7\n"
	os.WriteFile(p.feedFile("k", "list"), []byte(list), 0o644)
	s := New(Options{Paths: p})
	s.loadFeeds()
	s.bl.mu.Lock()
	s.bl.feeds["k"] = &feedMeta{Name: "f", HaveData: true, Entries: 4, Skipped: 2}
	s.bl.mu.Unlock()
	for _, action := range []string{"nxdomain", "nodata", "null"} {
		z := FeedZone{Key: "k", Name: "f", Zone: feedZoneName("f"), File: p.feedFile("k", "rpz"), Action: action}
		dropped, passthru, err := s.writeFeedZone(z)
		if err != nil || dropped != 0 || passthru != 1 {
			t.Fatalf("%s: dropped %d passthru %d %v", action, dropped, passthru, err)
		}
		zone, _ := os.ReadFile(z.File)
		if strings.Contains(string(zone), "good.example.com") {
			t.Errorf("%s: the feed's own exception is blocked:\n%s", action, zone)
		}
		for _, n := range []string{"bad.example.com ", "v4.example.com ", "v6.example.com "} {
			if !strings.Contains(string(zone), n) {
				t.Errorf("%s: control: %q is not blocked:\n%s", action, n, zone)
			}
		}
		s.zoneDropped("k", dropped, passthru)
	}
	z := FeedZone{Key: "k", Name: "f", Zone: feedZoneName("f"), File: p.feedFile("k", "rpz"), Action: "as-feed"}
	if _, passthru, err := s.writeFeedZone(z); err != nil || passthru != 0 {
		t.Fatalf("as-feed: passthru %d %v", passthru, err)
	}
	if zone, _ := os.ReadFile(z.File); !strings.Contains(string(zone), "good.example.com CNAME rpz-passthru.\n") {
		t.Errorf("as-feed lost the feed's own passthru:\n%s", zone)
	}
	s.bl.mu.Lock()
	m := s.bl.feeds["k"]
	got := m.Skipped + m.ZonePassthru
	s.bl.mu.Unlock()
	if got != 3 {
		t.Errorf("skipped-lines %d, want the 2 skipped at the fetch and the passthru line: 3", got)
	}
}

// A feed's status reads the serial from the head of its zone file, never the whole file, and
// unbound's zone list is asked once for a page of rows. Controls: the serial is the one the file has,
// and a later read after the cache's life asks again.
func TestFeedStatusDoesNotReadTheWholeZoneFile(t *testing.T) {
	dir := t.TempDir()
	p := Paths{Dir: dir}
	os.MkdirAll(p.blocklistDir(), 0o755)
	var big strings.Builder
	big.WriteString("$TTL 60\n@ SOA localhost. nobody.invalid. 4242 3600 600 86400 60\n@ NS localhost.\n")
	for i := 0; i < 200000; i++ {
		fmt.Fprintf(&big, "h%d.example.com CNAME .\n", i)
	}
	os.WriteFile(p.feedFile("k", "rpz"), []byte(big.String()), 0o644)
	if got := zoneSerial(p.feedFile("k", "rpz")); got != "4242" {
		t.Fatalf("control: serial %q", got)
	}
	if got := zoneSerial(p.feedFile("absent", "rpz")); got != "" {
		t.Errorf("an absent file has serial %q", got)
	}
	// A single line over the limit is not a serial.
	os.WriteFile(p.feedFile("long", "rpz"), []byte("$TTL 60\n"+strings.Repeat("x", 5000)+"\n"), 0o644)
	if got := zoneSerial(p.feedFile("long", "rpz")); got != "" {
		t.Errorf("a junk second line gave serial %q", got)
	}
	var mu sync.Mutex
	asked := 0
	now := time.Unix(1_800_000_000, 0)
	s := New(Options{Paths: p, Now: func() time.Time { return now }, Exec: func(_ context.Context, _ []byte, _ string, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if args[len(args)-1] == "list_auth_zones" {
			asked++
			return []byte("a.rpz.flintwall.\tserial 4242\n"), nil
		}
		return []byte("ok"), nil
	}})
	for i := 0; i < 10; i++ {
		s.authZoneList(context.Background())
	}
	if asked != 1 {
		t.Errorf("ten rows asked unbound %d times, want 1", asked)
	}
	now = now.Add(localViewFor + time.Second)
	s.authZoneList(context.Background())
	if asked != 2 {
		t.Errorf("control: a read after the cache's life asked %d times in all, want 2", asked)
	}
}

// A-3953: with ip-freebind the resolver starts on a literal listen address the box does not
// hold, so the render lists those addresses and the alarm says which of them nothing holds (no interface
// has it, or duplicate address detection has not finished or failed: both are absent from the held set).
// Controls: a held IPv4 and IPv6 address raise nothing, loopback and an interface name are not
// addresses to hold, and a failed read neither raises nor clears.
func TestListenAddressTheBoxDoesNotHold(t *testing.T) {
	saved := heldAddrs
	t.Cleanup(func() { heldAddrs = saved })
	held := map[netip.Addr]bool{netip.MustParseAddr("192.0.2.1"): true, netip.MustParseAddr("2001:db8::1"): true}
	var fail bool
	heldAddrs = func() (map[netip.Addr]bool, error) {
		if fail {
			return nil, errors.New("netlink interrupted")
		}
		return held, nil
	}
	c := cfg(t, map[string][]map[string]any{dnss.Path: {{"servers": []string{"192.0.2.53"}, "listen-address": []string{"192.0.2.1", "192.0.2.9", "2001:db8::1", "2001:db8::9", "lan0", "127.0.0.1", "::1"},
		"dot-server": true, "encrypted-listen-address": []string{"2001:db8::7"}}}})
	r := Render(c, Paths{Dir: t.TempDir()}, time.Now(), Inputs{})
	want := []string{"192.0.2.1", "192.0.2.9", "2001:db8::1", "2001:db8::9"}
	if strings.Join(r.Listen, ",") != strings.Join(want, ",") {
		t.Fatalf("Listen %v, want %v (the encrypted address waits for a certificate, loopback and a name are not listed)", r.Listen, want)
	}
	s := New(Options{Paths: Paths{Dir: t.TempDir()}})
	al := s.listenMissAlert(r.Listen)
	if len(al) != 1 || al[0].Kind != "dns-listen-address-missing" || !strings.Contains(al[0].Detail, "192.0.2.9") || !strings.Contains(al[0].Detail, "2001:db8::9") ||
		strings.Contains(al[0].Detail, "192.0.2.1,") || strings.Contains(al[0].Detail, "2001:db8::1,") {
		t.Fatalf("alerts %+v", al)
	}
	fail = true
	if again := s.listenMissAlert(r.Listen); len(again) != 1 {
		t.Errorf("a failed read cleared the alarm: %+v", again)
	}
	fail = false
	held[netip.MustParseAddr("192.0.2.9")], held[netip.MustParseAddr("2001:db8::9")] = true, true
	if got := s.listenMissAlert(r.Listen); len(got) != 0 {
		t.Errorf("control: every address held and the alarm stays: %+v", got)
	}
	fail = true
	if got := s.listenMissAlert(r.Listen); len(got) != 0 {
		t.Errorf("a failed read after a good one raised an alarm: %+v", got)
	}
	if miss, ok := missingListen(nil); !ok || len(miss) != 0 {
		t.Errorf("no listen address: %v %v", miss, ok)
	}
}

// A record that follows an alias and has no address says why in its status: the alias missing,
// disabled or holding no address on its interface (IPv6 only: the record is AAAA). Controls: with a
// SLAAC address on the interface the record answers and has no reason, and a record with its own
// address has none either.
func TestStaticStatusSaysWhyAnAliasRecordIsDormant(t *testing.T) {
	saved := kernelAddrs
	t.Cleanup(func() { kernelAddrs = saved })
	var kernel []liveaddr.KernelAddr
	kernelAddrs = func(string) []liveaddr.KernelAddr { return kernel }
	reasonOf := func(alias map[string]any, record map[string]any) string {
		t.Helper()
		rows := map[string][]map[string]any{dnss.StaticPath: {record}}
		if alias != nil {
			rows["/firewall/alias-list"] = []map[string]any{alias}
		}
		e := effOf(t, rows)
		r, _ := e.Config.Row(dnss.StaticPath, e.Rows(dnss.StaticPath)[0].ID)
		lines, _ := StaticLines(r, e)
		return staticReason(r, e, len(lines) > 0)
	}
	rec := map[string]any{"name": "h.example.com", "type": "AAAA", "address-alias": "hosts"}
	al := func(extra ...any) map[string]any {
		m := map[string]any{"name": "hosts", "type": "dynamic-ipv6-host", "interface": "lan0", "entries": []string{"::10"}}
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i].(string)] = extra[i+1]
		}
		return m
	}
	if got := reasonOf(nil, rec); !strings.Contains(got, "no alias named hosts") {
		t.Errorf("a missing alias: %q", got)
	}
	if got := reasonOf(al("disabled", true), rec); !strings.Contains(got, "is disabled") {
		t.Errorf("a disabled alias: %q", got)
	}
	if got := reasonOf(al(), rec); !strings.Contains(got, "holds no address on lan0") {
		t.Errorf("an alias with no address: %q", got)
	}
	kernel = []liveaddr.KernelAddr{{Addr: netip.MustParseAddr("2001:db8:5:0:a8bb:ccff:fedd:ee11"), Bits: 64, Global: true}}
	if got := reasonOf(al(), rec); got != "" {
		t.Errorf("control: the record answers and says %q", got)
	}
	kernel = nil
	own := map[string]any{"name": "h.example.com", "type": "AAAA", "address": "2001:db8::7"}
	if got := reasonOf(nil, own); got != "" {
		t.Errorf("control: a record with an address of its own says %q", got)
	}
}
