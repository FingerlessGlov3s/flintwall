package dns

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// Each format gives the names it holds, and nothing a hosts file says of the machine itself; junk
// is counted, not taken.
func TestParseFeed(t *testing.T) {
	hosts := "# a hosts file\n127.0.0.1 localhost\n::1 ip6-localhost\n0.0.0.0 ads.example.com track.example.com # two\n0.0.0.0 Ads.Example.com\nnot-a-line\n0.0.0.0 bad_name!\n"
	got, skipped := ParseFeed("hosts", []byte(hosts))
	if strings.Join(got, ",") != "ads.example.com,track.example.com" || skipped != 2 {
		t.Errorf("hosts: %v, %d skipped", got, skipped)
	}
	got, skipped = ParseFeed("domains", []byte("! adblock\n||ads.example.net^\n*.wild.example.net\nplain.example.net\n# c\nwith space.example\n"))
	if strings.Join(got, ",") != "ads.example.net,wild.example.net,plain.example.net" || skipped != 1 {
		t.Errorf("domains: %v, %d skipped", got, skipped)
	}
	rpz := "$TTL 60\n$ORIGIN rpz.example.org.\n@ SOA ns. h. 1 1 1 1 1\n@ NS ns.\nbad.example.com CNAME .\n*.bad.example.com 60 IN CNAME .\nnull.example.com A 0.0.0.0\n" +
		"other.example.com.rpz.example.org. CNAME rpz-passthru.\n32.1.2.0.192.rpz-ip CNAME .\noutside.example.com. CNAME .\n"
	got, skipped = ParseFeed("rpz", []byte(rpz))
	want := "bad.example.com CNAME .,*.bad.example.com CNAME .,null.example.com A 0.0.0.0,other.example.com CNAME rpz-passthru."
	if strings.Join(got, ",") != want || skipped != 2 {
		t.Errorf("rpz: %v, %d skipped", got, skipped)
	}
	if n := entries(got); n != 4 {
		t.Errorf("entries %d", n)
	}
}

// The shrink limit refuses a list that lost too much against the last good one, and takes one
// that lost less: the control. An empty list and one that's mostly junk are refused.
func TestCheckFeed(t *testing.T) {
	c := cfg(t, map[string][]map[string]any{dnss.BlocklistPath: {{"name": "ads", "url": "https://feeds.example.net/h", "max-shrink": 30, "max-entries": 100}}})
	r := c.Rows(dnss.BlocklistPath)[0]
	for _, tc := range []struct {
		n, skipped, old int
		ok              bool
	}{{70, 0, 100, false}, {71, 0, 100, true}, {0, 0, 0, false}, {10, 11, 0, false}, {101, 0, 0, false}, {100, 0, 0, true}} {
		if err := checkFeed(r, tc.n, tc.skipped, tc.old); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

// RPZ clauses: the allowlist first, then each feed with a list, in name order; respip in
// module-config only with them; a feed with no list yet is left out. Its zone answers as action says.
func TestRenderBlocklists(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	p := Paths{Dir: dir}
	c := cfg(t, map[string][]map[string]any{
		dnss.Path: {{"servers": []string{"192.0.2.53"}, "blocklist-allow": []string{"ok.example.com"}}},
		dnss.BlocklistPath: {{"name": "zz", "url": "https://feeds.example.net/a", "action": "null"}, {"name": "aa", "url": "https://feeds.example.net/b"},
			{"name": "none", "url": "https://feeds.example.net/c"}},
	})
	ids := map[string]string{}
	for _, row := range c.Rows(dnss.BlocklistPath) {
		ids[row.Get("name").Str()] = row.ID
	}
	r := Render(c, p, now, Inputs{Feeds: map[string]FeedData{ids["zz"]: {Serial: 1, Entries: 1}, ids["aa"]: {Serial: 3, Entries: 1}}})
	allow, aa, zz := strings.Index(r.Text, allowZoneName), strings.Index(r.Text, feedZoneName("aa")), strings.Index(r.Text, feedZoneName("zz"))
	if allow < 0 || aa < allow || zz < aa || strings.Contains(r.Text, feedZoneName("none")) {
		t.Errorf("order: allow %d aa %d zz %d\n%s", allow, aa, zz, r.Text)
	}
	if !strings.Contains(r.Text, `module-config: "respip validator iterator"`) {
		t.Errorf("no respip:\n%s", r.Text)
	}
	if r2 := Render(cfg(t, map[string][]map[string]any{dnss.Path: {{"servers": []string{"192.0.2.53"}}}}), p, now, Inputs{}); strings.Contains(r2.Text, "respip") {
		t.Error("respip with no blocklist")
	}
	os.MkdirAll(filepath.Join(dir, "blocklist"), 0o755)
	os.WriteFile(p.feedFile(ids["zz"], "list"), []byte("ads.example.com\n"), 0o644)
	os.WriteFile(p.feedFile(ids["aa"], "list"), []byte("x.example.com\n"), 0o644)
	s := New(Options{Paths: p})
	if err := s.writeZones(r); err != nil {
		t.Fatal(err)
	}
	zone, _ := os.ReadFile(p.feedFile(ids["zz"], "rpz"))
	for _, want := range []string{"ads.example.com A 0.0.0.0\n", "ads.example.com AAAA ::\n", "*.ads.example.com A 0.0.0.0\n"} {
		if !strings.Contains(string(zone), want) {
			t.Errorf("zz's zone has no %q:\n%s", want, zone)
		}
	}
	zone, _ = os.ReadFile(p.feedFile(ids["aa"], "rpz"))
	if !strings.Contains(string(zone), "x.example.com CNAME .\n") {
		t.Errorf("aa's zone:\n%s", zone)
	}
	allowText, _ := os.ReadFile(p.feedFile("allow", "rpz"))
	if !strings.Contains(string(allowText), "*.ok.example.com CNAME rpz-passthru.") {
		t.Errorf("allow zone:\n%s", allowText)
	}
}
