package fw

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// A feed is someone else's data. Nothing it can write gets past the limits on it, however it's written.
func TestFeedCantWriteItsWayPastItsLimits(t *testing.T) {
	cases := map[string]bool{
		"192.0.2.0/24": true, "192.0.2.1": true, "192.0.2.1-192.0.2.9": true, "2001:db8::/32": true, "2001:db8::1-2001:db8::9": true,
		"!192.0.2.0/24": false, "!0.0.0.0/0": false, "!::/0": false, "192.0.2.9-192.0.2.1": false, "192.0.2.1-2001:db8::1": false,
		"fe80::1%eth0": false, "::ffff:192.0.2.1": false,
	}
	for s, want := range cases {
		if _, ok := feedEntry(s); ok != want {
			t.Errorf("%q: %v", s, ok)
		}
	}
	row := schema.NewRow("x", "")
	for _, c := range []struct {
		line string
		fine bool
	}{
		{"192.0.2.0/24", true}, {"2001:db8::/48", true},
		{"0.0.0.0/0", false}, {"0.0.0.0-255.255.255.255", false}, {"10.0.0.0-11.255.255.255", false},
		{"::/0", false}, {"::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false}, {"2000::-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false},
	} {
		lines, bad := parseFeed([]byte(c.line + "\n"))
		err := checkFeed(row, lines, bad, 0)
		if (err == nil) != c.fine {
			t.Errorf("%q: %v", c.line, err)
		}
	}
	// What was saved goes through the same door.
	v4, v6 := splitRanges([]string{"!0.0.0.0/0", "192.0.2.1-2001:db8::1", "192.0.2.1"})
	if len(v4) != 1 || len(v6) != 0 {
		t.Errorf("saved data: %v %v", v4, v6)
	}
}

// A redirect from https to plain http is refused, as the URL itself would have been.
func TestFeedRedirectCantDowngrade(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("192.0.2.1\n")) }))
	defer plain.Close()
	req := func(allow bool) error {
		r, _ := http.NewRequest("GET", "https://example.test/feed", nil)
		next, _ := http.NewRequest("GET", plain.URL, nil)
		return fetchClient(allow).CheckRedirect(next, []*http.Request{r})
	}
	if req(false) == nil {
		t.Error("a redirect to http with allow-http off was followed")
	}
	if err := req(true); err != nil {
		t.Errorf("with allow-http on: %v", err)
	}
	if body, _, _, _, err := fetchURL(context.Background(), plain.URL, "", "", true, ""); err != nil || !strings.Contains(string(body), "192.0.2.1") {
		t.Errorf("control: %q %v", body, err)
	}
}

// A timed entry acts once it's passed, however late this looks, and only once.
func TestExpiryIsNotAWindow(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := &Aliases{o: Options{Now: func() time.Time { return start }}, fired: map[string]bool{}, st: aliasStore{Seen: map[string]time.Time{"e1": start}}}
	b := schema.EmptyConfig().Edit()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	val, err := reg.Object(fwschema.EntryPath).Field("timeout").Type.Normalize("10s")
	if err != nil {
		t.Fatal(err)
	}
	b.Put(fwschema.EntryPath, schema.NewRow("e1", "").With("timeout", val))
	c := b.Done()
	if a.expiryPassed(c, start.Add(5*time.Second)) {
		t.Error("before its time")
	}
	if !a.expiryPassed(c, start.Add(time.Minute)) {
		t.Error("a minute late, as a slow commit could make it, and missed")
	}
	if a.expiryPassed(c, start.Add(2*time.Minute)) {
		t.Error("twice")
	}
}

func TestEndpointFilterIsTheAddressNotASubstring(t *testing.T) {
	for _, c := range []struct {
		want, have string
		yes        bool
	}{
		{"192.0.2.1", "192.0.2.1:443", true}, {"192.0.2.1", "192.0.2.10:443", false}, {"192.0.2.1", "192.0.2.1", true},
		{"192.0.2.0/24", "192.0.2.77:9", true}, {"192.0.2.0/24", "192.0.3.1:9", false},
		{"2001:db8::1", "[2001:db8::1]:443", true}, {"2001:db8::1", "[2001:db8::10]:443", false}, {"2001:db8::/32", "[2001:db8::5]:1", true},
		{"[2001:db8::1]:443", "[2001:db8::1]:443", true}, {"[2001:db8::1]:443", "[2001:db8::1]:444", false},
		{"", "anything", true},
	} {
		if got := endpointIs(c.want, c.have); got != c.yes {
			t.Errorf("%q in %q: %v", c.want, c.have, got)
		}
	}
}

func newTestLog(t *testing.T, now *time.Time) *ConnLog {
	t.Helper()
	c := &ConnLog{o: Options{Now: func() time.Time { return *now }, Log: slog.Default()}, dir: filepath.Join(t.TempDir(), "connlog"), logMeta: map[string]nft.Meta{},
		retention: 10 * time.Hour, quota: 1 << 30}
	t.Cleanup(c.Shutdown)
	return c
}

// helperSent is a tick's lines from the helper, as its 'R' frame brings them.
func helperSent(c *ConnLog, now time.Time, seqs ...int) {
	var b []byte
	for _, s := range seqs {
		b = fmt.Appendf(b, `{"sequence":%d,"time":%q,"event":"connection-start","nat":"none","src":"192.0.2.1:40000","dst":"[2001:db8::1]:443"}`+"\n", s, now.UTC().Format(time.RFC3339Nano))
	}
	c.helperLines(b)
}

// A quiet box's only file doesn't keep who talked to whom for ever: it moves on, and then it goes.
func TestRetentionReachesTheFileBeingWritten(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := newTestLog(t, &now)
	helperSent(c, now, 1)
	if len(c.Records(Filter{})) != 1 {
		t.Fatal("the control: the record isn't in the history")
	}
	cur, old := filepath.Join(c.dir, "connection.jsonl"), filepath.Join(c.dir, "connection.0.jsonl")
	if _, err := os.Stat(cur); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	c.Prune()
	if _, err := os.Stat(old); err == nil {
		t.Error("it moved on with nothing to justify it")
	}
	now = now.Add(5 * time.Hour)
	c.Prune()
	if _, err := os.Stat(old); err != nil {
		t.Errorf("past half the retention, it should have moved on: %v", err)
	}
	if fi, err := os.Stat(old); err == nil {
		// Its time on disk is when it was written, so the clock here runs ahead of that.
		_ = os.Chtimes(old, now, now)
		_ = fi
	}
	now = now.Add(11 * time.Hour)
	c.Prune()
	if _, err := os.Stat(old); err == nil {
		t.Error("past the retention, it's still on disk")
	}
	if r := c.Records(Filter{}); len(r) != 0 {
		t.Errorf("%d still in memory", len(r))
	}
}

// A log that can't be written says so, and counts what it lost.
func TestWriteFailureRaisesAnAlarm(t *testing.T) {
	now := time.Now()
	c := newTestLog(t, &now)
	if err := os.WriteFile(c.dir, []byte("in the way"), 0o600); err != nil {
		t.Fatal(err)
	}
	helperSent(c, now, 1, 2)
	alerts := c.Alerts()
	if len(alerts) != 1 || alerts[0].Kind != "connection-log-write-failed" {
		t.Fatalf("no alarm: %v", alerts)
	}
	if got := c.Stats()["write-failures"]; got != uint64(2) {
		t.Errorf("write-failures: %v", got)
	}
	// It clears once it works.
	if err := os.Remove(c.dir); err != nil {
		t.Fatal(err)
	}
	helperSent(c, now, 3)
	if len(c.Alerts()) != 0 {
		t.Errorf("still alarmed: %v", c.Alerts())
	}
}

func mustConfig(t *testing.T, rows map[string][]map[string]any) *schema.Config {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	n := 0
	ids := map[string]string{}
	for _, path := range []string{fwschema.ZonePath, fwschema.ManglePath, fwschema.NATPath, fwschema.RulePath, fwschema.PolicyPath} {
		for _, f := range rows[path] {
			n++
			o := reg.Object(path)
			id := schema.NewID()
			row := schema.NewRow(id, "")
			if o.Kind == schema.Ordered {
				row = schema.NewRow(id, string(rune('a'+n)))
			}
			for k, v := range f {
				if s, ok := v.(string); ok && (k == "from" || k == "to") && ids[s] != "" {
					v = ids[s]
				}
				if ss, ok := v.([]string); ok {
					as := make([]any, len(ss))
					for i, x := range ss {
						as[i] = x
					}
					v = as
				}
				val, err := o.Field(k).Type.Normalize(v)
				if err != nil {
					t.Fatalf("%s %s: %v", path, k, err)
				}
				row = row.With(k, val)
			}
			b.Put(path, row)
			if path == fwschema.ZonePath {
				ids[f["name"].(string)] = id
			}
		}
	}
	return b.Done()
}

// The simulator says what the compiled rows do, and says so when it can't know.
func TestSimulatorKeepsToTheCompiledOrder(t *testing.T) {
	src, dst := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1")
	zones := []map[string]any{{"name": "LAN", "interfaces": []string{"lan0"}, "management": []string{"ssh"}}, {"name": "WAN", "interfaces": []string{"wan0"}}}
	lk := Lookup{
		Route: func(_, _ netip.Addr, _ uint32, _ string) (string, netip.Addr, error) {
			return "wan0", netip.Addr{}, nil
		},
		Alias: func(string, netip.Addr) AliasAnswer { return AliasAnswer{} },
		Local: func(a netip.Addr) bool { return a == netip.MustParseAddr("192.0.2.254") },
	}
	eval := func(rows map[string][]map[string]any, p Packet) *Simulation {
		t.Helper()
		rows[fwschema.ZonePath] = zones
		sim, err := Evaluate(mustConfig(t, rows), p, lk)
		if err != nil {
			t.Fatal(err)
		}
		return sim
	}
	tcp := Packet{Src: src, Dst: dst, Proto: "tcp", SPort: 40000, DPort: 443, In: "lan0"}

	// Negated lists all have to hold.
	sim := eval(map[string][]map[string]any{fwschema.RulePath: {{"from": "LAN", "to": "WAN", "dst-port": []string{"!443", "!80"}, "name": "not-web"}}}, tcp)
	if sim.Rule == "not-web" {
		t.Errorf("!443,!80 matched 443: %+v", sim)
	}
	sim = eval(map[string][]map[string]any{fwschema.RulePath: {{"from": "LAN", "to": "WAN", "protocol": []string{"!tcp", "!udp"}, "name": "not-tcp"}}}, tcp)
	if sim.Rule == "not-tcp" {
		t.Errorf("!tcp,!udp matched tcp: %+v", sim)
	}
	// A number is the same protocol as its name.
	sim = eval(map[string][]map[string]any{fwschema.RulePath: {{"from": "LAN", "to": "WAN", "protocol": []string{"6"}, "name": "six"}}}, tcp)
	if sim.Rule != "six" {
		t.Errorf("protocol 6 didn't match tcp: %+v", sim)
	}
	// Management runs ahead of the rows.
	mgmt := Packet{Src: src, Dst: netip.MustParseAddr("192.0.2.254"), Proto: "tcp", SPort: 40000, DPort: 22, In: "lan0"}
	sim = eval(map[string][]map[string]any{fwschema.RulePath: {{"from": "LAN", "to": "self", "action": "drop", "name": "no"}}}, mgmt)
	if sim.Rule != "management" || sim.Verdict != "accepted" {
		t.Errorf("management after a drop: %+v", sim)
	}
	// What a described packet can't answer isn't claimed either way.
	sim = eval(map[string][]map[string]any{fwschema.RulePath: {
		{"from": "LAN", "to": "WAN", "dscp": 46, "action": "drop", "name": "by-dscp"},
		{"from": "LAN", "to": "WAN", "name": "rest"},
	}}, tcp)
	if sim.Rule != "rest" || len(sim.MayMatch) != 1 || !strings.Contains(sim.MayMatch[0], "dscp") {
		t.Errorf("a row on dscp: %+v", sim)
	}
	// A negated literal of the other family, the way it compiles.
	sim = eval(map[string][]map[string]any{fwschema.RulePath: {{"from": "LAN", "to": "WAN", "src-address": []string{"!2001:db8::1"}, "action": "drop", "name": "d"}}}, tcp)
	if sim.Rule != "d" {
		t.Errorf("a deny on another family's negation: %+v", sim)
	}
	sim = eval(map[string][]map[string]any{fwschema.RulePath: {{"from": "LAN", "to": "WAN", "src-address": []string{"!2001:db8::1"}, "name": "a"}}}, tcp)
	if sim.Rule == "a" {
		t.Errorf("an accept on another family's negation: %+v", sim)
	}
}
