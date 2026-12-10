package web_test

// The README's screenshots of the web interface (assets/readme/desktop.png and desktop-dark.png).
//
// Regenerate them from a checkout with Node and Edge installed (ui/README.md), at 1920 by 1080:
//
//	FLINTWALL_UI_SHOT=assets/readme go test ./internal/web -run TestUIScreenshot -count=1 -v
//
// The test starts the browser tour's box (a real core and web process) with a small configuration of its own
// instead of the tour's rows, on the tour's stand-ins for the firewall's counters and the interfaces' rates, then
// ui/e2e/readme-shot.mjs logs in, opens and arranges the windows and takes the pictures. Everything shown is made
// up, with addresses from the documentation ranges. Without the variable the test is skipped.

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/testbox"
)

// shotInterfaces and shotRuleStatus, when set, replace the tour's interface rows and rule counters (the README's
// screenshot sets them; the tour never does).
var (
	shotMode       bool
	shotInterfaces func(s *specialStandIn, now time.Time) []map[string]any
	shotRuleStatus func(row schema.EffRow) map[string]any
)

// shotRule is a rule of the screenshot's box with the counters its stand-in reports.
type shotRule struct {
	name, from, to string
	proto, ports   []any
	dst            []any
	action         string
	pkts, bytes    uint64
}

var shotRules = []shotRule{
	{"dns-out", "TRUST", "INTERNET", []any{"udp", "tcp"}, []any{"53"}, nil, "accept", 482113, 61250000},
	{"web-out", "TRUST", "INTERNET", []any{"tcp"}, []any{"80", "443"}, nil, "accept", 9120744, 11870000000},
	{"ntp-out", "TRUST", "INTERNET", []any{"udp"}, []any{"123"}, nil, "accept", 3306, 251000},
	{"ssh-block", "TRUST", "INTERNET", []any{"tcp"}, []any{"22"}, nil, "drop", 57, 3420},
	{"admin-ssh", "TRUST", "DMZ", []any{"tcp"}, []any{"22"}, []any{"203.0.113.0/26", "2001:db8:53::/64"}, "accept", 1840, 922000},
	{"admin-web", "TRUST", "DMZ", []any{"tcp"}, []any{"8443"}, nil, "accept", 12061, 78400000},
	{"guest-web", "GUEST", "INTERNET", []any{"tcp"}, []any{"80", "443"}, nil, "accept", 1604220, 2210000000},
	{"guest-dns", "GUEST", "INTERNET", []any{"udp"}, []any{"53"}, nil, "accept", 88412, 9100000},
	{"guest-no-lan", "GUEST", "TRUST", nil, nil, nil, "drop", 5301, 318000},
	{"web-in", "INTERNET", "DMZ", []any{"tcp"}, []any{"80", "443"}, []any{"198.51.100.10", "2001:db8:53::10"}, "accept", 731502, 912000000},
	{"mail-in", "INTERNET", "DMZ", []any{"tcp"}, []any{"25", "587"}, []any{"198.51.100.11", "2001:db8:53::11"}, "accept", 20871, 41300000},
	{"dmz-updates", "DMZ", "INTERNET", []any{"tcp"}, []any{"443"}, nil, "accept", 41207, 530000000},
}

func shotSeed(b *testbox.Box, root commit.Actor, c string) {
	for _, e := range []testbox.F{{"default-name": "ether1", "comment": "WAN"}, {"default-name": "ether2", "comment": "LAN trunk"}, {"default-name": "ether3", "comment": "Servers"}} {
		b.Add(root, c, iface.Ethernet.Path, e)
	}
	for _, v := range []struct {
		name string
		id   int
	}{{"vlan10", 10}, {"vlan20", 20}, {"vlan30", 30}} {
		b.Add(root, c, iface.VLAN.Path, testbox.F{"name": v.name, "vlan-id": v.id, "parent": "ether2"})
	}
	b.Add(root, c, iface.WireGuard.Path, testbox.F{"name": "wg0"})
	zid := map[string]string{}
	for _, z := range []testbox.F{
		{"name": "TRUST", "color": "green", "interfaces": []any{"vlan10"}},
		{"name": "GUEST", "color": "blue", "interfaces": []any{"vlan20"}},
		{"name": "DMZ", "color": "orange", "interfaces": []any{"vlan30", "ether3"}},
		{"name": "INTERNET", "color": "red", "role": "wan", "interfaces": []any{"ether1"}},
	} {
		zid[z["name"].(string)] = b.Add(root, c, firewall.ZonePath, z)
	}
	for _, p := range [][2]string{{"TRUST", "INTERNET"}, {"TRUST", "DMZ"}, {"GUEST", "INTERNET"}, {"GUEST", "TRUST"}, {"INTERNET", "DMZ"}, {"DMZ", "INTERNET"}} {
		b.Add(root, c, firewall.PolicyPath, testbox.F{"from": zid[p[0]], "to": zid[p[1]], "default-action": "drop"})
	}
	for _, r := range shotRules {
		f := testbox.F{"name": r.name, "from": zid[r.from], "to": zid[r.to], "action": r.action}
		if r.proto != nil {
			f["protocol"], f["dst-port"] = r.proto, r.ports
		}
		if r.dst != nil {
			f["dst-address"] = r.dst
		}
		b.Add(root, c, firewall.RulePath, f)
	}
}

func TestUIScreenshot(t *testing.T) {
	out := os.Getenv("FLINTWALL_UI_SHOT")
	if out == "" {
		t.Skip("the README screenshots are made with FLINTWALL_UI_SHOT=<output dir>, and need Node and Edge: see the top of this file")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("FLINTWALL_UI_SHOT is set but there is no node on PATH")
	}
	repo, _ := filepath.Abs(filepath.Join("..", ".."))
	if !filepath.IsAbs(out) {
		out = filepath.Join(repo, out) // relative to the repository's root, not to this package
	}
	counts := map[string][2]uint64{}
	for _, r := range shotRules {
		counts[r.name] = [2]uint64{r.pkts, r.bytes}
	}
	tourRuleCounts = counts
	tourDefaultHits = map[string]uint64{"TRUST>INTERNET": 214, "GUEST>TRUST": 9, "INTERNET>DMZ": 15872, "GUEST>INTERNET": 31}
	shotRuleStatus = func(row schema.EffRow) map[string]any {
		names := zoneNamesOf(row.Effective().Config)
		v := tourRuleCounts[row.Get("name").Str()]
		return map[string]any{"stateless": false, "packets": v[0], "bytes": v[1], "pairs": []string{nameOf(names, row.Get("from").Str()) + ">" + nameOf(names, row.Get("to").Str())},
			"last-hit": time.Now().Add(-90 * time.Second).UTC().Format(time.RFC3339), "last-hit-within": 5, "last-hit-since": tourStart.UTC().Format(time.RFC3339)}
	}
	shotInterfaces, shotMode = shotInterfaceRows, true
	tourUnzoned, tourBoxName = []string{}, "fw1"
	t.Cleanup(func() {
		shotInterfaces, shotRuleStatus, shotMode = nil, nil, false
		tourUnzoned, tourBoxName = []string{"ether9"}, "fw-tour"
	})
	tb := startTourBoxFor(t, shotSeed)
	cfg := map[string]any{"url": tb.urls["IPv4"], "password": tb.pw, "out": out}
	cfgFile := filepath.Join(t.TempDir(), "shot.json")
	data, _ := json.Marshal(cfg)
	os.WriteFile(cfgFile, data, 0o600)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, filepath.Join(repo, "ui", "e2e", "readme-shot.mjs"), cfgFile)
	cmd.Dir = filepath.Join(repo, "ui")
	got, err := cmd.CombinedOutput()
	t.Logf("screenshot output:\n%s", got)
	if err != nil || !strings.Contains(string(got), "SHOTS DONE") {
		t.Fatalf("the screenshot script failed: %v", err)
	}
}

// shotInterfaceRows are the interfaces window's rows: the WAN port, the trunk with its three VLANs, the servers' port,
// a tunnel and the loopback, with rates that move.
func shotInterfaceRows(s *specialStandIn, now time.Time) []map[string]any {
	row := func(name, typ, owner string, base float64, mtu int) map[string]any {
		r := map[string]any{"owner": owner, "name": name, "type": typ, "running": "yes", "disabled": "no", "flags": "R", "mtu": mtu, "rx-byte": uint64(base) * 90000, "tx-byte": uint64(base) * 21000,
			"rx-rate": s.rate(base, now), "tx-rate": s.rate(base/4, now)}
		if typ == "ethernet" {
			r["default-name"] = name
		}
		return r
	}
	return []map[string]any{
		row("ether1", "ethernet", "static", 40e6, 1500), row("ether2", "ethernet", "static", 26e6, 1500), row("ether3", "ethernet", "static", 9e6, 1500),
		row("vlan10", "vlan", "static", 14e6, 1500), row("vlan20", "vlan", "static", 7e6, 1500), row("vlan30", "vlan", "static", 5e6, 1500),
		row("wg0", "wireguard", "static", 1.5e6, 1420),
	}
}
