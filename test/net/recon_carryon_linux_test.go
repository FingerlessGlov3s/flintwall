//go:build linux

package nettest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// feedZoneFile is the one zone file the list "ads" wrote. Files are named by the row's id, not its name, so the
// test finds it by what is there: the only .rpz file in the directory (the control: a second file fails it).
func feedZoneFile(t *testing.T, dir string) string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(dir, "blocklist", "*.rpz"))
	if len(m) != 1 {
		t.Fatalf("want one blocklist zone file, found %v", m)
	}
	return m[0]
}

// T-APPLY-7 (A-1358): a reconcile pass carries on past a subsystem whose apply fails. unbound refuses
// a blocklist zone it can't parse, on every pass, and a static route of each family, removed by hand,
// still comes back in the same passes: routes is after dns in the apply order and doesn't follow it.
// The reconcile alarm names the refusal, unbound still answers from what it last took (the block in
// force on both families), and the box made no commit. The control is the same zone written whole
// again: the next pass reloads unbound and the alarm goes. IPv4 and IPv6, for the routes and the
// answers alike.
func TestReconcileCarriesOnPastARefusedBlocklistZone(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, blocklistUpstream, "")
	feeds := addHost(t, l.b, "fd0", 3)
	x := l.b.Begin()
	feeds.addrRows(x)
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	// The routes go by way of the LAN host, a connected next hop on each family.
	x.Add("/ip/route", obj{"dst-address": "198.51.100.0/24", "gateway": []string{l.lan.addr4}})
	x.Add("/ipv6/route", obj{"dst-address": "2001:db8:77::/48", "gateway": []string{l.lan.addr6}})
	x.apply()
	f4 := startFeed(t, feeds.ns, joinPort(feeds.addr4, 8000))
	f4.setFile(t, "hosts.txt", "0.0.0.0 ads.example.net\n")
	x = l.b.Begin()
	x.Add("/ip/dns/blocklist", obj{"name": "ads", "url": "http://" + feeds.addr4 + ":8000/hosts.txt", "allow-http": true, "format": "hosts"})
	x.apply()
	eventually(t, 30*time.Second, "the feed fetched and loaded by unbound", func() bool {
		st := l.b.Status("/ip/dns/blocklist", "ads")
		return st["state"] == "ok" && st["loaded-serial"] != nil && !strings.Contains(asString(st["loaded-serial"]), "hasn't read")
	})
	blocked := func(step string) {
		t.Helper()
		l.control(t, "flush_zone", ".")
		for _, f := range fams {
			if a := dig(t, l.lan.ns, l.lan.gw(f), "ads.example.net", "A"); a.status != "NXDOMAIN" {
				t.Errorf("%s: the blocked name over %s: %s %v, want NXDOMAIN", step, f.name, a.status, a.records)
			}
			// The control: a name in no list answers from the upstream.
			if a := dig(t, l.lan.ns, l.lan.gw(f), "clean.example.net", "A"); !a.has("192.0.2.96") {
				t.Errorf("%s: clean.example.net over %s: %s %v", step, f.name, a.status, a.records)
			}
		}
	}
	defer func() {
		if t.Failed() {
			z, _ := os.ReadFile(feedZoneFile(t, l.dir))
			t.Logf("status %v; zone %q; auth zones %s", l.b.Status("/ip/dns/blocklist", "ads"), z, l.control(t, "list_auth_zones"))
		}
	}()
	// unbound takes the zone a moment after the status says it's loaded, so the first look waits.
	eventually(t, 20*time.Second, "the block in force on both families", func() bool {
		l.control(t, "flush_zone", ".")
		for _, f := range fams {
			if dig(t, l.lan.ns, l.lan.gw(f), "ads.example.net", "A").status != "NXDOMAIN" {
				return false
			}
		}
		return true
	})
	blocked("loaded")
	routed := func() bool {
		return strings.Contains(l.b.NS.IP("route", "show", "198.51.100.0/24"), "via "+l.lan.addr4) &&
			strings.Contains(l.b.NS.IP("-6", "route", "show", "2001:db8:77::/48"), "via "+l.lan.addr6)
	}
	if !routed() {
		t.Fatalf("the routes aren't in the kernel:\n%s\n%s", l.b.NS.IP("route"), l.b.NS.IP("-6", "route"))
	}
	revs := l.b.revisions()

	// The zone unbound will refuse: the box doesn't write it again while its stamp is the same.
	zone := feedZoneFile(t, l.dir)
	good, err := os.ReadFile(zone)
	if err != nil {
		t.Fatalf("the zone file isn't where it was looked for: %v", err)
	}
	if err := os.WriteFile(zone, []byte("$TTL 60\n@ SOA ns. h. 1 1 1 1 1\nthis is ( not a zone\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// What unbound took, as the box recorded it, made to differ from the config, so every pass reloads.
	rec := filepath.Join(l.dir, "applied.json")
	var applied map[string]any
	b, err := os.ReadFile(rec)
	if err != nil || json.Unmarshal(b, &applied) != nil {
		t.Fatalf("the record of what unbound took: %v %s", err, b)
	}
	applied["config"] = asString(applied["config"]) + "\n# changed by hand\n"
	b, _ = json.Marshal(applied)
	if err := os.WriteFile(rec, b, 0o600); err != nil {
		t.Fatal(err)
	}
	refused := func() (string, bool) {
		d, ok := alarmsOf(l.b, "reconcile")["reconcile"]
		return d, ok && strings.Contains(d, "dns") && strings.Contains(d, "fast_reload")
	}
	// A pass that fails in part answers with what failed, beside what it did.
	repair := func() (failed string, out obj) {
		out = l.b.Action("/rest/system/drift/action/repair", obj{})
		list, _ := out["failed"].([]any)
		for _, f := range list {
			failed += asString(f) + "; "
		}
		return failed, out
	}
	if failed, out := repair(); !strings.Contains(failed, "apply dns: fast_reload") {
		t.Fatalf("unbound took a zone it should refuse: %v", out)
	}
	if d, ok := refused(); !ok {
		t.Fatalf("the reconcile alarm doesn't name the refusal: %q", d)
	}

	// The routes, removed by hand, come back while unbound still refuses: each pass carries on.
	l.b.NS.IP("route", "del", "198.51.100.0/24")
	l.b.NS.IP("-6", "route", "del", "2001:db8:77::/48")
	if routed() {
		t.Fatal("the routes weren't removed")
	}
	failed, out := repair()
	if !strings.Contains(failed, "apply dns: fast_reload") {
		t.Fatalf("the pass passed with unbound refusing: %v", out)
	}
	if strings.Contains(failed, "routes") {
		t.Errorf("the answer says the routes failed: %v", out)
	}
	if !routed() {
		t.Errorf("a route of either family didn't come back in the pass unbound refused:\n%s\n%s\n%v", l.b.NS.IP("route"), l.b.NS.IP("-6", "route"), out)
	}
	d, ok := refused()
	t.Logf("the pass's answer: %v", out)
	t.Logf("the alarm: %s", d)
	if !ok {
		t.Errorf("the alarm went, or doesn't name the refusal: %q", d)
	}
	if strings.Contains(d, "routes") {
		t.Errorf("the alarm names the routes, which applied: %q", d)
	}
	// unbound still runs on what it last took, so the block is still in force.
	blocked("refused")
	if got := l.b.revisions(); got != revs {
		t.Errorf("the repair made commits: %d to %d", revs, got)
	}

	// The control: the zone whole again. The pass reloads unbound, and the alarm goes.
	if err := os.WriteFile(zone, good, 0o644); err != nil {
		t.Fatal(err)
	}
	if failed, out := repair(); failed != "" || out["skipped"] != nil {
		t.Fatalf("the pass failed with the zone whole: %v", out)
	}
	if d, ok := alarmsOf(l.b, "reconcile")["reconcile"]; ok {
		t.Errorf("the alarm stayed with the zone whole: %q", d)
	}
	blocked("whole again")
	if !routed() {
		t.Error("the routes went")
	}
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}
