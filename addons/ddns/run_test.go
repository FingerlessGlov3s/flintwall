package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/certs/dnsupdate/dnstest"
	"flintwall.org/flintwall/sdk/addon"
	sdkfake "flintwall.org/flintwall/sdk/addon/fake"
)

type dyn struct {
	mu     sync.Mutex
	reqs   []*http.Request
	answer string
}

func (d *dyn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reqs = append(d.reqs, r)
	io.WriteString(w, d.answer)
}

func kaddr(addr, iface string, flags ...string) map[string]any {
	r := map[string]any{"address": addr, "interface": iface, "present": true}
	for _, f := range flags {
		r[f] = true
	}
	return r
}

func box(t *testing.T, rows ...map[string]any) (*sdkfake.Server, *manager, *dyn, *httptest.Server) {
	f := sdkfake.New()
	f.Rows[recordPath] = rows
	f.Kernel[addrPath] = []map[string]any{kaddr("192.0.2.10/24", "wan0")}
	f.Kernel[addr6Path] = []map[string]any{kaddr("2001:db8:1::10/64", "wan0"), kaddr("fe80::1/64", "wan0")}
	f.Secrets[recordPath+"/R1/password"] = "pass"
	api := httptest.NewServer(f)
	t.Cleanup(api.Close)
	d := &dyn{answer: "good"}
	svc := httptest.NewServer(d)
	t.Cleanup(svc.Close)
	m := newManager(addon.NewHTTP(http.DefaultClient, api.URL), t.TempDir())
	m.client, m.noBind = svc.Client(), true
	m.setRole(haState("disabled"))
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(svc.URL, "http://"))
	portsAllowed[port] = true
	return f, m, d, svc
}

// haState is the system.ha.state event's state for a box in a role.
func haState(role string) map[string]json.RawMessage {
	return map[string]json.RawMessage{"box": json.RawMessage(`{"role":"` + role + `"}`)}
}

func dynRow(url string) map[string]any {
	return map[string]any{"id": "R1", "name": "home", "hostname": "home.example.net", "protocol": "dyndns2", "url": url + "/nic/update",
		"allow-plain-http": true, "username": "user", "password": map[string]any{"is-set": true, "ref": "s1"}, "myip": "separate",
		"ipv4-from": []any{"wan0"}, "ipv6-from": []any{"wan0"}, "verify": false}
}

// T-DDNS-1's logic through the addon API: the kernel's addresses read through the API, sent by
// dyndns2 with the password read as the addon's own secret, and the row's status; a temporary
// address appearing sends nothing, and the stable one changing does, once min-interval has passed.
func TestDynDNS2ThroughTheAPI(t *testing.T) {
	f, m, d, svc := box(t)
	f.Rows[recordPath] = []map[string]any{dynRow(svc.URL)}
	ctx := context.Background()
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	if err := m.pass(ctx, now); err != nil {
		t.Fatal(err)
	}
	if len(d.reqs) != 1 {
		t.Fatalf("%d requests", len(d.reqs))
	}
	q := d.reqs[0].URL.Query()
	if u, p, _ := d.reqs[0].BasicAuth(); q.Get("myip") != "192.0.2.10" || q.Get("myipv6") != "2001:db8:1::10" || u != "user" || p != "pass" {
		t.Fatalf("request %v", d.reqs[0].URL)
	}
	st := f.RowStatus[recordPath+"/R1"]
	if st["state"] != "ok" || !reflect.DeepEqual(st["ipv4"], []any{"192.0.2.10"}) || st["last-result"] != "good" {
		t.Fatalf("status %v", st)
	}
	f.Kernel[addr6Path] = append(f.Kernel[addr6Path], kaddr("2001:db8:1::beef/64", "wan0", "temporary"))
	m.pass(ctx, now.Add(5*time.Minute))
	if len(d.reqs) != 1 {
		t.Fatal("a temporary address sent an update")
	}
	f.Kernel[addrPath][0] = kaddr("192.0.2.11/24", "wan0")
	m.pass(ctx, now.Add(5*time.Minute+10*time.Second))
	if len(d.reqs) != 2 || d.reqs[1].URL.Query().Get("myip") != "192.0.2.11" {
		t.Fatalf("the stable address changing: %d requests", len(d.reqs))
	}
	// A restart keeps what was sent: nothing is sent again.
	m2 := newManager(m.c, m.dir)
	m2.client, m2.noBind = m.client, true
	m2.setRole(haState("active"))
	m2.pass(ctx, now.Add(10*time.Minute))
	if len(d.reqs) != 2 {
		t.Fatal("a restart sent again")
	}
	// The row goes: its state goes too.
	f.Rows[recordPath] = nil
	m2.pass(ctx, now.Add(11*time.Minute))
	if _, err := os.Stat(m.statePath("R1")); !os.IsNotExist(err) {
		t.Fatalf("state of a row that's gone: %v", err)
	}
}

// badauth stops the record, and update-now through the core's action call sends again.
func TestStopAndUpdateNow(t *testing.T) {
	f, m, d, svc := box(t)
	f.Rows[recordPath] = []map[string]any{dynRow(svc.URL)}
	d.answer = "badauth"
	ctx := context.Background()
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	m.pass(ctx, now)
	f.Kernel[addrPath][0] = kaddr("192.0.2.11/24", "wan0")
	m.pass(ctx, now.Add(time.Hour))
	if len(d.reqs) != 1 || f.RowStatus[recordPath+"/R1"]["state"] != "stopped" {
		t.Fatalf("%d requests, %v", len(d.reqs), f.RowStatus[recordPath+"/R1"])
	}
	d.answer = "good"
	if _, err := m.action(ctx, addon.ActionRequest{Path: recordPath, Action: "update-now", Selector: "home"}); err != nil {
		t.Fatal(err)
	}
	m.pass(ctx, now.Add(time.Hour+time.Second))
	if len(d.reqs) != 2 || f.RowStatus[recordPath+"/R1"]["state"] != "ok" {
		t.Fatalf("update-now: %d requests, %v", len(d.reqs), f.RowStatus[recordPath+"/R1"])
	}
	if _, err := m.action(ctx, addon.ActionRequest{Path: recordPath, Action: "update-now", Selector: "nothing"}); err == nil {
		t.Fatal("update-now on no record")
	}
}

// RFC 2136 through the API to a test server, on both families: the TSIG key read as a secret,
// the pool and alias sources read through the API, and the authoritative answer in status.
func TestRFC2136ThroughTheAPI(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			srv, err := dnstest.Start(network, "example.net", "ddns-key", key)
			if err != nil {
				t.Skip(err)
			}
			defer srv.Close()
			f, m, _, _ := box(t)
			m.dnsPort = srv.Addr().Port()
			f.Rows[recordPath] = []map[string]any{{"id": "R2", "name": "nas", "hostname": "nas.example.net", "protocol": "rfc2136",
				"server": srv.Addr().Addr().String(), "zone": "example.net", "tsig-key-name": "ddns-key", "tsig-algorithm": "hmac-sha384",
				"tsig-secret": map[string]any{"is-set": true, "ref": "s2"}, "ttl": 120, "ipv4-from": []any{"203.0.113.5"},
				"ipv6-from": []any{"lan0@pd", "alias:nas"}}}
			f.Secrets[recordPath+"/R2/tsig-secret"] = base64.StdEncoding.EncodeToString(key)
			f.Kernel[addr6Path] = append(f.Kernel[addr6Path], kaddr("2001:db8:9:1::1/64", "lan0"), kaddr("2001:db8:1::1/64", "lan0"))
			f.StatusOf[poolPath+"/pd"] = map[string]any{"actual-prefix": "2001:db8:9::/48"}
			f.Rows[aliasPath] = []map[string]any{{"id": "A1", "name": "nas", "type": "dynamic-ipv6-host", "interface": "lan0"}}
			f.StatusOf[aliasPath+"/nas"] = map[string]any{"current-prefixes": []any{"2001:db8:9:1::/64"}}
			f.Rows[aliasEntryPath] = []map[string]any{{"alias": "nas", "address": "::10"}, {"alias": "other", "address": "::11"}}
			if err := m.pass(context.Background(), time.Now()); err != nil {
				t.Fatal(err)
			}
			want := []string{"2001:db8:9:1::1", "2001:db8:9:1::10", "203.0.113.5"}
			if got := srv.Addrs("nas.example.net"); !reflect.DeepEqual(got, want) {
				t.Fatalf("zone %v, status %v", got, f.RowStatus[recordPath+"/R2"])
			}
			if srv.TTL("nas.example.net", 28) != 120 {
				t.Fatal("ttl")
			}
			st := f.RowStatus[recordPath+"/R2"]
			if st["state"] != "ok" || st["dns-match"] != "yes" || len(st["dns-answer"].([]any)) != 3 {
				t.Fatalf("status %v", st)
			}
		})
	}
}

// A record the addon can't use is refused at commit, with a usable one as the control, and shows
// as an error if it's there anyway; a disabled one sends nothing and says so.
func TestValidateAndErrors(t *testing.T) {
	f, m, d, svc := box(t)
	good := dynRow(svc.URL)
	mutate := func(k string, v any) map[string]any {
		r := map[string]any{}
		for a, b := range good {
			r[a] = b
		}
		if v == nil {
			delete(r, k)
		} else {
			r[k] = v
		}
		return r
	}
	ok := m.validate(context.Background(), addon.ValidateRequest{Changes: []addon.RowChange{{Path: recordPath, ID: "R1", Op: "add", Row: good}}})
	if len(ok) != 0 {
		t.Fatalf("the good row: %v", ok)
	}
	for name, row := range map[string]map[string]any{
		"no hostname":                    mutate("hostname", nil),
		"a bad hostname":                 mutate("hostname", "not a name"),
		"no sources":                     func() map[string]any { r := mutate("ipv4-from", nil); delete(r, "ipv6-from"); return r }(),
		"an IPv6 source in v4":           mutate("ipv4-from", []any{"wan0@pd"}),
		"plain http":                     mutate("allow-plain-http", false),
		"remove with dyndns2":            mutate("on-loss", "remove"),
		"web with no url":                mutate("ipv4-from", []any{"web:wan0"}),
		"a template in dyndns":           mutate("url", "https://ddns.example.net/{hostname}"),
		"a port the sandbox can't reach": mutate("url", "https://ddns.example.net:8443/nic/update"),
		"rfc2136 with no key": {"id": "R1", "name": "x", "hostname": "x.example.net", "protocol": "rfc2136", "server": "192.0.2.53",
			"zone": "example.net", "ipv4-from": []any{"wan0"}},
		"rfc2136 outside its zone": {"id": "R1", "name": "x", "hostname": "x.example.org", "protocol": "rfc2136", "server": "192.0.2.53",
			"zone": "example.net", "tsig-key-name": "k", "tsig-secret": map[string]any{"set": true}, "ipv4-from": []any{"wan0"}},
		"an unknown placeholder": {"id": "R1", "name": "x", "hostname": "x.example.net", "protocol": "http", "url": "https://api.example.net/{token}",
			"ipv4-from": []any{"wan0"}},
		"a bad header": {"id": "R1", "name": "x", "hostname": "x.example.net", "protocol": "http", "url": "https://api.example.net/",
			"headers": []any{"no colon"}, "ipv4-from": []any{"wan0"}},
	} {
		if p := m.validate(context.Background(), addon.ValidateRequest{Changes: []addon.RowChange{{Path: recordPath, ID: "R1", Op: "add", Row: row}}}); len(p) != 1 {
			t.Errorf("%s: %v", name, p)
		}
	}
	f.Rows[recordPath] = []map[string]any{mutate("hostname", "bad name")}
	m.pass(context.Background(), time.Now())
	if st := f.RowStatus[recordPath+"/R1"]; st["state"] != "error" || !strings.Contains(st["message"].(string), "hostname") {
		t.Fatalf("status %v", st)
	}
	f.Rows[recordPath] = []map[string]any{mutate("disabled", true)}
	m.pass(context.Background(), time.Now())
	if st := f.RowStatus[recordPath+"/R1"]; st["state"] != "disabled" || len(d.reqs) != 0 {
		t.Fatalf("disabled: %v, %d requests", st, len(d.reqs))
	}
}

// web: through the adapter: the check URL asked over each family, and its answer sent.
func TestWebThroughTheAPI(t *testing.T) {
	f, m, d, svc := box(t)
	row := dynRow(svc.URL)
	row["ipv4-from"], row["ipv6-from"], row["check-url"] = []any{"web:wan0"}, nil, "https://check.example.net/"
	f.Rows[recordPath] = []map[string]any{row}
	f.Kernel[addrPath] = []map[string]any{kaddr("10.0.0.2/24", "wan0")}
	var asked []string
	m.web = func(_ context.Context, url string, _ netip.Addr, v6 bool) (netip.Addr, error) {
		asked = append(asked, url)
		return netip.MustParseAddr("198.51.100.7"), nil
	}
	m.pass(context.Background(), time.Now())
	if len(asked) != 1 || asked[0] != "https://check.example.net/" || len(d.reqs) != 1 || d.reqs[0].URL.Query().Get("myip") != "198.51.100.7" {
		t.Fatalf("asked %v, %d requests", asked, len(d.reqs))
	}
}

// A plain HTTP check-url is refused unless allow-plain-http is set, as what it answers is published
// Control: with it set, the URL is asked.
func TestWebCheckURLPlainHTTP(t *testing.T) {
	for _, allow := range []bool{false, true} {
		f, m, _, svc := box(t)
		row := dynRow(svc.URL)
		row["ipv4-from"], row["ipv6-from"], row["check-url"] = []any{"web:wan0"}, nil, "http://check.example.net/"
		row["allow-plain-http"] = allow
		f.Rows[recordPath] = []map[string]any{row}
		f.Kernel[addrPath] = []map[string]any{kaddr("10.0.0.2/24", "wan0")}
		asked := 0
		m.web = func(context.Context, string, netip.Addr, bool) (netip.Addr, error) {
			asked++
			return netip.MustParseAddr("198.51.100.7"), nil
		}
		m.pass(context.Background(), time.Now())
		st := f.RowStatus[recordPath+"/R1"]
		if allow && asked != 1 || !allow && (asked != 0 || st["state"] != "error" || !strings.Contains(fmt.Sprint(st["message"]), "plain HTTP")) {
			t.Errorf("allow-plain-http=%v: asked %d, status %v", allow, asked, st)
		}
	}
}

// A box that is not the active one of its pair sends nothing, whatever changes, says so in the status and
// refuses update-now; one whose role is not yet known is quiet too (the control: the same record on a box
// with no pair, or the active one, sends). On becoming active it sends its addresses once, though they are
// what it sent last, as the other box may have changed the name since; going back to standby stops it
// again.
func TestDDNSSendsOnlyWhileActive(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		name := map[bool]string{false: "ipv4", true: "ipv6"}[v6]
		t.Run(name, func(t *testing.T) {
			f, m, d, svc := box(t)
			m.publish, m.role, m.heard = false, "", false // as the addon starts: the role is not heard yet
			row := dynRow(svc.URL)
			if v6 {
				row["ipv4-from"] = []any{}
				delete(row, "myip")
			} else {
				row["ipv6-from"] = []any{}
			}
			f.Rows[recordPath] = []map[string]any{row}
			ctx := context.Background()
			now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
			sent := func() int { d.mu.Lock(); defer d.mu.Unlock(); return len(d.reqs) }
			status := func() map[string]any { return f.RowStatus[recordPath+"/R1"] }
			want := "192.0.2.10"
			if v6 {
				want = "2001:db8:1::10"
			}

			m.pass(ctx, now)
			if sent() != 0 || status()["state"] != "standby" || !strings.Contains(fmt.Sprint(status()["message"]), "not known") {
				t.Fatalf("role unknown: %d sent, %v", sent(), status())
			}
			for _, role := range []string{"standby", "fault", "mixed"} {
				m.mu.Lock()
				m.setRole(haState(role))
				m.mu.Unlock()
				f.Kernel[addrPath][0] = kaddr("192.0.2.12/24", "wan0")
				m.pass(ctx, now.Add(time.Hour))
				if sent() != 0 || status()["state"] != "standby" {
					t.Fatalf("role %s: %d sent, %v", role, sent(), status())
				}
				if _, err := m.action(ctx, addon.ActionRequest{Path: recordPath, Action: "update-now", Selector: "home"}); err == nil {
					t.Fatalf("role %s: update-now was taken", role)
				}
			}
			f.Kernel[addrPath][0] = kaddr("192.0.2.10/24", "wan0")

			// Active: it sends.
			m.mu.Lock()
			m.setRole(haState("active"))
			m.mu.Unlock()
			m.pass(ctx, now.Add(2*time.Hour))
			if sent() != 1 || status()["state"] != "ok" {
				t.Fatalf("active: %d sent, %v", sent(), status())
			}
			q := d.reqs[0].URL.Query()
			if got := q.Get("myip"); !v6 && got != want {
				t.Fatalf("IPv4 sent %q", got)
			} else if v6 && q.Get("myip") != want {
				t.Fatalf("IPv6 sent %q", q.Get("myip"))
			}
			m.pass(ctx, now.Add(3*time.Hour))
			if sent() != 1 {
				t.Fatal("a second pass sent again")
			}

			// Standby and back: the same addresses are sent again once, as the name may have moved.
			m.mu.Lock()
			m.setRole(haState("standby"))
			m.mu.Unlock()
			m.pass(ctx, now.Add(4*time.Hour))
			if sent() != 1 || status()["state"] != "standby" {
				t.Fatalf("standby again: %d sent, %v", sent(), status())
			}
			m.mu.Lock()
			m.setRole(haState("active"))
			m.mu.Unlock()
			m.pass(ctx, now.Add(5*time.Hour))
			m.pass(ctx, now.Add(6*time.Hour))
			if sent() != 2 || status()["state"] != "ok" {
				t.Fatalf("taken over: %d sent, %v", sent(), status())
			}
		})
	}
}

// A restart sends nothing that has not changed, whichever of the pass and the role event comes
// first (the old code sent when the pass came first and not when the role did). The control is a box that
// was a standby when it stopped: it sends once after the restart, as the other box may have changed the
// name. Both families.
func TestARestartSendsNothingAnyOrder(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		for _, roleFirst := range []bool{false, true} {
			for _, wasStandby := range []bool{false, true} {
				name := fmt.Sprintf("v6=%v roleFirst=%v wasStandby=%v", v6, roleFirst, wasStandby)
				t.Run(name, func(t *testing.T) {
					f, m, d, svc := box(t)
					row := dynRow(svc.URL)
					if v6 {
						row["ipv4-from"] = []any{}
					} else {
						row["ipv6-from"] = []any{}
						delete(row, "myip")
					}
					f.Rows[recordPath] = []map[string]any{row}
					ctx := context.Background()
					now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
					m.pass(ctx, now)
					if len(d.reqs) != 1 {
						t.Fatalf("setup: %d requests", len(d.reqs))
					}
					if wasStandby {
						m.mu.Lock()
						m.setRole(haState("standby"))
						m.mu.Unlock()
						m.pass(ctx, now.Add(time.Minute))
						if len(d.reqs) != 1 {
							t.Fatalf("the standby sent: %d", len(d.reqs))
						}
					}
					m2 := newManager(m.c, m.dir)
					m2.client, m2.noBind = m.client, true
					m2.mu.Lock()
					if roleFirst {
						m2.setRole(haState("active"))
					}
					m2.mu.Unlock()
					m2.pass(ctx, now.Add(10*time.Minute))
					if !roleFirst {
						m2.mu.Lock()
						m2.setRole(haState("active"))
						m2.mu.Unlock()
						m2.pass(ctx, now.Add(11*time.Minute))
					}
					m2.pass(ctx, now.Add(12*time.Minute))
					want := 1
					if wasStandby {
						want = 2
					}
					if len(d.reqs) != want {
						t.Fatalf("%d requests after the restart, want %d", len(d.reqs), want)
					}
				})
			}
		}
	}
}

// The box's IPv6 addresses are only in /ipv6/address since the tables were split, and an IPv4 one only in
// /ip/address: both are read. Were the IPv6 table missed, the AAAA source would have no address and the status
// would not carry it; the IPv4 half is the control.
func TestAddressesComeFromBothTables(t *testing.T) {
	f, m, _, _ := box(t)
	ctx := context.Background()
	b := &recordBox{m: m}
	got, err := b.Addresses(ctx, "wan0")
	if err != nil {
		t.Fatal(err)
	}
	var v4, v6 int
	for _, a := range got {
		if a.Prefix.Addr().Is4() {
			v4++
		} else if a.Prefix.Addr() == netip.MustParseAddr("2001:db8:1::10") {
			v6++
		}
	}
	if v4 != 1 || v6 != 1 {
		t.Fatalf("addresses of wan0: %+v (f.Kernel %v)", got, f.Kernel)
	}
}
