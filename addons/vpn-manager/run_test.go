package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/addons/vpn-manager/engine"
	"flintwall.org/flintwall/addons/vpn-manager/provider"
	"flintwall.org/flintwall/addons/vpn-manager/provider/fake"
	"flintwall.org/flintwall/sdk/addon"
	sdkfake "flintwall.org/flintwall/sdk/addon/fake"
)

func box(t *testing.T) (*sdkfake.Server, *addon.Client) {
	f := sdkfake.New()
	f.Rows[root] = []map[string]any{}
	f.Rows[tunnelPath] = []map[string]any{{"id": "T1", "name": "t0", "interface": "WG1", "region": "north", "port-forward": true,
		"port-service": "SV1", "handshake-timeout": "3m10s", "resolver-view": "V1", "notify-url": "https://hooks.example.net/port"}}
	f.Rows[wgPath] = []map[string]any{{"id": "WG1", "name": "vpn0"}}
	f.StatusOf[wgPath+"/WG1"] = map[string]any{"public-key": "client-pub"}
	f.PublishAt[peerPath] = "interface=WG1"
	f.PublishAt[addrPath] = "interface=vpn0"
	f.PublishAt[addr6Path] = "interface=vpn0"
	f.PublishAt[viewSrvPath] = "view=V1"
	f.PortsGranted = []string{"SV1"}
	f.Claims[wgPath+"/WG1"] = []string{"private-key"}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, addon.NewHTTP(http.DefaultClient, srv.URL)
}

func count(f *sdkfake.Server, path string) []map[string]any {
	var out []map[string]any
	for k, v := range f.Published {
		if strings.HasPrefix(k, path+"/") && !strings.Contains(strings.TrimPrefix(k, path+"/"), "/") {
			out = append(out, v)
		}
	}
	return out
}

// Through the addon API: the peer, the tunnel's addresses by its name, and the forwarded port as the
// granted service's ports, each as its grant allows, and the row's status. A restart
// with a fresh handshake keeps it all, and a row that goes takes its saved state with it.
func TestTunnelThroughTheAPI(t *testing.T) {
	f, c := box(t)
	dir := t.TempDir()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	newManager := func() *manager {
		m := &manager{c: c, dir: dir, tunnels: map[string]*tunnel{}, keys: wgKeys, poke: make(chan struct{}, 1),
			Provider: func(map[string]any) provider.Provider { return fake.New(func() time.Time { return now }) }}
		m.setRole(haState("disabled"))
		return m
	}
	ctx := context.Background()
	if err := newManager().pass(ctx, now); err != nil {
		t.Fatal(err)
	}
	peers := count(f, peerPath)
	if len(peers) != 1 || peers[0]["public-key"] != "server-key-s2" || peers[0]["endpoint-address"] != "203.0.113.2" {
		t.Fatalf("peers: %v", peers)
	}
	// Each address is in its family's table: the provider's IPv4 address in /ip/address, its IPv6 in /ipv6/address.
	a4, a6 := count(f, addrPath), count(f, addr6Path)
	if len(a4) != 1 || a4[0]["interface"] != "vpn0" || !strings.HasPrefix(a4[0]["address"].(string), "198.51.100.") {
		t.Fatalf("IPv4 addresses: %v", a4)
	}
	if len(a6) != 1 || a6[0]["interface"] != "vpn0" || !strings.HasPrefix(a6[0]["address"].(string), "2001:db8:") {
		t.Fatalf("IPv6 addresses: %v", a6)
	}
	// The new port went to notify-url, by the row and field, never the URL (A-717).
	if len(f.Notified) != 1 || f.Notified[0]["row"] != "T1" || f.Notified[0]["field"] != "notify-url" || f.Notified[0]["data"].(map[string]any)["port"] != "40000" {
		t.Fatalf("notified: %v", f.Notified)
	}
	// The provider's resolvers, in the granted view (A-331).
	if rs := count(f, viewSrvPath); len(rs) == 0 || rs[0]["view"] != "V1" || !strings.HasPrefix(rs[0]["description"].(string), "vpn-manager") {
		t.Fatalf("view servers: %v", rs)
	}
	// The forwarded port is the granted service's ports, the provider's port alone, mapped by no
	// one but the operator's own rules (A-710).
	if got := f.Ports["SV1"]; len(got) != 1 || got[0] != "40000" {
		t.Fatalf("the service's ports: %v", f.Ports)
	}
	if len(f.Published) != len(count(f, peerPath))+len(count(f, addrPath))+len(count(f, addr6Path))+len(count(f, viewSrvPath)) {
		t.Fatalf("published something besides the peer, addresses and resolvers: %v", f.Published)
	}
	st := f.RowStatus[tunnelPath+"/T1"]
	if st["state"] != "connected" || st["server"] != "north-2" || st["port"] != float64(40000) || st["provider-mtu"] != float64(1400) {
		t.Fatalf("row status: %v", st)
	}
	if _, err := os.Stat(dir + "/tunnel-T1.json"); err != nil {
		t.Fatal(err)
	}
	// A restart: a fresh handshake, and nothing published again.
	for k := range f.Published {
		if strings.HasPrefix(k, peerPath+"/") {
			f.StatusOf[k] = map[string]any{"present": true, "last-handshake-age": 20}
		}
	}
	before := len(f.Published)
	if err := newManager().pass(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(f.Published) != before || len(count(f, peerPath)) != 1 {
		t.Fatalf("a restart published again: %d rows, was %d", len(f.Published), before)
	}
	// The row goes: its state goes too.
	m := newManager()
	m.pass(ctx, now.Add(2*time.Minute))
	f.Rows[tunnelPath] = nil
	m.pass(ctx, now.Add(3*time.Minute))
	if _, err := os.Stat(dir + "/tunnel-T1.json"); !os.IsNotExist(err) {
		t.Fatalf("the state of a row that's gone: %v", err)
	}
}

// A-710: the forwarded port goes into the granted service, no port empties it so it matches
// nothing, a row with no port-service sets nothing, and a service that isn't granted is refused.
func TestForwardedPortIsTheServicesPorts(t *testing.T) {
	f, c := box(t)
	ctx := context.Background()
	b := &sdkBox{c: c, cfg: config{ID: "T1", Name: "t0", PortService: "SV1"}}
	if err := b.SetPort(ctx, 41000); err != nil {
		t.Fatal(err)
	}
	if got := f.Ports["SV1"]; len(got) != 1 || got[0] != "41000" {
		t.Fatalf("a port: %v", got)
	}
	if err := b.SetPort(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if got, ok := f.Ports["SV1"]; !ok || len(got) != 0 {
		t.Fatalf("no port: %v, set %v", got, ok)
	}
	none := &sdkBox{c: c, cfg: config{ID: "T2", Name: "t1"}}
	if err := none.SetPort(ctx, 42000); err != nil || len(f.Ports) != 1 {
		t.Fatalf("no port-service: %v, %v", err, f.Ports)
	}
	other := &sdkBox{c: c, cfg: config{ID: "T3", Name: "t2", PortService: "SV9"}}
	if err := other.SetPort(ctx, 43000); err == nil {
		t.Fatal("a service that isn't granted took the port")
	}
	if _, ok := f.Ports["SV9"]; ok {
		t.Fatal("an ungranted service's ports were set")
	}
}

// A stale handshake past min-switch-interval changes the server through the API: the new peer is
// published before the old one is withdrawn, so there's always one.
func TestServerChangeThroughTheAPI(t *testing.T) {
	f, c := box(t)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	m := &manager{c: c, dir: t.TempDir(), tunnels: map[string]*tunnel{}, keys: wgKeys, poke: make(chan struct{}, 1),
		Provider: func(map[string]any) provider.Provider { return fake.New(func() time.Time { return now }) }}
	m.setRole(haState("active"))
	ctx := context.Background()
	m.pass(ctx, now)
	for k := range f.Published {
		if strings.HasPrefix(k, peerPath+"/") {
			f.StatusOf[k] = map[string]any{"present": true, "last-handshake-age": 600}
		}
	}
	m.pass(ctx, now.Add(6*time.Minute))
	peers := count(f, peerPath)
	if len(peers) != 1 || peers[0]["public-key"] != "server-key-s1" {
		t.Fatalf("after a change: %v", peers)
	}
	if st := f.RowStatus[tunnelPath+"/T1"]; st["server"] != "north-1" || st["switches"] != float64(1) {
		t.Fatalf("row status: %v", st)
	}
}

// The probe through the tunnel, on both families: an answer with the query's id is success, and a
// server that never answers, or answers with another id, is a failure within the timeout.
func TestProbeDNS(t *testing.T) {
	for _, fam := range []string{"127.0.0.1", "::1"} {
		t.Run(fam, func(t *testing.T) {
			for _, mode := range []string{"answer", "silent", "wrong-id"} {
				pc, err := net.ListenPacket("udp", net.JoinHostPort(fam, "0"))
				if err != nil {
					t.Skip(err)
				}
				go func() {
					buf := make([]byte, 512)
					for {
						n, from, err := pc.ReadFrom(buf)
						if err != nil {
							return
						}
						if n < 12 || mode == "silent" {
							continue
						}
						ans := append([]byte(nil), buf[:n]...)
						ans[2] |= 0x80
						if mode == "wrong-id" {
							ans[0] ^= 0xff
						}
						pc.WriteTo(ans, from)
					}
				}()
				src := netip.MustParseAddr(fam)
				err = probeDNSPort(context.Background(), src, pc.LocalAddr().(*net.UDPAddr).AddrPort(), 300*time.Millisecond)
				pc.Close()
				if (err == nil) != (mode == "answer") {
					t.Errorf("%s: %v", mode, err)
				}
			}
		})
	}
}

// A-786: a server change withdraws the old peer before it publishes the new, as the box refuses two
// peers of one tunnel with one allowed address (E-WG-ALLOWED), which the fake box doesn't check: the
// order is read from the requests.
func TestPeerReplacedOldFirst(t *testing.T) {
	f, _ := box(t)
	var order []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/rest/managed"+peerPath) && r.Method != http.MethodGet {
			order = append(order, r.Method)
		}
		f.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	c := addon.NewHTTP(http.DefaultClient, srv.URL)
	b := &sdkBox{c: c, cfg: config{Interface: "WG1", Name: "t0"}}
	ctx := context.Background()
	p := engine.Peer{PublicKey: "k1", Endpoint: netip.MustParseAddrPort("203.0.113.1:51820"), Allowed: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}
	if err := b.ReplacePeer(ctx, p); err != nil {
		t.Fatal(err)
	}
	p.PublicKey = "k2"
	if err := b.ReplacePeer(ctx, p); err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "POST,DELETE,POST" || len(count(f, peerPath)) != 1 {
		t.Fatalf("requests %v, peers %v", order, count(f, peerPath))
	}
}

// haState is the system.ha.state event's state for a box in a role.
func haState(role string) map[string]json.RawMessage {
	return map[string]json.RawMessage{"box": json.RawMessage(`{"role":"` + role + `"}`)}
}

// A-3972: through the addon API. A box whose role is not heard yet starts nothing and lets go
// of nothing (a restart on the active box keeps its connection); a standby holds no connection: the peer,
// the addresses, the resolvers and the forwarded port are withdrawn, and the provider is asked for nothing;
// the active box connects, and one with no pair ("disabled") is its own active box (the controls); going
// back to standby lets go again.
func TestAStandbyHoldsNoProviderConnection(t *testing.T) {
	f, c := box(t)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	prov := fake.New(func() time.Time { return now })
	dir := t.TempDir()
	newManager := func() *manager {
		return &manager{c: c, dir: dir, tunnels: map[string]*tunnel{}, keys: wgKeys, poke: make(chan struct{}, 1),
			Provider: func(map[string]any) provider.Provider { return prov }}
	}
	ctx := context.Background()
	held := func() int {
		n := len(count(f, peerPath)) + len(count(f, addrPath)) + len(count(f, addr6Path)) + len(count(f, viewSrvPath))
		if p := f.Ports["SV1"]; len(p) > 0 {
			n++
		}
		return n
	}
	asked := func() int {
		n := prov.Listed + prov.Forwards
		for _, k := range prov.Registered {
			n += len(k)
		}
		return n
	}
	state := func() string { return f.RowStatus[tunnelPath+"/T1"]["state"].(string) }

	// Not heard: nothing happens, said in the status.
	m := newManager()
	m.pass(ctx, now)
	if held() != 0 || asked() != 0 || state() != "standby" {
		t.Fatalf("an unheard role: held %d, asked %d, %v", held(), asked(), f.RowStatus[tunnelPath+"/T1"])
	}
	// Standby: nothing held, nothing asked.
	m.setRole(haState("standby"))
	m.pass(ctx, now.Add(time.Minute))
	if held() != 0 || asked() != 0 || state() != "standby" || f.RowStatus[tunnelPath+"/T1"]["message"] == "" {
		t.Fatalf("a standby: held %d, asked %d, %v", held(), asked(), f.RowStatus[tunnelPath+"/T1"])
	}
	// Active: connected.
	m.setRole(haState("active"))
	m.pass(ctx, now.Add(2*time.Minute))
	if held() < 4 || asked() == 0 || state() != "connected" {
		t.Fatalf("the active box: held %d, asked %d, %v", held(), asked(), f.RowStatus[tunnelPath+"/T1"])
	}
	// A restart with the role not yet heard keeps what is held.
	for k := range f.Published {
		if strings.HasPrefix(k, peerPath+"/") {
			f.StatusOf[k] = map[string]any{"present": true, "last-handshake-age": 20}
		}
	}
	before, askedBefore := held(), asked()
	m2 := newManager()
	m2.pass(ctx, now.Add(3*time.Minute))
	if held() != before || asked() != askedBefore {
		t.Fatalf("a restart before the role let go or asked: held %d -> %d, asked %d -> %d", before, held(), askedBefore, asked())
	}
	m2.setRole(haState("disabled"))
	m2.pass(ctx, now.Add(4*time.Minute))
	if held() != before || asked() != askedBefore || state() != "connected" {
		t.Fatalf("a box with no pair after the restart: held %d -> %d, asked %d -> %d, %v", before, held(), askedBefore, asked(), state())
	}
	// Back to standby: everything withdrawn, the port emptied, the provider not asked again.
	for _, role := range []string{"standby", "fault", "mixed"} {
		m2.setRole(haState("active"))
		m2.pass(ctx, now.Add(5*time.Minute))
		m2.setRole(haState(role))
		m2.pass(ctx, now.Add(6*time.Minute))
		if held() != 0 || state() != "standby" {
			t.Fatalf("role %s: held %d, %v, peers %v", role, held(), state(), count(f, peerPath))
		}
	}
	if st := f.RowStatus[tunnelPath+"/T1"]; st["port"] != float64(0) {
		t.Fatalf("a standby shows a port: %v", st)
	}
}

// F6, N11: a tunnel row that is disabled holds no connection and says disabled, not degraded; the platform
// has withdrawn its peer, and the addon must not take that for a dead server and change it after
// min-switch-interval. Enabled again it connects at once, instead of after the 209 s the old behaviour took.
func TestADisabledTunnelRowIsReleasedAndComesBackAtOnce(t *testing.T) {
	f, c := box(t)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	prov := fake.New(func() time.Time { return now })
	m := &manager{c: c, dir: t.TempDir(), tunnels: map[string]*tunnel{}, keys: wgKeys, poke: make(chan struct{}, 1),
		Provider: func(map[string]any) provider.Provider { return prov }}
	m.setRole(haState("disabled"))
	ctx := context.Background()
	state := func() string { return f.RowStatus[tunnelPath+"/T1"]["state"].(string) }
	m.pass(ctx, now)
	if state() != "connected" || len(count(f, peerPath)) != 1 {
		t.Fatalf("control: an enabled row connects: %v, peers %d", f.RowStatus[tunnelPath+"/T1"], len(count(f, peerPath)))
	}
	// Disabled, as the platform leaves it: the peer and addresses withdrawn by the core.
	f.Rows[tunnelPath][0]["disabled"] = true
	for k := range f.Published {
		delete(f.Published, k)
	}
	m.pass(ctx, now.Add(time.Minute))
	m.pass(ctx, now.Add(10*time.Minute))
	if state() != "disabled" || f.RowStatus[tunnelPath+"/T1"]["message"] == "" || len(count(f, peerPath)) != 0 {
		t.Fatalf("a disabled row: %v, peers %d", f.RowStatus[tunnelPath+"/T1"], len(count(f, peerPath)))
	}
	if m.tunnels["T1"].e.State().Server != nil {
		t.Fatal("a disabled row still holds a server")
	}
	// Enabled: connected on the very next pass, with a peer.
	f.Rows[tunnelPath][0]["disabled"] = false
	m.pass(ctx, now.Add(10*time.Minute+time.Second))
	if state() != "connected" || len(count(f, peerPath)) != 1 {
		t.Fatalf("enabled again: %v, peers %d", f.RowStatus[tunnelPath+"/T1"], len(count(f, peerPath)))
	}
}

// A-5275: state saved before IPv4 and IPv6 had tables of their own lists the IPv6 address's id with the IPv4
// ones, and the core moved that row to /ipv6/address with its id. The next change of addresses withdraws it
// there, so the old IPv6 address does not stay on the tunnel. The control: an id in neither table is let go,
// and the new addresses go in.
func TestSavedIPv6AddressIdWithTheIPv4OnesIsWithdrawn(t *testing.T) {
	f, c := box(t)
	f.Published[addr4Key("OLD4")] = map[string]any{"address": "198.51.100.7/32", "interface": "vpn0"}
	f.Published[addr6Path+"/OLD6"] = map[string]any{"address": "2001:db8:7::7/128", "interface": "vpn0"}
	b := &sdkBox{c: c, cfg: config{Interface: "WG1", Name: "t0"}, pub: published{Addresses: []string{"OLD4", "OLD6", "GONE"}}}
	err := b.SetAddresses(context.Background(), []netip.Prefix{netip.MustParsePrefix("198.51.100.9/32"), netip.MustParsePrefix("2001:db8:9::9/128")})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Published[addr6Path+"/OLD6"]; ok {
		t.Fatalf("the IPv6 address saved with the IPv4 ids stayed: %v", f.Published)
	}
	if _, ok := f.Published[addr4Key("OLD4")]; ok {
		t.Fatalf("the old IPv4 address stayed: %v", f.Published)
	}
	a4, a6 := count(f, addrPath), count(f, addr6Path)
	if len(a4) != 1 || a4[0]["address"] != "198.51.100.9/32" || len(a6) != 1 || a6[0]["address"] != "2001:db8:9::9/128" {
		t.Fatalf("addresses after: IPv4 %v, IPv6 %v", a4, a6)
	}
	if len(b.pub.Addresses) != 1 || len(b.pub.Addresses6) != 1 {
		t.Fatalf("ids kept: %v %v", b.pub.Addresses, b.pub.Addresses6)
	}
}

func addr4Key(id string) string { return addrPath + "/" + id }
