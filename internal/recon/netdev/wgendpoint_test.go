package netdev

import (
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// Refresh off means never look again, not never look. A peer with a hostname and no
// endpoint programmed gets its first lookup, and is said while it has none.
func TestOffPeerGetsItsFirstLookup(t *testing.T) {
	now := baseTime
	off := &WGPeerSpec{EndpointHost: "vpn.example.net", EndpointPort: 51820, Refresh: "no"}
	stale := &WGPeerSpec{EndpointHost: "vpn.example.net", EndpointPort: 51820, Refresh: "stale", StaleAfter: 3 * time.Minute}
	if !lookupWanted(off, "", time.Time{}, now) {
		t.Error("an off peer with no endpoint isn't looked up")
	}
	// Controls: with an endpoint programmed, off stays off; the other modes are as they were.
	if lookupWanted(off, "192.0.2.1:51820", time.Time{}, now) {
		t.Error("an off peer with an endpoint is looked up again")
	}
	if lookupWanted(off, "[2001:db8::1]:51820", now.Add(-time.Hour), now) {
		t.Error("an off peer with an IPv6 endpoint is looked up again")
	}
	if lookupWanted(stale, "192.0.2.1:51820", now.Add(-time.Minute), now) {
		t.Error("a working stale-mode tunnel is looked up")
	}
	if !lookupWanted(stale, "192.0.2.1:51820", now.Add(-time.Hour), now) {
		t.Error("a stale tunnel isn't looked up")
	}
	if every := refreshEvery(off); every < offLookupEvery {
		t.Errorf("an off peer is asked every %v", every)
	}
	if every := refreshEvery(&WGPeerSpec{Refresh: "always", RefreshEvery: 30 * time.Second}); every != 30*time.Second {
		t.Errorf("a refresh interval became %v", every)
	}
}

func TestUnprogrammedEndpointIsDrift(t *testing.T) {
	const pub = "peerpub"
	p := WGPeerSpec{PublicKey: pub, EndpointHost: "vpn.example.net", EndpointPort: 51820, Refresh: "no"}
	d := &WGDesired{Tunnels: []WGTunnelSpec{{ID: "t", Name: "wg0", Up: true, MTU: 1420, Peers: []WGPeerSpec{p}}}}
	act := func(endpoint string) *WGActual {
		return &WGActual{Devices: map[string]WGDevice{"wg0": {Link: LinkInfo{MTU: 1420, Up: true}, Peers: map[string]WGPeerInfo{pub: {Endpoint: endpoint}}}},
			Applied: map[string]WGApplied{"t": {Peers: map[string]WGPeerApplied{pub: {Endpoint: p.configuredEndpoint()}}}}}
	}
	has := func(endpoint string) bool {
		for _, dr := range verifyWG(d, act(endpoint)) {
			if dr.Field == "endpoint" {
				if dr.MustHold {
					t.Errorf("an unprogrammed endpoint fails the commit: %+v", dr)
				}
				return true
			}
		}
		return false
	}
	if !has("") {
		t.Error("a hostname endpoint that was never programmed isn't said")
	}
	if has("192.0.2.9:51820") || has("[2001:db8::9]:51820") {
		t.Error("a programmed endpoint, IPv4 or IPv6, is said")
	}
	// A responder has no endpoint of its own to program.
	d.Tunnels[0].Peers[0].Responder = true
	if has("") {
		t.Error("a responder is said to lack an endpoint")
	}
}

// An apply only reads the cache for a peer's name. The lookup is Prepare's, once.
func TestEndpointIsOnlyReadFromTheCache(t *testing.T) {
	cache := map[string]string{"up.example.net": "2001:db8::7"}
	get := func(h string) (string, bool) { a, ok := cache[h]; return a, ok }
	p := &WGPeerSpec{EndpointHost: "up.example.net", EndpointPort: 51820}
	if a := peerEndpoint(p, get); a == nil || a.IP.String() != "2001:db8::7" || a.Port != 51820 {
		t.Errorf("cached answer gave %v", a)
	}
	if a := peerEndpoint(&WGPeerSpec{EndpointHost: "down.example.net", EndpointPort: 1}, get); a != nil {
		t.Errorf("a name with no answer gave %v", a)
	}
	if a := peerEndpoint(&WGPeerSpec{EndpointHost: "192.0.2.4", EndpointPort: 2}, get); a == nil || a.IP.String() != "192.0.2.4" {
		t.Errorf("an address gave %v", a)
	}
	if a := peerEndpoint(&WGPeerSpec{EndpointHost: "up.example.net", EndpointPort: 2, Responder: true}, get); a != nil {
		t.Errorf("a responder gave %v", a)
	}
}

func TestPeerNamesArePreparedWithTheTunnels(t *testing.T) {
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/wireguard", row(t, o["/interface/wireguard"], "01J00000000000000000000030", map[string]any{"name": "wg0"}))
		pr := func(id, name, key string, f map[string]any) {
			f["interface"], f["name"], f["public-key"] = "01J00000000000000000000030", name, key
			b.Put("/interface/wireguard/peer", row(t, o["/interface/wireguard/peer"], id, f))
		}
		k := func(c byte) string { return strings.Repeat("A", 42) + string(c) + "=" }
		pr("01J00000000000000000000031", "a", k('E'), map[string]any{"endpoint-address": "Vpn.Example.Net", "endpoint-port": 51820})
		pr("01J00000000000000000000032", "b", k('I'), map[string]any{"endpoint-address": "192.0.2.5", "endpoint-port": 51820})
		pr("01J00000000000000000000033", "c", k('M'), map[string]any{"endpoint-address": "2001:db8::5", "endpoint-port": 51820})
		pr("01J00000000000000000000034", "d", k('Q'), map[string]any{"endpoint-address": "off.example.net", "endpoint-port": 51820, "disabled": true})
	})
	got := tunnelHosts(e)
	if len(got) != 1 || got[0].Host != "vpn.example.net" || got[0].Fam != famAny {
		t.Errorf("hosts %+v, want vpn.example.net only (literals and a disabled peer need no lookup)", got)
	}
}
