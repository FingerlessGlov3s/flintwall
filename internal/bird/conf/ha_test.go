package conf

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/routing"
)

// haPeers is an instance with its own router id and a pair-wide one, an active-only peer on each
// family and a dual-session peer. The active-only list names the two whether HA is on or off.
func haPeers(ha bool, inst map[string]any) []row {
	rows := []row{
		{routing.BGPInstancePath, inst}, // 0
		{routing.FilterPath, m("chain", "in", "match-prefix", []any{"0.0.0.0/0", "::/0"}, "action", "accept")},
		{routing.BGPPeerPath, m("name", "isp4", "instance", rid(0), "remote-address", "203.0.113.6", "remote-as", 64500, "in-filter", "in")},
		{routing.BGPPeerPath, m("name", "isp6", "instance", rid(0), "remote-address", "2001:db8:2::6", "remote-as", 64500, "in-filter", "in")},
		{routing.BGPPeerPath, m("name", "dual", "instance", rid(0), "remote-address", "198.51.100.6", "remote-as", 64501, "in-filter", "in")},
	}
	return append(rows, row{"/system/ha", m("disabled", !ha, "config-role", "primary", "active-only", []any{"/routing/bgp/peer:isp4", "/routing/bgp/peer:isp6"})})
}

// block is the protocol bgp block whose description is name.
func block(t *testing.T, protocols, name string) string {
	t.Helper()
	for _, b := range strings.Split(protocols, "protocol bgp ")[1:] {
		if strings.Contains(b, "description \""+name+"\";") {
			return b
		}
	}
	t.Fatalf("no protocol for %s in:\n%s", name, protocols)
	return ""
}

// A-659: on a pair, an active-only peer's protocol carries its instance's ha-router-id, on both
// families, so the neighbour sees one identifier whichever box is active; a dual-session peer keeps
// the box's own. The controls: HA off, and ha-router-id unset, each leave every peer the instance's.
func TestHARouterID(t *testing.T) {
	inst := m("name", "edge", "as", 64512, "router-id", "192.0.2.10", "ha-router-id", "192.0.2.250")
	for _, c := range []struct {
		name string
		rows []row
		want map[string]string
	}{
		{"on a pair", haPeers(true, inst), map[string]string{"isp4": "192.0.2.250", "isp6": "192.0.2.250", "dual": "192.0.2.10"}},
		{"HA off", haPeers(false, inst), map[string]string{"isp4": "192.0.2.10", "isp6": "192.0.2.10", "dual": "192.0.2.10"}},
		{"no ha-router-id", haPeers(true, m("name", "edge", "as", 64512, "router-id", "192.0.2.10")),
			map[string]string{"isp4": "192.0.2.10", "isp6": "192.0.2.10", "dual": "192.0.2.10"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := effective(t, c.rows...)
			out := generate(t, Input{E: e})
			for _, peer := range e.Rows(routing.BGPPeerPath) {
				name := peer.Get("name").Str()
				b := block(t, out.Protocols, name)
				if want := "\trouter id " + c.want[name] + ";\n"; !strings.Contains(b, want) || strings.Count(b, "router id ") != 1 {
					t.Errorf("%s: want %q in:\n%s", name, want, b)
				}
				if got := PeerRouterID(e, peer); got != c.want[name] {
					t.Errorf("PeerRouterID(%s) = %q, want %q", name, got, c.want[name])
				}
			}
		})
	}
}

// PeerRouterID with nothing on the instance falls back as BIRD's global line does: /routing/bird's
// as set, else the box's own made-once value, which is the placeholder. An active-only peer's
// ha-router-id still wins over both.
func TestPeerRouterIDFallsBack(t *testing.T) {
	inst := m("name", "edge", "as", 64512)
	e := effective(t, haPeers(true, inst)...)
	for _, p := range e.Rows(routing.BGPPeerPath) {
		if got := PeerRouterID(e, p); got != RouterIDRef {
			t.Errorf("%s: %q, want the box's own", p.Get("name").Str(), got)
		}
	}
	e = effective(t, append(haPeers(true, inst), row{routing.BirdPath, m("router-id", "192.0.2.20")})...)
	for _, p := range e.Rows(routing.BGPPeerPath) {
		if got := PeerRouterID(e, p); got != "192.0.2.20" {
			t.Errorf("%s: %q, want /routing/bird's", p.Get("name").Str(), got)
		}
	}
	inst = m("name", "edge", "as", 64512, "ha-router-id", "192.0.2.250")
	e = effective(t, append(haPeers(true, inst), row{routing.BirdPath, m("router-id", "192.0.2.20")})...)
	for _, p := range e.Rows(routing.BGPPeerPath) {
		want := map[string]string{"isp4": "192.0.2.250", "isp6": "192.0.2.250", "dual": "192.0.2.20"}[p.Get("name").Str()]
		if got := PeerRouterID(e, p); got != want {
			t.Errorf("%s: %q, want %q", p.Get("name").Str(), got, want)
		}
	}
}
