package nft

import (
	"slices"
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A-172: a service with its own source ports is a set of three parts, under its own name, matched
// with the ports the right way round for each direction. A row of it with none has every source
// port, and one with no destination port every destination port. A service with none keeps its set
// of two.
func TestServiceSourcePortsCompile(t *testing.T) {
	o := compile(t, map[string][]map[string]any{
		fw.ZonePath: zones(),
		fw.ServicePath: {
			{"name": "peer", "protocol": []string{"udp"}, "dst-port": []string{"123"}, "src-port": []string{"123"}, "members": []string{"plain"}},
			{"name": "plain", "protocol": []string{"tcp"}, "dst-port": []string{"8080"}},
			{"name": "replies", "protocol": []string{"udp"}, "src-port": []string{"53"}},
		},
		fw.RulePath: {
			{"from": "LAN", "to": "WAN", "dst-service": []string{"peer"}},
			{"from": "WAN", "to": "LAN", "src-service": []string{"peer", "plain", "replies"}},
		},
	})
	sets := map[string]Set{}
	for _, s := range o.Sets {
		sets[s.Name] = s
	}
	peer, ok := sets["svcs_peer"]
	if !ok || peer.Type != "inet_proto . inet_service . inet_service" || !slices.Equal(peer.Elements, []string{"tcp . 8080 . 0-65535", "udp . 123 . 123"}) {
		t.Errorf("svcs_peer: %+v", peer)
	}
	if _, two := sets["svc_peer"]; two {
		t.Error("peer has source ports, and still has a set of two")
	}
	if p, ok := sets["svc_plain"]; !ok || !slices.Equal(p.Elements, []string{"tcp . 8080"}) {
		t.Errorf("svc_plain: %+v", p)
	}
	if r, ok := sets["svcs_replies"]; !ok || !slices.Equal(r.Elements, []string{"udp . 0-65535 . 53"}) {
		t.Errorf("svcs_replies: %+v", r)
	}
	if got := chain(t, o, "pair_LAN.WAN"); !strings.Contains(got, "meta l4proto . th dport . th sport @svcs_peer") {
		t.Errorf("dst-service:\n%s", got)
	}
	got := chain(t, o, "pair_WAN.LAN")
	for _, want := range []string{"meta l4proto . th sport . th dport @svcs_peer", "meta l4proto . th sport @svc_plain", "meta l4proto . th sport . th dport @svcs_replies"} {
		if !strings.Contains(got, want) {
			t.Errorf("src-service: no %q in:\n%s", want, got)
		}
	}
}
