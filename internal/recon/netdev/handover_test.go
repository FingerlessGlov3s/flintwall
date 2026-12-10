package netdev

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/iface"
)

// A-5713 (MCP-25): the port fix (A-5735) for every interface the box makes. One commit that removes a VLAN's
// (or a tunnel's, bridge's, bond's, veth's) row and adds another row of the same kind and name, as a restore of
// another box's export does or a person who deletes a row and adds one of its name, must not remove the
// interface: the new row found it by name and planned nothing, and the old record's removal then deleted it,
// so the commit was reverted at verify (`vlan v7 exists: want present, got missing`). The expected result is
// the policy that an interface some row of its kind and name stands for stays, and its record goes to that
// row. Controls: no row for it, a row for another name, a row of another kind, the row kept.

const (
	hoVOld = "01J0000000000000000000V0OA"
	hoVNew = "01J0000000000000000000V0NB"
	hoVOth = "01J0000000000000000000V0XC"
)

func vlanSpec(id, name string) LinkSpec {
	return LinkSpec{ID: id, Path: iface.VLAN.Path, Name: name, Kind: "vlan", Parent: "eth1", Up: true, HasARP: true}
}

// hoVLANActual is port eth1 with VLAN v7 on it, made by the row on record.
func hoVLANActual() *LinksActual {
	a := &LinksActual{Links: map[string]LinkInfo{}, Eth: map[string]EthInfo{}, Owned: map[string]OwnedLink{}, Ports: map[string]string{}, Members: map[string]string{}, FDB: map[string][]string{}}
	mac := "02:00:5e:00:01:01"
	a.Links["eth1"] = LinkInfo{Index: 3, Name: "eth1", Kind: "ethernet", MAC: mac, PermMAC: mac, MTU: 1500, Up: true}
	a.Ports[mac] = "eth1"
	a.Links["v7"] = LinkInfo{Index: 7, Name: "v7", Kind: "vlan", MAC: mac, MTU: 1500, Up: true, Parent: "eth1"}
	a.Owned[hoVOld] = OwnedLink{Name: "v7", Kind: "vlan", Path: iface.VLAN.Path, Index: 7}
	return a
}

func handoverOf(ops []recon.Op) []linkAction {
	var out []linkAction
	for _, op := range ops {
		if la, ok := op.Data.(linkAction); ok && la.Do == "handover" {
			out = append(out, la)
		}
	}
	return out
}

func removesOf(ops []string) []string {
	var out []string
	for _, o := range ops {
		if strings.HasPrefix(o, "remove ") || strings.HasPrefix(o, "release ") {
			out = append(out, o)
		}
	}
	return out
}

func TestAVLANsRowReplacedInOneCommitKeepsTheVLAN(t *testing.T) {
	d := LinksDesired{Links: []LinkSpec{vlanSpec(hoVNew, "v7")}}
	a := hoVLANActual()
	ops := planLinks(&d, d.Links, a)
	var strs []string
	for _, op := range ops {
		strs = append(strs, op.Kind+" "+op.Object+": "+op.Detail)
	}
	if r := removesOf(strs); len(r) != 0 {
		t.Errorf("the VLAN a new row stands for is removed: %q", r)
	}
	if h := handoverOf(ops); len(h) != 1 || h[0].Spec.ID != hoVOld || h[0].To != hoVNew || ops[0].Data.(linkAction).Do != "handover" {
		t.Fatalf("want one handover of v7's record from the old row to the new, first in the plan: %q", strs)
	}
	if _, still := a.Owned[hoVOld]; !still || len(a.Owned) != 1 {
		t.Errorf("planning changed the actual state it was given: %+v", a.Owned)
	}
	// Verify on the kernel the plan leaves (v7 there, its record under the new row) finds nothing; with v7 gone
	// (what the removal did) it must fail, or the first check could not have.
	after := hoVLANActual()
	after.Owned = map[string]OwnedLink{hoVNew: a.Owned[hoVOld]}
	for _, dr := range verifyLinks(&d, after) {
		if dr.MustHold {
			t.Errorf("verify after the handover: %+v", dr)
		}
	}
	gone := hoVLANActual()
	delete(gone.Links, "v7")
	gone.Owned = map[string]OwnedLink{}
	failed := false
	for _, dr := range verifyLinks(&d, gone) {
		failed = failed || (dr.MustHold && dr.Field == "exists")
	}
	if !failed {
		t.Error("control: verify with v7 removed finds nothing, so the check above proves nothing")
	}

	// Controls: the row gone and no other: v7 is removed, nothing handed over.
	if got := planStrings(LinksDesired{}, hoVLANActual()); len(removesOf(got)) != 1 || !strings.Contains(removesOf(got)[0], "vlan v7") || len(opsFor(got, "takes over")) != 0 {
		t.Errorf("control, no row: want v7 removed, got %q", got)
	}
	// A row for another VLAN name: v7 removed, v8 made, nothing handed over.
	if got := planStrings(LinksDesired{Links: []LinkSpec{vlanSpec(hoVOth, "v8")}}, hoVLANActual()); len(removesOf(got)) != 1 || !strings.Contains(removesOf(got)[0], "vlan v7") || len(opsFor(got, "takes over")) != 0 {
		t.Errorf("control, a row for another VLAN: %q", got)
	}
	// A row of another kind with the VLAN's name: a bridge is another thing, and takes no VLAN's record.
	br := LinkSpec{ID: hoVOth, Path: iface.Bridge.Path, Name: "v7", Kind: "bridge", Up: true, HasARP: true}
	if got := planStrings(LinksDesired{Links: []LinkSpec{br}}, hoVLANActual()); len(opsFor(got, "takes over")) != 0 || len(removesOf(got)) != 1 {
		t.Errorf("control, a bridge row of the VLAN's name: want no handover and the VLAN removed, got %q", got)
	}
	// The row kept: nothing moves, nothing removed.
	if got := planStrings(LinksDesired{Links: []LinkSpec{vlanSpec(hoVOld, "v7")}}, hoVLANActual()); len(removesOf(got)) != 0 || len(opsFor(got, "takes over")) != 0 {
		t.Errorf("control, the row kept: %q", got)
	}
}

// A veth pair's other end follows the pair: both records move, nothing is removed.
func TestAVethRowReplacedInOneCommitKeepsThePair(t *testing.T) {
	a := &LinksActual{Links: map[string]LinkInfo{}, Eth: map[string]EthInfo{}, Owned: map[string]OwnedLink{}, Ports: map[string]string{}, Members: map[string]string{}, FDB: map[string][]string{}}
	a.Links["ve0"] = LinkInfo{Index: 10, Name: "ve0", Kind: "veth", MTU: 1500, Up: true}
	a.Links["ve1"] = LinkInfo{Index: 11, Name: "ve1", Kind: "veth", MTU: 1500, Up: true}
	a.Owned[hoVOld] = OwnedLink{Name: "ve0", Kind: "veth", Path: iface.Veth.Path, Index: 10}
	a.Owned[peerID(hoVOld)] = OwnedLink{Name: "ve1", Kind: "veth", Path: iface.Veth.Path, Index: 11}
	peer := LinkSpec{ID: peerID(hoVNew), Path: iface.Veth.Path, Name: "ve1", Kind: "veth", Up: true, PeerOf: "ve0"}
	main := LinkSpec{ID: hoVNew, Path: iface.Veth.Path, Name: "ve0", Kind: "veth", Up: true, Peer: &peer}
	d := LinksDesired{Links: []LinkSpec{main, peer}}
	ops := planLinks(&d, d.Links, a)
	var strs []string
	for _, op := range ops {
		strs = append(strs, op.Kind+" "+op.Object+": "+op.Detail)
	}
	h := handoverOf(ops)
	if len(removesOf(strs)) != 0 || len(h) != 2 || h[0].To != hoVNew || h[1].Spec.ID != peerID(hoVOld) || h[1].To != peerID(hoVNew) {
		t.Errorf("want both ends handed over and nothing removed: %q", strs)
	}
	// Control: no row: the pair is removed.
	if got := planStrings(LinksDesired{}, a); len(removesOf(got)) == 0 {
		t.Errorf("control, no row: want the pair removed, got %q", got)
	}
}

const (
	wgOld = "01J0000000000000000000W0OA"
	wgNew = "01J0000000000000000000W0NB"
	wgOth = "01J0000000000000000000W0XC"
)

// wgActual is tunnel wg1, made and keyed by the row on record, with a peer that row wrote.
func wgActual() *WGActual {
	return &WGActual{
		Devices: map[string]WGDevice{"wg1": {Link: LinkInfo{Index: 9, Name: "wg1", Kind: "wireguard", MTU: 1420, Up: true}, Port: 51820, PublicKey: "PUBKEY1", Peers: map[string]WGPeerInfo{"PEERKEYX": {}}}},
		Links:   map[string]LinkInfo{"wg1": {Index: 9, Name: "wg1", Kind: "wireguard", MTU: 1420, Up: true}},
		Applied: map[string]WGApplied{wgOld: {Name: "wg1", KeyRef: "wg1-key", PublicKey: "PUBKEY1", Peers: map[string]WGPeerApplied{"PEERKEYX": {}}}},
	}
}

func wgTunnel(id, name string) WGTunnelSpec {
	return WGTunnelSpec{ID: id, Name: name, Up: true, MTU: 1420, Port: 51820, KeyRef: "wg1-key"}
}

func wgPlanStrings(d WGDesired, a *WGActual) ([]string, []recon.Op) {
	ops := planWG(&d, a)
	var out []string
	for _, op := range ops {
		out = append(out, op.Kind+" "+op.Object+": "+op.Detail)
	}
	return out, ops
}

func TestAWireGuardRowReplacedInOneCommitKeepsTheTunnel(t *testing.T) {
	a := wgActual()
	got, ops := wgPlanStrings(WGDesired{Tunnels: []WGTunnelSpec{wgTunnel(wgNew, "wg1")}}, a)
	if len(opsFor(got, "remove wireguard")) != 0 {
		t.Errorf("the tunnel a new row stands for is removed: %q", got)
	}
	if len(ops) == 0 || ops[0].Data.(wgAction).Do != "handover" || ops[0].Data.(wgAction).Tunnel.ID != wgOld || ops[0].Data.(wgAction).To != wgNew {
		t.Fatalf("want a handover of wg1's record from the old row to the new, first in the plan: %q", got)
	}
	// With the record, the new row sees what the old row wrote: the key is not written again, and the peer the
	// old row wrote and the new one does not want is removed (without the record it was someone else's).
	if len(opsFor(got, "private key")) != 0 || len(opsFor(got, "remove peer PEERKEYX")) != 1 {
		t.Errorf("the new row's plan does not see the old row's record: %q", got)
	}
	if _, still := a.Applied[wgOld]; !still || len(a.Applied) != 1 {
		t.Errorf("planning changed the actual state it was given: %+v", a.Applied)
	}
	// Verify: the tunnel there passes; gone (what the removal did) fails, so the check can fail.
	d := WGDesired{Tunnels: []WGTunnelSpec{wgTunnel(wgNew, "wg1")}}
	for _, dr := range verifyWG(&d, wgActual()) {
		if dr.MustHold && dr.Field == "exists" {
			t.Errorf("verify with wg1 there: %+v", dr)
		}
	}
	gone := wgActual()
	delete(gone.Devices, "wg1")
	failed := false
	for _, dr := range verifyWG(&d, gone) {
		failed = failed || (dr.MustHold && dr.Field == "exists")
	}
	if !failed {
		t.Error("control: verify with wg1 removed finds nothing")
	}

	// Controls: no row: wg1 removed. A row for another tunnel: wg1 removed, nothing handed over. The row kept:
	// nothing moves, nothing removed.
	if got, _ := wgPlanStrings(WGDesired{}, wgActual()); len(opsFor(got, "remove wireguard wg1")) != 1 || len(opsFor(got, "takes over")) != 0 {
		t.Errorf("control, no row: %q", got)
	}
	if got, _ := wgPlanStrings(WGDesired{Tunnels: []WGTunnelSpec{wgTunnel(wgOth, "wg2")}}, wgActual()); len(opsFor(got, "remove wireguard wg1")) != 1 || len(opsFor(got, "takes over")) != 0 {
		t.Errorf("control, a row for another tunnel: %q", got)
	}
	if got, _ := wgPlanStrings(WGDesired{Tunnels: []WGTunnelSpec{wgTunnel(wgOld, "wg1")}}, wgActual()); len(opsFor(got, "remove wireguard")) != 0 || len(opsFor(got, "takes over")) != 0 {
		t.Errorf("control, the row kept: %q", got)
	}
}
