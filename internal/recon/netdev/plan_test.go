package netdev

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// These are the pure parts: compile and plan, on any OS. What they do to a real kernel is in
// test/net.

func effective(t testing.TB, build func(*schema.Builder, map[string]*schema.Object)) *schema.Effective {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	objects := map[string]*schema.Object{}
	for _, p := range reg.Paths() {
		objects[p] = reg.Object(p)
	}
	b := schema.EmptyConfig().Edit()
	build(b, objects)
	return &schema.Effective{Registry: reg, Config: b.Done()}
}

// putRoute puts a static route on the table of its destination's family, through each field's real type.
func putRoute(t testing.TB, b *schema.Builder, o map[string]*schema.Object, id string, fields map[string]any) {
	t.Helper()
	p := ipfam.RoutePathFor(fmt.Sprint(fields["dst-address"]))
	b.Put(p, row(t, o[p], id, fields))
}

// row makes a row through each field's real type, so a value here has passed its own check.
func row(t testing.TB, o *schema.Object, id string, fields map[string]any) schema.Row {
	t.Helper()
	r := schema.NewRow(id, "")
	for name, v := range fields {
		f := o.Field(name)
		if f == nil {
			t.Fatalf("%s has no field %s", o.Path, name)
		}
		val, err := f.Type.Normalize(v)
		if err != nil {
			t.Fatalf("%s %s: %v", o.Path, name, err)
		}
		r = r.With(name, val)
	}
	return r
}

const (
	idTunnel = "01J00000000000000000000001"
	idPeerA  = "01J00000000000000000000002"
	idPeerB  = "01J00000000000000000000003"
	refKey   = "secret:01J00000000000000000000009"
)

func key(b byte) string {
	k := make([]byte, 32)
	k[0] = b
	return base64.StdEncoding.EncodeToString(k)
}

func tunnelEffective(t *testing.T, peerA map[string]any) *schema.Effective {
	pubA, pubB := key(1), key(2)
	return effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/wireguard", row(t, o["/interface/wireguard"], idTunnel, map[string]any{"name": "wg0", "listen-port": 51820, "private-key": refKey}))
		a := map[string]any{"interface": idTunnel, "public-key": pubA, "allowed-address": []any{"192.0.2.1/32"}}
		for k, v := range peerA {
			a[k] = v
		}
		b.Put("/interface/wireguard/peer", row(t, o["/interface/wireguard/peer"], idPeerA, a))
		b.Put("/interface/wireguard/peer", row(t, o["/interface/wireguard/peer"], idPeerB, map[string]any{"interface": idTunnel, "public-key": pubB, "allowed-address": []any{"192.0.2.2/32"}}))
	})
}

// wgActualFrom gives a kernel that holds exactly what the desired state says.
func wgActualFrom(d WGDesired) *WGActual {
	a := &WGActual{Devices: map[string]WGDevice{}, Links: map[string]LinkInfo{}, Applied: map[string]WGApplied{}}
	for _, t := range d.Tunnels {
		dev := WGDevice{Link: LinkInfo{Name: t.Name, Kind: "wireguard", MTU: t.MTU, Up: t.Up, Alias: t.Alias}, Port: t.Port, FwMark: t.FwMark, PublicKey: "pub", Peers: map[string]WGPeerInfo{}}
		ap := WGApplied{Name: t.Name, KeyRef: t.KeyRef, PublicKey: "pub", Peers: map[string]WGPeerApplied{}}
		for _, p := range t.Peers {
			dev.Peers[p.PublicKey] = WGPeerInfo{Allowed: p.Allowed, Keepalive: p.Keepalive}
			ap.Peers[p.PublicKey] = WGPeerApplied{Endpoint: p.configuredEndpoint(), PSKRef: p.PSKRef}
		}
		a.Devices[t.Name] = dev
		a.Links[t.Name] = dev.Link
		a.Applied[t.ID] = ap
	}
	return a
}

func TestWireGuardPlanIsMinimal(t *testing.T) {
	s := &WireGuard{}
	want, err := s.Desired(tunnelEffective(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	d := want.(WGDesired)
	a := wgActualFrom(d)
	// R-01: nothing differs, so there's no op at all.
	if ops := s.Plan(d, a); len(ops) != 0 {
		t.Fatalf("no difference, and yet: %+v", ops)
	}

	// A roamed endpoint isn't a difference: the kernel's reported endpoint isn't compared.
	dev := a.Devices["wg0"]
	info := dev.Peers[key(1)]
	info.Endpoint = "198.51.100.77:9"
	dev.Peers[key(1)] = info
	if ops := s.Plan(d, a); len(ops) != 0 {
		t.Errorf("a roam made a plan: %+v", ops)
	}

	// One peer changed: one op, naming that peer, and only what changed.
	changed, err := s.Desired(tunnelEffective(t, map[string]any{"allowed-address": []any{"192.0.2.1/32", "2001:db8::1/128"}}))
	if err != nil {
		t.Fatal(err)
	}
	ops := s.Plan(changed, a)
	if len(ops) != 1 {
		t.Fatalf("%+v", ops)
	}
	act := ops[0].Data.(wgAction)
	if act.Do != "peer-update" || act.Pub != key(1) || !act.AllowedIPs || act.Endpoint || act.Keepalive || act.PSK {
		t.Errorf("%+v", act)
	}
	if ops[0].Impact != schema.Peer {
		t.Errorf("impact %v", ops[0].Impact)
	}

	// A new configured endpoint is sent, and nothing else about the peer.
	changed, _ = s.Desired(tunnelEffective(t, map[string]any{"endpoint-address": "2001:DB8::2", "endpoint-port": 51820}))
	ops = s.Plan(changed, a)
	if len(ops) != 1 || !ops[0].Data.(wgAction).Endpoint || ops[0].Data.(wgAction).AllowedIPs {
		t.Errorf("%+v", ops)
	}

	// An MTU change is the link only: no peer op, no key, no recreate.
	d2 := d
	d2.Tunnels = append([]WGTunnelSpec(nil), d.Tunnels...)
	d2.Tunnels[0].MTU = 1380
	ops = s.Plan(d2, a)
	if len(ops) != 1 || ops[0].Data.(wgAction).Do != "link" || ops[0].Impact != schema.Live {
		t.Errorf("%+v", ops)
	}

	// A peer's row going means that peer goes, and the other's left alone.
	d3 := d
	d3.Tunnels = append([]WGTunnelSpec(nil), d.Tunnels...)
	d3.Tunnels[0].Peers = d.Tunnels[0].Peers[1:]
	ops = s.Plan(d3, a)
	if len(ops) != 1 || ops[0].Data.(wgAction).Do != "peer-remove" || ops[0].Data.(wgAction).Pub != d.Tunnels[0].Peers[0].PublicKey {
		t.Errorf("%+v", ops)
	}

	// A peer the record doesn't know is someone else's, and isn't removed.
	dev = a.Devices["wg0"]
	dev.Peers["shell-peer"] = WGPeerInfo{}
	if ops := s.Plan(d, a); len(ops) != 0 {
		t.Errorf("a hand-added peer made a plan: %+v", ops)
	}
	delete(dev.Peers, "shell-peer")

	// A key changed behind our back shows up, by its public half, and only then.
	dev.PublicKey = "other"
	a.Devices["wg0"] = dev
	ops = s.Plan(d, a)
	if len(ops) != 1 || ops[0].Data.(wgAction).Do != "key" {
		t.Errorf("%+v", ops)
	}
	dev.PublicKey = "pub"
	a.Devices["wg0"] = dev

	// A nil actual lists everything, for the full apply a failed revert uses.
	ops = s.Plan(d, nil)
	if len(ops) != 1 || ops[0].Kind != "ensure" {
		t.Errorf("%+v", ops)
	}
}

// Plan touches no secret, and neither does a preview: an op's Data holds references only.
func TestPlanHoldsOnlySecretReferences(t *testing.T) {
	s := &WireGuard{}
	st, err := s.Desired(tunnelEffective(t, map[string]any{"preshared-key": refKey}))
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range s.Plan(st, &WGActual{Devices: map[string]WGDevice{}, Links: map[string]LinkInfo{}, Applied: map[string]WGApplied{}}) {
		a := op.Data.(wgAction)
		if a.Tunnel.KeyRef != "" && !schema.ValidSecretRef(a.Tunnel.KeyRef) {
			t.Errorf("a key in an op isn't a reference: %q", a.Tunnel.KeyRef)
		}
	}
}

func linksFor(t *testing.T, build func(*schema.Builder, map[string]*schema.Object)) (LinksDesired, *Links) {
	t.Helper()
	s := &Links{}
	d, err := s.Desired(effective(t, build))
	if err != nil {
		t.Fatal(err)
	}
	return d.(LinksDesired), s
}

const idVLAN = "01J00000000000000000000011"
const idBr = "01J00000000000000000000012"

func vlanBox(t *testing.T, vlanID, mtu int) (LinksDesired, *Links) {
	return linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/vlan", row(t, o["/interface/vlan"], idVLAN, map[string]any{"name": "v5", "vlan-id": vlanID, "parent": "eth0", "mtu": mtu}))
	})
}

// actualFrom builds the kernel a set of rows produces, with attributes as the kernel reports them.
func actualFrom(d LinksDesired) *LinksActual {
	a := &LinksActual{Links: map[string]LinkInfo{"eth0": {Index: 1, Name: "eth0", Kind: "ethernet", MTU: 1500, Up: true}}, Eth: map[string]EthInfo{},
		Owned: map[string]OwnedLink{}, Tables: map[string][]VLANEntry{}, FDB: map[string][]string{}, Ports: map[string]string{}}
	for i, l := range d.Links {
		data := map[uint16][]byte{}
		for _, at := range l.Attrs {
			v := at.Val
			if at.Reads != nil {
				v = at.Reads
			}
			data[at.ID] = v
		}
		a.Links[l.Name] = LinkInfo{Index: 10 + i, Name: l.Name, Kind: l.Kind, MTU: l.MTU, MAC: l.MAC, Alias: l.Alias, Up: l.Up, Parent: l.Parent, Data: data, Slave: map[uint16][]byte{}}
		a.Owned[l.ID] = OwnedLink{Name: l.Name, Kind: l.Kind, Path: l.Path}
	}
	return a
}

func TestLinkPlanIsMinimalAndSaysWhatGoes(t *testing.T) {
	d, s := vlanBox(t, 5, 1400)
	a := actualFrom(d)
	if ops := s.Plan(d, a); len(ops) != 0 {
		t.Fatalf("no difference, and yet: %+v", ops)
	}
	// An MTU change is in place.
	d2, _ := vlanBox(t, 5, 1300)
	ops := s.Plan(d2, a)
	if len(ops) != 1 || ops[0].Kind != "update" || ops[0].Impact != schema.Live || len(ops[0].Destroys) != 0 {
		t.Errorf("%+v", ops)
	}
	// A VLAN id can't change in place, so the op says recreate, with what goes.
	d3, _ := vlanBox(t, 6, 1400)
	ops = s.Plan(d3, a)
	if len(ops) < 1 || ops[0].Kind != "recreate" || ops[0].Impact != schema.Recreate || len(ops[0].Destroys) == 0 {
		t.Fatalf("%+v", ops)
	}
	seen := false
	for _, r := range ops[0].Destroys {
		if r.Subsystem == "addresses" && r.Object == "iface:v5" {
			seen = true
		}
	}
	if !seen {
		t.Errorf("the op doesn't say what goes with it: %+v", ops[0].Destroys)
	}
	// A nil actual lists every object, for the full apply.
	ops = s.Plan(d, nil)
	if len(ops) != 1 || ops[0].Kind != "ensure" {
		t.Errorf("%+v", ops)
	}
	// A kernel interface with this name that isn't on record is refused, and never recreated.
	foreign := actualFrom(d)
	foreign.Owned = map[string]OwnedLink{}
	l := foreign.Links["v5"]
	l.Kind = "dummy"
	foreign.Links["v5"] = l
	ops = s.Plan(d, foreign)
	if len(ops) != 1 || ops[0].Kind != "conflict" {
		t.Fatalf("%+v", ops)
	}
	if err := s.Check(nil, ops); err == nil {
		t.Error("the check let a conflict through")
	}
	// An owned interface with no row is removed, and only that.
	none, _ := linksFor(t, func(*schema.Builder, map[string]*schema.Object) {})
	ops = s.Plan(none, a)
	if len(ops) != 1 || ops[0].Kind != "remove" || !ops[0].Remove {
		t.Errorf("%+v", ops)
	}
	// The same with nothing on record: not ours, so left alone. Only eth0 and v5 are there.
	a.Owned = map[string]OwnedLink{}
	if ops := s.Plan(none, a); len(ops) != 0 {
		t.Errorf("something not ours was planned for: %+v", ops)
	}
}

// The framework hands on what an op destroys, and addresses plan to come back, saying why.
func TestAddressesFollowARecreate(t *testing.T) {
	links, ls := vlanBox(t, 6, 1400)
	addrs := &Addresses{}
	ad := AddrsDesired{Addrs: []AddrSpec{{Addr: "192.0.2.1/24", Iface: "v5", Scope: 0, Preferred: -1, Valid: -1, Broadcast: "auto"}}}
	old, _ := vlanBox(t, 5, 1400)
	la := actualFrom(old)
	aa := &AddrsActual{
		Addrs:  map[string]AddrInfo{"192.0.2.1/24 on v5": {Addr: "192.0.2.1/24", Iface: "v5", Broadcast: "192.0.2.255"}},
		Ifaces: map[string]IfState{"v5": {MTU: 1400}},
		Owned:  map[string]OwnedAddr{"192.0.2.1/24 on v5": {Preferred: -1, Valid: -1}},
	}
	if ops := addrs.Plan(ad, aa); len(ops) != 0 {
		t.Fatalf("no difference, and yet: %+v", ops)
	}
	stub := &addrPass{addrs}
	g, err := recon.NewGraph(linkPass{ls}, stub)
	if err != nil {
		t.Fatal(err)
	}
	p := g.MakePlan(recon.States{"links": links, "addresses": ad}, recon.States{"links": la, "addresses": aa})
	var addrOp *recon.Op
	for _, op := range p.Ops() {
		if op.Subsystem == "addresses" {
			o := op
			addrOp = &o
		}
	}
	if addrOp == nil {
		t.Fatalf("the address didn't plan to come back: %+v", p.Ops())
	}
	if !strings.Contains(addrOp.Because, "recreate") {
		t.Errorf("the preview doesn't say why: %+v", addrOp)
	}
}

// Thin wrappers, so this runs with no kernel: only Plan and Without are used.
type linkPass struct{ *Links }

func (linkPass) DependsOn() []string { return nil }

type addrPass struct{ *Addresses }

func (*addrPass) DependsOn() []string { return []string{"links"} }

func TestAddressPlanHoldsForMTUAndRestores(t *testing.T) {
	addrs := &Addresses{}
	d := AddrsDesired{Addrs: []AddrSpec{
		{Addr: "2001:db8::1/64", Iface: "p0", Preferred: -1, Valid: -1},
		{Addr: "192.0.2.1/24", Iface: "p0", Broadcast: "auto", Preferred: -1, Valid: -1},
	}}
	low := &AddrsActual{
		Addrs:  map[string]AddrInfo{"192.0.2.1/24 on p0": {Addr: "192.0.2.1/24", Iface: "p0", Broadcast: "192.0.2.255"}},
		Ifaces: map[string]IfState{"p0": {MTU: 1279}},
		Owned:  map[string]OwnedAddr{"192.0.2.1/24 on p0": {Preferred: -1, Valid: -1}, "2001:db8::1/64 on p0": {Preferred: -1, Valid: -1}},
	}
	// Low: nothing to do, as the kernel would refuse it, and the record of it stays.
	if ops := addrs.Plan(d, low); len(ops) != 0 {
		t.Errorf("under 1280: %+v", ops)
	}
	// The boundary. 1280 is enough.
	low.Ifaces["p0"] = IfState{MTU: 1280}
	ops := addrs.Plan(d, low)
	if len(ops) != 1 || ops[0].Object != "2001:db8::1/64 on p0" || ops[0].Kind != "create" {
		t.Errorf("at 1280: %+v", ops)
	}
	// Missing interface: reported, and nothing to plan.
	if ops := addrs.Plan(d, &AddrsActual{Ifaces: map[string]IfState{}, Addrs: map[string]AddrInfo{}, Owned: map[string]OwnedAddr{}}); len(ops) != 0 {
		t.Errorf("no interface: %+v", ops)
	}
	// Verify reports a hold, and it isn't must-hold, so it can't undo a commit.
	low.Ifaces["p0"] = IfState{MTU: 1200}
	for _, dr := range verifyAddrs(d, low) {
		if dr.MustHold {
			t.Errorf("%+v", dr)
		}
		if dr.Got != "mtu-below-1280" {
			t.Errorf("%+v", dr)
		}
	}
	// With the interface fine and the address gone, it is must-hold.
	low.Ifaces["p0"] = IfState{MTU: 1500}
	gone := verifyAddrs(d, low)
	if len(gone) != 1 || !gone[0].MustHold {
		t.Errorf("%+v", gone)
	}
}

func TestAutoBroadcast(t *testing.T) {
	for addr, want := range map[string]string{
		"192.0.2.1/24": "192.0.2.255", "192.0.2.1/31": "", "192.0.2.1/32": "", "2001:db8::1/64": "", "198.51.100.9/25": "198.51.100.127",
	} {
		if got := autoBroadcast(&AddrSpec{Addr: addr}); got != want {
			t.Errorf("%s: %q, want %q", addr, got, want)
		}
	}
	if got := autoBroadcast(&AddrSpec{Addr: "192.0.2.1/24", Peer: "192.0.2.9"}); got != "" {
		t.Errorf("the peer form: %q", got)
	}
}

func TestStableMAC(t *testing.T) {
	a, b := stableMAC(idVLAN), stableMAC(idBr)
	if a == b || a != stableMAC(idVLAN) {
		t.Errorf("%s %s", a, b)
	}
	first := macBytes(a)[0]
	if first&1 != 0 || first&2 == 0 {
		t.Errorf("%s isn't a locally administered unicast address", a)
	}
}

// Rates: a counter that goes backwards gives no sample, rather than a huge one, and a name
// that returns starts again.
func TestSamplerHasNoSpikes(t *testing.T) {
	s := newSampler(&Kernel{})
	at := baseTime
	step := func(tx uint64) {
		at = at.Add(1e9)
		s.observe(at, map[string]LinkInfo{"p": {Name: "p", Stats: Counters{TxBytes: tx}}}, nil)
	}
	step(1000)
	step(2000)
	step(3000)
	if got := s.links["p"].n; got != 2 {
		t.Fatalf("%d samples", got)
	}
	if l, _ := s.links["p"].latest(); l.TxBps != 8000 {
		t.Errorf("rate %d", l.TxBps)
	}
	step(100) // went backwards
	if got := s.links["p"].n; got != 2 {
		t.Errorf("a counter going backwards made a sample: %d", got)
	}
	step(1100)
	if l, _ := s.links["p"].latest(); l.TxBps != 8000 {
		t.Errorf("rate after the drop: %d", l.TxBps)
	}
	for i := 0; i < 400; i++ {
		step(uint64(2000 + i*1000))
	}
	if n := len(s.links["p"].all()); n != historyLen {
		t.Errorf("history holds %d", n)
	}
	// A name that vanishes is forgotten.
	s.observe(at.Add(1e9), map[string]LinkInfo{}, nil)
	if _, there := s.links["p"]; there {
		t.Error("a gone interface is still sampled")
	}
}

func TestDNSCacheKeepsTheLastAnswer(t *testing.T) {
	answer, fail := []string{"192.0.2.1"}, false
	c := newDNSCache(func(_ ctxT, _ string) ([]string, error) {
		if fail {
			return nil, errBoom
		}
		return answer, nil
	}, func() timeT { return baseTime })
	if !c.Resolve(bg(), "h") {
		t.Error("the first answer is a move")
	}
	if c.Resolve(bg(), "h") {
		t.Error("the same answer is a move")
	}
	// Still among the answers: a tunnel isn't moved because the order changed.
	answer = []string{"192.0.2.9", "192.0.2.1"}
	if c.Resolve(bg(), "h") {
		t.Error("a reordered answer is a move")
	}
	fail = true
	if c.Resolve(bg(), "h") {
		t.Error("a failure is a move")
	}
	if a, ok := c.Addr("h"); !ok || a != "192.0.2.1" {
		t.Errorf("a failure lost the address: %s", a)
	}
	if e := c.entry("h"); e.Err == "" {
		t.Error("a failure isn't recorded")
	}
	fail = false
	answer = []string{"192.0.2.9"}
	if !c.Resolve(bg(), "h") {
		t.Error("a new answer isn't a move")
	}
}

// A lifetime on record only counts for the boot it was given in, or a reboot would lose the
// address for good.
func TestExpiryIsForThisBootAndThisLifetime(t *testing.T) {
	d := &AddrSpec{Addr: "192.0.2.1/24", Iface: "p0", Preferred: 5, Valid: 10}
	a := &AddrsActual{Now: baseTime.Add(time.Hour), Boot: "b1", Ifaces: map[string]IfState{"p0": {MTU: 1500}},
		Owned: map[string]OwnedAddr{d.Key(): {Preferred: 5, Valid: 10, At: baseTime, Boot: "b1"}}}
	if !expired(d, a) {
		t.Error("past its lifetime, this boot: expired")
	}
	a.Boot = "b2"
	if expired(d, a) {
		t.Error("after a reboot, it counts as expired")
	}
	a.Boot = "b1"
	d.Valid = 20
	if expired(d, a) {
		t.Error("with a new lifetime, it counts as expired")
	}
	d.Valid = 10
	a.Now = baseTime.Add(5 * time.Second)
	if expired(d, a) {
		t.Error("within its lifetime, it counts as expired")
	}
}

// A renamed tunnel whose record didn't catch up finds itself again, and says so.
func TestWireGuardFindsARenameThatWasntRecorded(t *testing.T) {
	s := &WireGuard{}
	st, err := s.Desired(tunnelEffective(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	d := st.(WGDesired)
	a := wgActualFrom(d)
	ap := a.Applied[idTunnel]
	ap.Name = "old0"
	a.Applied[idTunnel] = ap
	ops := s.Plan(d, a)
	if len(ops) != 1 || ops[0].Data.(wgAction).Do != "record" {
		t.Errorf("%+v", ops)
	}
}

// Renaming onto a name in use is refused, on either kind of link.
func TestRenameOntoANameInUse(t *testing.T) {
	d, s := vlanBox(t, 5, 1400)
	a := actualFrom(d)
	// The row's interface is on record as old0, and something else has the new name.
	l := a.Links["v5"]
	a.Links["old0"] = LinkInfo{Index: 77, Name: "old0", Kind: "vlan", MTU: 1400, Up: true, Parent: "eth0", Data: l.Data, Slave: l.Slave}
	o := a.Owned[idVLAN]
	o.Name = "old0"
	a.Owned[idVLAN] = o
	ops := s.Plan(d, a)
	if len(ops) != 1 || ops[0].Kind != "conflict" {
		t.Fatalf("%+v", ops)
	}
	// With the name free it's a rename, of the interface on record.
	delete(a.Links, "v5")
	ops = s.Plan(d, a)
	if len(ops) != 1 || ops[0].Kind != "update" || ops[0].Data.(linkAction).Old.Name != "old0" {
		t.Errorf("%+v", ops)
	}
	// Renamed, with the record behind: the record catches up, and nothing else happens.
	a = actualFrom(d)
	o = a.Owned[idVLAN]
	o.Name = "old0"
	a.Owned[idVLAN] = o
	ops = s.Plan(d, a)
	if len(ops) != 1 || ops[0].Data.(linkAction).Do != "record" {
		t.Errorf("%+v", ops)
	}
}

// What can't exist yet isn't planned, so a pass with nothing to do really does nothing.
func TestNothingIsPlannedForWhatCantExistYet(t *testing.T) {
	d, s := linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], "01J00000000000000000000020", map[string]any{"default-name": "gone0"}))
		b.Put("/interface/vlan", row(t, o["/interface/vlan"], idVLAN, map[string]any{"name": "v5", "vlan-id": 5, "parent": "gone0"}))
		b.Put("/interface/vlan", row(t, o["/interface/vlan"], "01J00000000000000000000021", map[string]any{"name": "v6", "vlan-id": 6, "parent": "v5"}))
		b.Put("/interface/bond", row(t, o["/interface/bond"], "01J00000000000000000000022", map[string]any{"name": "bd", "mode": "active-backup", "slaves": []any{"gone0"}}))
		b.Put("/interface/gre", row(t, o["/interface/gre"], "01J00000000000000000000023", map[string]any{"name": "gr", "remote-address": "192.0.2.1", "interface": "gone0"}))
	})
	a := &LinksActual{Links: map[string]LinkInfo{}, Eth: map[string]EthInfo{}, Owned: map[string]OwnedLink{}, Tables: map[string][]VLANEntry{}, FDB: map[string][]string{}, Ports: map[string]string{}, Members: map[string]string{}}
	var kinds []string
	for _, op := range s.Plan(d, a) {
		kinds = append(kinds, op.Kind+" "+op.Object)
		if strings.Contains(op.Object, "v5") || strings.Contains(op.Object, "v6") || strings.Contains(op.Object, "gone0") {
			t.Errorf("planned for what can't exist: %s", op)
		}
	}
	t.Log(kinds)
	// The bond and the GRE tunnel can be made. Once they are, nothing's left, and the missing
	// bind isn't a difference.
	for _, l := range d.Links {
		if l.Kind == "gre" || l.Kind == "bond" {
			data := map[uint16][]byte{}
			for _, at := range l.Attrs {
				if at.Ref == "" {
					data[at.ID] = at.Val
				}
			}
			a.Links[l.Name] = LinkInfo{Index: 50, Name: l.Name, Kind: l.Kind, MTU: l.MTU, Up: l.Up, MAC: l.MAC, Data: data, Slave: map[uint16][]byte{}}
			a.Owned[l.ID] = OwnedLink{Name: l.Name, Kind: l.Kind, Path: l.Path}
		}
	}
	if ops := s.Plan(d, a); len(ops) != 0 {
		t.Errorf("a settled box still plans: %+v", ops)
	}
	seen := false
	for _, dr := range verifyLinks(&d, a) {
		if dr.MustHold {
			t.Errorf("waiting is must-hold: %+v", dr)
		}
		seen = seen || dr.Got == "interface-missing"
	}
	if !seen {
		t.Error("nothing says what's waiting")
	}
}

// A rate is divided by the time between two readings, so each reading is stamped with when it was
// taken: peers read later than the links get their own stamp. With one shared stamp a slow read
// shows as a rate that is off by the delay (the cause of a flaky 2% rate test).
func TestSamplerStampsEachReadingWithItsOwnTime(t *testing.T) {
	s := newSampler(&Kernel{})
	at := baseTime
	// Peer counters rise 1000 bytes per true second; the second reading was taken 1 s later at
	// the peers' clock, though the links were stamped 40 ms earlier than that.
	s.observeAt(at, nil, at.Add(40*time.Millisecond), map[string]Counters{"k/x": {TxBytes: 0}})
	s.observeAt(at.Add(time.Second), nil, at.Add(1040*time.Millisecond), map[string]Counters{"k/x": {TxBytes: 1000}})
	if l, _ := s.peers["k/x"].latest(); l.TxBps != 8000 {
		t.Errorf("rate %d, want 8000 (counted over the peers' own 1 s)", l.TxBps)
	}
	// The control: stamped with the links' times only, the same counters read 4% too fast.
	s2 := newSampler(&Kernel{})
	s2.observeAt(at, nil, at, map[string]Counters{"k/x": {TxBytes: 0}})
	s2.observeAt(at.Add(time.Second), nil, at.Add(960*time.Millisecond), map[string]Counters{"k/x": {TxBytes: 1000}})
	if l, _ := s2.peers["k/x"].latest(); l.TxBps == 8000 {
		t.Error("a reading taken 40 ms early read as exact")
	}
}
