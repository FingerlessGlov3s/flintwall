package netdev

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
)

// WGPeerSpec is one peer as the config wants it. Secrets are references: they're only
// resolved inside Apply.
type WGPeerSpec struct {
	ID, Name, PublicKey string
	EndpointHost        string
	EndpointPort        int
	Responder           bool
	Allowed             []string
	PSKRef              string
	Keepalive           int
	Refresh             string
	RefreshEvery        time.Duration
	StaleAfter          time.Duration
}

// configuredEndpoint is what the row says, not what the kernel has. WireGuard roams, so
// the two may differ with nothing wrong. Only a change in this is a reason to write.
func (p *WGPeerSpec) configuredEndpoint() string {
	if p.Responder || p.EndpointHost == "" {
		return ""
	}
	return p.EndpointHost + "|" + strconv.Itoa(p.EndpointPort)
}

// offLookupEvery is how often a peer with endpoint-refresh off is checked for having no endpoint
// at all. Off means never look again once it has one, not never look.
const offLookupEvery = 10 * time.Second

// refreshEvery is how often a peer's hostname is looked up.
func refreshEvery(p *WGPeerSpec) time.Duration {
	if p.Refresh == "no" && p.RefreshEvery < offLookupEvery {
		return offLookupEvery
	}
	return p.RefreshEvery
}

// lookupWanted says whether a peer's name is to be looked up now, given the endpoint the kernel
// holds and the last handshake. A peer set to off is only looked up while it has no endpoint.
func lookupWanted(p *WGPeerSpec, endpoint string, handshake, now time.Time) bool {
	switch p.Refresh {
	case "no":
		return endpoint == ""
	case "stale":
		// a working tunnel is left alone, even if DNS has changed
		return handshake.IsZero() || now.Sub(handshake) >= p.StaleAfter
	}
	return true
}

// peerEndpoint is the address to program for a peer: its own, or a hostname's answer from the
// cache. It never looks a name up: that is Prepare's job, once, so a name with no answer can't
// hold an apply up. A name with no answer yet leaves the peer learning from its first
// valid packet, and the resolver writes the endpoint when one comes.
func peerEndpoint(p *WGPeerSpec, cached func(host string) (string, bool)) *net.UDPAddr {
	if p.Responder || p.EndpointHost == "" {
		return nil
	}
	host := p.EndpointHost
	if ipBytes(host) == nil {
		a, ok := cached(host)
		if !ok {
			return nil
		}
		host = a
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil
	}
	return &net.UDPAddr{IP: ip, Port: p.EndpointPort}
}

// WGTunnelSpec is one tunnel as the config wants it.
type WGTunnelSpec struct {
	ID, Name string
	Up       bool
	MTU      int
	Alias    string
	Port     int
	KeyRef   string
	FwMark   int
	Peers    []WGPeerSpec
}

// WGDesired is what the config wants of WireGuard.
type WGDesired struct{ Tunnels []WGTunnelSpec }

// WGPeerInfo is one peer as the kernel has it. The preshared key isn't here: only a keyed
// hash of it, taken as it was read, and the key itself dropped.
type WGPeerInfo struct {
	Endpoint  string
	Allowed   []string
	Keepalive int
	HasPSK    bool
	PSKHash   string
	Handshake time.Time
	Rx, Tx    int64
}

// WGDevice is one tunnel as the kernel has it.
type WGDevice struct {
	Link      LinkInfo
	Port      int
	FwMark    int
	PublicKey string
	Peers     map[string]WGPeerInfo
}

// WGApplied is what was last written, on record because the kernel can't be asked: it
// can't say which reference a key came from, and what it reports as an endpoint may be
// where the peer roamed to.
type WGApplied struct {
	Name      string                   `json:"name"`
	KeyRef    string                   `json:"key-ref,omitempty"`
	PublicKey string                   `json:"public-key,omitempty"`
	Peers     map[string]WGPeerApplied `json:"peers,omitempty"`
}

// WGPeerApplied is what was last written for one peer.
type WGPeerApplied struct {
	Endpoint string `json:"endpoint,omitempty"`
	PSKRef   string `json:"psk-ref,omitempty"`
	PSKHash  string `json:"psk-hash,omitempty"`
}

// WGActual is what the kernel holds, and what's on record.
type WGActual struct {
	Devices map[string]WGDevice
	Links   map[string]LinkInfo
	Applied map[string]WGApplied // by row id
}

// WireGuard reconciles tunnels, per peer. It never makes or changes a route: allowed
// addresses stay in the tunnel, by the owner's decision (D-44).
type WireGuard struct {
	k    *Kernel
	last atomic.Pointer[WGDesired]
}

// Name implements recon.Subsystem.
func (s *WireGuard) Name() string { return "wireguard" }

// DependsOn implements recon.Subsystem.
func (s *WireGuard) DependsOn() []string { return []string{"links"} }

// Before implements recon.Preceder: a shaper on a tunnel goes on the interface this makes, so the
// tunnel is made first. Otherwise, on the commit that adds both, the shaper found no interface and
// waited, the tunnel came up after it with no qdisc, and the commit's check reverted it.
func (s *WireGuard) Before() []string { return []string{"qos"} }

// Desired implements recon.Subsystem. It's pure.
func (s *WireGuard) Desired(e *schema.Effective) (recon.State, error) {
	var d WGDesired
	byID := map[string]int{}
	ports := map[int]string{}
	for _, r := range e.Rows(iface.WireGuard.Path) {
		t := WGTunnelSpec{ID: r.ID, Name: r.Get("name").Str(), Up: r.Enabled(), MTU: int(r.Get("mtu").Int()),
			Alias: comment(r), KeyRef: r.Get("private-key").Str()}
		if p := r.Get("listen-port"); p.IsWord("auto") {
			n, _ := e.ID(schema.PoolWGPort, r.ID)
			t.Port = int(n)
		} else {
			t.Port = int(p.Int())
		}
		if t.Port != 0 {
			if other, dup := ports[t.Port]; dup {
				return nil, fmt.Errorf("tunnels %s and %s would both listen on port %d", other, t.Name, t.Port)
			}
			ports[t.Port] = t.Name
		}
		if m := r.Get("fwmark"); !m.IsWord("none") {
			t.FwMark = int(m.Int())
		}
		byID[r.ID] = len(d.Tunnels)
		d.Tunnels = append(d.Tunnels, t)
	}
	for _, r := range e.Rows(iface.WireGuardPeer.Path) {
		i, ok := byID[r.Get("interface").Str()]
		if !ok || !r.Enabled() {
			continue // a disabled peer isn't in the kernel, and the others aren't touched
		}
		every, _ := schema.ParseDuration(r.Get("endpoint-refresh-interval").Str())
		stale, _ := schema.ParseDuration(r.Get("endpoint-stale-after").Str())
		allowed := strList(r.Get("allowed-address"))
		slices.Sort(allowed)
		d.Tunnels[i].Peers = append(d.Tunnels[i].Peers, WGPeerSpec{
			ID: r.ID, Name: r.Get("name").Str(), PublicKey: r.Get("public-key").Str(),
			EndpointHost: r.Get("endpoint-address").Str(), EndpointPort: int(r.Get("endpoint-port").Int()),
			Responder: r.Get("responder").Bool(), Allowed: allowed, PSKRef: r.Get("preshared-key").Str(),
			Keepalive: int(r.Get("persistent-keepalive").Int()),
			Refresh:   r.Get("endpoint-refresh").Str(), RefreshEvery: every, StaleAfter: stale,
		})
	}
	return d, nil
}

// wgAction tells Apply what to do.
type wgAction struct {
	Do     string // ensure, create, link, key, device, peer-add, peer-update, peer-replace, peer-remove, remove
	Tunnel WGTunnelSpec
	Peer   WGPeerSpec
	Pub    string
	// What an update changes. Nothing else is sent, so what's unchanged is untouched:
	// a roamed endpoint, in particular.
	Endpoint, AllowedIPs, Keepalive, PSK bool
	Changes                              []change
	Old                                  LinkInfo
	Name                                 string
	// To is the row a handover gives the record of Tunnel's row to.
	To string
}

func wgObject(name string) string { return "wireguard " + name }

func peerObject(t, pub string) string {
	if len(pub) > 8 {
		pub = pub[:8]
	}
	return "peer " + pub + " on " + t
}

// Plan implements recon.Subsystem. A commit that doesn't touch WireGuard makes no calls
// to it (R-01).
func (s *WireGuard) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(WGDesired)
	if actual == nil {
		var out []recon.Op
		for _, t := range d.Tunnels {
			out = append(out, recon.Op{Kind: "ensure", Object: wgObject(t.Name), Scope: scope(t.Name), Impact: schema.Live, Data: wgAction{Do: "ensure", Tunnel: t}})
		}
		return out
	}
	return planWG(&d, actual.(*WGActual))
}

func planWG(d *WGDesired, a *WGActual) []recon.Op {
	var out, removals []recon.Op
	out, a = wgHandovers(d, a)
	wanted := map[string]bool{}
	for i := range d.Tunnels {
		t := &d.Tunnels[i]
		wanted[t.ID] = true
		ap, onRecord := a.Applied[t.ID]
		name := t.Name
		if onRecord && ap.Name != "" {
			name = ap.Name // a rename is found by row id
		}
		dev, there := a.Devices[name]
		if !there && name != t.Name {
			// A rename happened, and something stopped the record being written after it.
			if dev, there = a.Devices[t.Name]; there {
				out = append(out, recon.Op{Kind: "update", Object: wgObject(t.Name), Detail: "the record of its name", Impact: schema.Live, Data: wgAction{Do: "record", Tunnel: *t}})
			}
		}
		if other, taken := a.Links[t.Name]; there && dev.Link.Name != t.Name && taken && other.Index != dev.Link.Index {
			out = append(out, recon.Op{Kind: "conflict", Object: wgObject(t.Name), Detail: "it can't be renamed to " + t.Name + ", as another interface has that name", Impact: schema.Flap, Data: wgAction{Do: "conflict", Tunnel: *t}})
			continue
		}
		if !there {
			if _, taken := a.Links[t.Name]; taken {
				out = append(out, recon.Op{Kind: "conflict", Object: wgObject(t.Name), Detail: "an interface of this name exists and isn't a WireGuard tunnel", Impact: schema.Flap, Data: wgAction{Do: "conflict", Tunnel: *t}})
				continue
			}
			out = append(out, recon.Op{Kind: "create", Object: wgObject(t.Name), Scope: scope(t.Name), Impact: schema.Live, Makes: appearsOn(t.Name), Data: wgAction{Do: "create", Tunnel: *t}})
			continue
		}
		out = append(out, planTunnel(t, &dev, &ap)...)
	}
	for id, ap := range a.Applied {
		if wanted[id] {
			continue
		}
		if _, there := a.Devices[ap.Name]; !there {
			removals = append(removals, recon.Op{Kind: "forget", Object: wgObject(ap.Name), Remove: true, Impact: schema.Live, Data: wgAction{Do: "forget", Tunnel: WGTunnelSpec{ID: id, Name: ap.Name}}})
			continue
		}
		removals = append(removals, recon.Op{Kind: "remove", Object: wgObject(ap.Name), Scope: scope(ap.Name), Remove: true, Impact: schema.Recreate, Destroys: destroysOn(ap.Name), Data: wgAction{Do: "remove", Tunnel: WGTunnelSpec{ID: id, Name: ap.Name}}})
	}
	sort.Slice(removals, func(i, j int) bool { return removals[i].Object < removals[j].Object })
	return append(out, removals...)
}

// wgHandovers moves the record of a tunnel whose row is gone to a new row, with no record of its own, for the
// tunnel of the same name: one commit that removes a tunnel's row and adds another of its name, as a restore
// of another box's export does. Without it the old record's removal deleted the tunnel after the new row had
// found it by name and keyed it (A-5713, MCP-25). With the record, the new row's plan also sees the peers the
// old row wrote, so one it no longer wants is removed. It returns the ops that move the records, first in the
// plan, and the actual state as the plan should see it; a itself is not changed.
func wgHandovers(d *WGDesired, a *WGActual) ([]recon.Op, *WGActual) {
	ids := make([]string, len(d.Tunnels))
	for i := range d.Tunnels {
		ids[i] = d.Tunnels[i].ID
	}
	hs := handoverPairs(a.Applied, ids, func(_ string, ap WGApplied, i int) bool {
		t := &d.Tunnels[i]
		_, there := a.Devices[t.Name]
		return there && ap.Name == t.Name
	})
	if len(hs) == 0 {
		return nil, a
	}
	var ops []recon.Op
	for _, h := range hs {
		t := d.Tunnels[h.At]
		ops = append(ops, recon.Op{Kind: "update", Object: wgObject(t.Name), Scope: scope(t.Name), Detail: "takes over the tunnel from the row it replaces, which leaves it in place", Impact: schema.Live,
			Data: wgAction{Do: "handover", Tunnel: WGTunnelSpec{ID: h.From, Name: t.Name}, To: h.To}})
	}
	b := *a
	b.Applied = handedOver(a.Applied, hs)
	return ops, &b
}

func planTunnel(t *WGTunnelSpec, dev *WGDevice, ap *WGApplied) []recon.Op {
	var out []recon.Op
	obj := wgObject(t.Name)
	var cs []change
	if dev.Link.Name != t.Name {
		cs = append(cs, change{What: "name", Field: "name", From: dev.Link.Name, To: t.Name})
	}
	if dev.Link.MTU != t.MTU {
		cs = append(cs, change{What: "mtu", Field: "mtu", From: strconv.Itoa(dev.Link.MTU), To: strconv.Itoa(t.MTU)})
	}
	if dev.Link.Alias != t.Alias {
		cs = append(cs, change{What: "alias", Field: "comment", From: dev.Link.Alias, To: t.Alias})
	}
	if len(cs) > 0 {
		out = append(out, recon.Op{Kind: "update", Object: obj, Scope: scope(t.Name), Detail: describeChanges(cs), Impact: changesImpact(iface.WireGuard.Path, cs),
			Data: wgAction{Do: "link", Tunnel: *t, Changes: cs, Old: dev.Link}})
	}
	// A key on record whose public half isn't what the kernel has means it was changed
	// behind Flintwall's back, so it counts as not written.
	keyOK := ap.KeyRef == t.KeyRef && ap.PublicKey != "" && ap.PublicKey == dev.PublicKey
	if !keyOK && t.KeyRef != "" {
		out = append(out, recon.Op{Kind: "update", Object: obj, Detail: "private key, which makes every peer handshake again", Impact: schema.Flap, Data: wgAction{Do: "key", Tunnel: *t}})
	}
	if t.Port != 0 && dev.Port != t.Port || t.FwMark != dev.FwMark {
		out = append(out, recon.Op{Kind: "update", Object: obj, Detail: fmt.Sprintf("listen-port %d, fwmark %d", t.Port, t.FwMark), Impact: schema.Live, Data: wgAction{Do: "device", Tunnel: *t}})
	}
	seen := map[string]bool{}
	for i := range t.Peers {
		p := &t.Peers[i]
		seen[p.PublicKey] = true
		info, there := dev.Peers[p.PublicKey]
		pa, recorded := ap.Peers[p.PublicKey]
		if !there {
			out = append(out, recon.Op{Kind: "create", Object: peerObject(t.Name, p.PublicKey), Impact: schema.Peer, Data: wgAction{Do: "peer-add", Tunnel: *t, Peer: *p, Pub: p.PublicKey}})
			continue
		}
		// WireGuard has no call that clears a peer's endpoint, and an update with none leaves the
		// one it has, so a peer that had an endpoint written and now has none (responder, or the
		// address taken off) is removed and added again, which ends its session.
		if recorded && pa.Endpoint != "" && p.configuredEndpoint() == "" {
			out = append(out, recon.Op{Kind: "update", Object: peerObject(t.Name, p.PublicKey), Detail: "endpoint taken off: the peer is added again, and its session ends", Impact: schema.Peer,
				Data: wgAction{Do: "peer-replace", Tunnel: *t, Peer: *p, Pub: p.PublicKey}})
			continue
		}
		a := wgAction{Do: "peer-update", Tunnel: *t, Peer: *p, Pub: p.PublicKey}
		var what []string
		if !recorded || pa.Endpoint != p.configuredEndpoint() {
			a.Endpoint = true
			what = append(what, "endpoint")
		}
		if !slices.Equal(info.Allowed, p.Allowed) {
			a.AllowedIPs = true
			what = append(what, "allowed-address")
		}
		if info.Keepalive != p.Keepalive {
			a.Keepalive = true
			what = append(what, "persistent-keepalive")
		}
		if pskDiffers(p, pa, info) {
			a.PSK = true
			what = append(what, "preshared-key")
		}
		if len(what) > 0 {
			out = append(out, recon.Op{Kind: "update", Object: peerObject(t.Name, p.PublicKey), Detail: strings.Join(what, ", "), Impact: schema.Peer, Data: a})
		}
	}
	// A peer on record and no longer wanted goes. One that isn't on record is someone
	// else's, and stays: reported, not touched.
	for pub := range ap.Peers {
		if _, there := dev.Peers[pub]; there && !seen[pub] {
			out = append(out, recon.Op{Kind: "remove", Object: peerObject(t.Name, pub), Impact: schema.Peer, Data: wgAction{Do: "peer-remove", Tunnel: *t, Pub: pub}})
		} else if !there && !seen[pub] {
			out = append(out, recon.Op{Kind: "forget", Object: peerObject(t.Name, pub), Impact: schema.Live, Data: wgAction{Do: "peer-forget", Tunnel: *t, Pub: pub}})
		}
	}
	if dev.Link.Up != t.Up {
		out = append(out, recon.Op{Kind: "update", Object: obj, Scope: scope(t.Name), Detail: fmt.Sprintf("up %v to %v", dev.Link.Up, t.Up), Impact: schema.Flap, Data: wgAction{Do: "link", Tunnel: *t, Changes: []change{{What: "up", Field: "disabled"}}}})
	}
	return out
}

// pskDiffers compares by what was written and by a keyed hash of what's in the kernel,
// so a key changed by hand shows, with no key held anywhere outside Apply.
func pskDiffers(p *WGPeerSpec, pa WGPeerApplied, info WGPeerInfo) bool {
	if p.PSKRef == "" {
		return info.HasPSK
	}
	return pa.PSKRef != p.PSKRef || !info.HasPSK || pa.PSKHash != info.PSKHash
}

// Check implements recon.Subsystem.
func (s *WireGuard) Check(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		if a, ok := op.Data.(wgAction); ok && a.Do == "conflict" {
			return fmt.Errorf("%s: %s", op.Object, op.Detail)
		}
	}
	return nil
}

// Verify implements recon.Subsystem. A tunnel's state is must-hold.
func (s *WireGuard) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	d := desired.(WGDesired)
	s.last.Store(&d)
	got, err := s.Actual(ctx)
	if err != nil {
		return []recon.Drift{{Object: "wireguard", Field: "read", Want: "readable", Got: err.Error(), MustHold: true}}
	}
	return verifyWG(&d, got.(*WGActual))
}

func verifyWG(d *WGDesired, a *WGActual) []recon.Drift {
	var out []recon.Drift
	for i := range d.Tunnels {
		t := &d.Tunnels[i]
		dev, ok := a.Devices[t.Name]
		obj := wgObject(t.Name)
		if !ok {
			out = append(out, recon.Drift{Object: obj, Field: "exists", Want: "present", Got: "missing", MustHold: true})
			continue
		}
		if dev.Link.MTU != t.MTU {
			out = append(out, recon.Drift{Object: obj, Field: "mtu", Want: strconv.Itoa(t.MTU), Got: strconv.Itoa(dev.Link.MTU), MustHold: true})
		}
		if dev.Link.Up != t.Up {
			out = append(out, recon.Drift{Object: obj, Field: "up", Want: strconv.FormatBool(t.Up), Got: strconv.FormatBool(dev.Link.Up), MustHold: true})
		}
		if t.Port != 0 && dev.Port != t.Port {
			out = append(out, recon.Drift{Object: obj, Field: "listen-port", Want: strconv.Itoa(t.Port), Got: strconv.Itoa(dev.Port), MustHold: true})
		}
		if dev.FwMark != t.FwMark {
			out = append(out, recon.Drift{Object: obj, Field: "fwmark", Want: strconv.Itoa(t.FwMark), Got: strconv.Itoa(dev.FwMark), MustHold: true})
		}
		ap := a.Applied[t.ID]
		if t.KeyRef != "" && (ap.PublicKey == "" || ap.PublicKey != dev.PublicKey) {
			out = append(out, recon.Drift{Object: obj, Field: "private-key", Want: "as configured", Got: "differs", MustHold: true})
		}
		wantPeer := map[string]bool{}
		for j := range t.Peers {
			p := &t.Peers[j]
			wantPeer[p.PublicKey] = true
			info, there := dev.Peers[p.PublicKey]
			po := peerObject(t.Name, p.PublicKey)
			if !there {
				out = append(out, recon.Drift{Object: po, Field: "exists", Want: "present", Got: "missing", MustHold: true})
				continue
			}
			if p.EndpointHost != "" && !p.Responder && info.Endpoint == "" {
				// Not must-hold: the peer can still be reached from the far end, and the resolver
				// writes the endpoint when the name answers. But it is said.
				out = append(out, recon.Drift{Object: po, Field: "endpoint", Want: p.EndpointHost + ":" + strconv.Itoa(p.EndpointPort), Got: "not programmed: the name has no answer yet"})
			}
			if !slices.Equal(info.Allowed, p.Allowed) {
				out = append(out, recon.Drift{Object: po, Field: "allowed-address", Want: strings.Join(p.Allowed, ","), Got: strings.Join(info.Allowed, ","), MustHold: true})
			}
			if info.Keepalive != p.Keepalive {
				out = append(out, recon.Drift{Object: po, Field: "persistent-keepalive", Want: strconv.Itoa(p.Keepalive), Got: strconv.Itoa(info.Keepalive), MustHold: true})
			}
			if pskDiffers(p, ap.Peers[p.PublicKey], info) {
				out = append(out, recon.Drift{Object: po, Field: "preshared-key", Want: "as configured", Got: "differs", MustHold: true})
			}
		}
	}
	return out
}

// Foreign implements recon.ForeignReporter: peers on a tunnel that nobody configured, and
// tunnels nobody made.
func (s *WireGuard) Foreign(ctx context.Context, desired recon.State) []recon.Drift {
	got, err := s.Actual(ctx)
	if err != nil {
		return nil
	}
	a := got.(*WGActual)
	d, _ := desired.(WGDesired)
	var out []recon.Drift
	mine := map[string]*WGTunnelSpec{}
	for i := range d.Tunnels {
		mine[d.Tunnels[i].Name] = &d.Tunnels[i]
	}
	for n, dev := range a.Devices {
		t := mine[n]
		if t == nil {
			out = append(out, recon.Drift{Object: wgObject(n), Field: "exists", Want: "not in the config", Got: "present"})
			continue
		}
		for pub := range dev.Peers {
			if !slices.ContainsFunc(t.Peers, func(p WGPeerSpec) bool { return p.PublicKey == pub }) {
				out = append(out, recon.Drift{Object: peerObject(n, pub), Field: "exists", Want: "not in the config", Got: "present"})
			}
		}
	}
	return out
}

// clientConfig writes a config for a peer's far end, in the form WireGuard's own tools read,
// from the row's client settings and this tunnel's public key. The far end's private key is left
// for it to put in, as Flintwall never has it, and so is any preshared key.
func clientConfig(r schema.EffRow, tunnelPublic string) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = <the far end's private key>\n")
	if v := strList(r.Get("client-address")); len(v) > 0 {
		b.WriteString("Address = " + strings.Join(v, ", ") + "\n")
	}
	if v := strList(r.Get("client-dns")); len(v) > 0 {
		b.WriteString("DNS = " + strings.Join(v, ", ") + "\n")
	}
	if v := r.Get("client-listen-port"); !v.IsZero() {
		b.WriteString("ListenPort = " + v.String() + "\n")
	}
	b.WriteString("\n[Peer]\n")
	b.WriteString("PublicKey = " + tunnelPublic + "\n")
	if v := r.Get("client-endpoint").Str(); v != "" {
		b.WriteString("Endpoint = " + v + "\n")
	}
	b.WriteString("AllowedIPs = " + strings.Join(strList(r.Get("client-allowed-address")), ", ") + "\n")
	if v := r.Get("client-keepalive").Int(); v > 0 {
		b.WriteString("PersistentKeepalive = " + strconv.FormatInt(v, 10) + "\n")
	}
	return b.String()
}
