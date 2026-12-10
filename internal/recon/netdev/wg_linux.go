//go:build linux

package netdev

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"flintwall.org/flintwall/internal/recon"
)

func (k *Kernel) pskHash(psk wgtypes.Key) string {
	salt := ""
	k.read(func(st *record) { salt = st.Salt })
	m := hmac.New(sha256.New, []byte(salt))
	m.Write(psk[:])
	return hex.EncodeToString(m.Sum(nil))
}

// readWG reads every WireGuard device. The private key the kernel returns is cleared
// straight away, and a preshared key is reduced to a keyed hash and then cleared, so no read
// leaves a key on the heap.
func (k *Kernel) readWG(links map[string]LinkInfo) (map[string]WGDevice, error) {
	out := map[string]WGDevice{}
	found := false
	for _, l := range links {
		if l.Kind == "wireguard" {
			found = true
		}
	}
	if !found {
		return out, nil
	}
	c, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	for n, l := range links {
		if l.Kind != "wireguard" {
			continue
		}
		dev, err := c.Device(n)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", n, err)
		}
		defer clearWGKeys(dev)
		d := WGDevice{Link: l, Port: dev.ListenPort, FwMark: dev.FirewallMark, Peers: map[string]WGPeerInfo{}}
		if dev.PublicKey != (wgtypes.Key{}) {
			d.PublicKey = dev.PublicKey.String()
		}
		for i := range dev.Peers {
			p := &dev.Peers[i]
			info := WGPeerInfo{Keepalive: int(p.PersistentKeepaliveInterval / time.Second), Handshake: p.LastHandshakeTime, Rx: p.ReceiveBytes, Tx: p.TransmitBytes}
			if p.Endpoint != nil {
				info.Endpoint = p.Endpoint.String()
			}
			if p.PresharedKey != (wgtypes.Key{}) {
				info.HasPSK = true
				info.PSKHash = k.pskHash(p.PresharedKey)
			}
			for _, a := range p.AllowedIPs {
				info.Allowed = append(info.Allowed, a.String())
			}
			slices.Sort(info.Allowed)
			d.Peers[p.PublicKey.String()] = info
		}
		out[n] = d
	}
	return out, nil
}

// clearWGKeys zeroes the keys of a device the kernel returned, in place.
func clearWGKeys(dev *wgtypes.Device) {
	dev.PrivateKey = wgtypes.Key{}
	for i := range dev.Peers {
		dev.Peers[i].PresharedKey = wgtypes.Key{}
	}
}

// Actual implements recon.Subsystem.
func (s *WireGuard) Actual(context.Context) (recon.State, error) {
	links, err := readLinks()
	if err != nil {
		return nil, err
	}
	devs, err := s.k.readWG(links)
	if err != nil {
		return nil, err
	}
	a := &WGActual{Devices: devs, Links: links, Applied: map[string]WGApplied{}}
	s.k.read(func(st *record) {
		for id, ap := range st.WG {
			a.Applied[id] = ap
		}
	})
	return a, nil
}

// Apply implements recon.Subsystem. Each peer change is its own Config with ReplacePeers
// off, naming only that peer and only what changed. Secrets are resolved here, and
// nowhere else.
func (s *WireGuard) Apply(ctx context.Context, ops []recon.Op) error {
	c, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("opening wireguard: %w", err)
	}
	defer c.Close()
	for _, op := range ops {
		if err := ctx.Err(); err != nil {
			return err
		}
		a, ok := op.Data.(wgAction)
		if !ok {
			return fmt.Errorf("%s: not a wireguard op", op.Object)
		}
		if err := s.applyOne(ctx, c, a); err != nil {
			return fmt.Errorf("%s: %w", op.Object, err)
		}
	}
	return nil
}

func (s *WireGuard) applyOne(ctx context.Context, c *wgctrl.Client, a wgAction) error {
	switch a.Do {
	case "conflict":
		return errors.New("an interface of this name exists and isn't a WireGuard tunnel")
	case "ensure":
		got, err := s.Actual(ctx)
		if err != nil {
			return err
		}
		for _, op := range planWG(&WGDesired{Tunnels: []WGTunnelSpec{a.Tunnel}}, onlyTunnel(got.(*WGActual), a.Tunnel.ID)) {
			if err := s.applyOne(ctx, c, op.Data.(wgAction)); err != nil {
				return err
			}
		}
		return nil
	case "create":
		return s.create(ctx, c, a.Tunnel)
	case "link":
		return s.applyLink(a)
	case "record":
		return s.record(a.Tunnel.ID, func(ap *WGApplied) { ap.Name = a.Tunnel.Name })
	case "key":
		return s.setKey(c, a.Tunnel)
	case "device":
		return s.setDevice(c, a.Tunnel)
	case "peer-add":
		return s.addPeer(ctx, c, a.Tunnel, a.Peer)
	case "peer-update":
		return s.updatePeer(ctx, c, a)
	case "peer-replace":
		pub, err := wgtypes.ParseKey(a.Pub)
		if err != nil {
			return err
		}
		if err := c.ConfigureDevice(a.Tunnel.Name, wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: pub, Remove: true}}}); err != nil {
			return err
		}
		return s.addPeer(ctx, c, a.Tunnel, a.Peer)
	case "peer-remove":
		pub, err := wgtypes.ParseKey(a.Pub)
		if err != nil {
			return err
		}
		if err := c.ConfigureDevice(a.Tunnel.Name, wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: pub, Remove: true}}}); err != nil {
			return err
		}
		return s.record(a.Tunnel.ID, func(ap *WGApplied) { delete(ap.Peers, a.Pub) })
	case "peer-forget":
		return s.record(a.Tunnel.ID, func(ap *WGApplied) { delete(ap.Peers, a.Pub) })
	case "remove":
		links, err := readLinks()
		if err != nil {
			return err
		}
		if l, ok := links[a.Tunnel.Name]; ok {
			if err := deleteLink(l.Index); err != nil {
				return err
			}
		}
		return s.k.update(func(st *record) { delete(st.WG, a.Tunnel.ID) })
	case "forget":
		return s.k.update(func(st *record) { delete(st.WG, a.Tunnel.ID) })
	case "handover":
		// The tunnel stays as it is; only its record moves to the row that stands for it now. A record the new
		// row has by now is its own, and is kept (A-5713).
		return s.k.update(func(st *record) {
			ap, ok := st.WG[a.Tunnel.ID]
			if !ok {
				return
			}
			if _, has := st.WG[a.To]; !has {
				st.WG[a.To] = ap
			}
			delete(st.WG, a.Tunnel.ID)
		})
	}
	return fmt.Errorf("unknown action %s", a.Do)
}

func onlyTunnel(a *WGActual, id string) *WGActual {
	out := *a
	out.Applied = map[string]WGApplied{}
	if ap, ok := a.Applied[id]; ok {
		out.Applied[id] = ap
	}
	return &out
}

func (s *WireGuard) record(id string, f func(*WGApplied)) error {
	return s.k.update(func(st *record) {
		ap := st.WG[id]
		if ap.Peers == nil {
			ap.Peers = map[string]WGPeerApplied{}
		}
		f(&ap)
		st.WG[id] = ap
	})
}

func (s *WireGuard) create(ctx context.Context, c *wgctrl.Client, t WGTunnelSpec) error {
	links, err := readLinks()
	if err != nil {
		return err
	}
	if err := s.record(t.ID, func(ap *WGApplied) { ap.Name = t.Name }); err != nil {
		return err
	}
	spec := LinkSpec{Name: t.Name, Kind: "wireguard", MTU: t.MTU, Alias: t.Alias}
	if err := createLink(spec, links); err != nil {
		return fmt.Errorf("%w (is the wireguard module loaded?)", err)
	}
	if t.KeyRef != "" {
		if err := s.setKey(c, t); err != nil {
			return err
		}
	}
	if err := s.setDevice(c, t); err != nil {
		return err
	}
	for _, p := range t.Peers {
		if err := s.addPeer(ctx, c, t, p); err != nil {
			return err
		}
	}
	if !t.Up {
		return nil
	}
	links, err = readLinks()
	if err != nil {
		return err
	}
	return setFlags(links[t.Name].Index, true)
}

func (s *WireGuard) applyLink(a wgAction) error {
	links, err := readLinks()
	if err != nil {
		return err
	}
	t := a.Tunnel
	// The link the plan looked at, by its name then. The new name might be someone else's.
	cur, ok := links[a.Old.Name]
	if !ok {
		if cur, ok = links[t.Name]; !ok {
			return errWaiting
		}
	}
	for _, c := range a.Changes {
		switch c.What {
		case "name":
			if err := rename(cur, t.Name); err != nil {
				return err
			}
			if err := s.record(t.ID, func(ap *WGApplied) { ap.Name = t.Name }); err != nil {
				return err
			}
		case "mtu":
			// Only IFLA_MTU. The tunnel isn't recreated, and no peer is reset.
			if err := sendLink(cur.Index, 0, nl.NewRtAttr(unix.IFLA_MTU, u32(int64(t.MTU)))); err != nil {
				return fmt.Errorf("setting mtu %d: %w", t.MTU, err)
			}
		case "alias":
			if err := sendLink(cur.Index, 0, nl.NewRtAttr(unix.IFLA_IFALIAS, []byte(t.Alias))); err != nil {
				return err
			}
		case "up":
			if err := setFlags(cur.Index, t.Up); err != nil {
				return err
			}
		}
	}
	return nil
}

// resolveKey reads a key through the store. The plain value lives only as long as this
// call and its caller.
func (s *WireGuard) resolveKey(ref string) (wgtypes.Key, error) {
	plain, err := s.k.secrets.Get(ref)
	if err != nil {
		return wgtypes.Key{}, errors.New("the secret store can't give up this key")
	}
	k, err := decodeKey(plain)
	clear(plain)
	return k, err
}

func (s *WireGuard) setKey(c *wgctrl.Client, t WGTunnelSpec) error {
	key, err := s.resolveKey(t.KeyRef)
	if err != nil {
		return err
	}
	defer clear(key[:])
	pub := key.PublicKey().String()
	for _, p := range t.Peers {
		if p.PublicKey == pub {
			// The kernel silently ignores such a peer, and the catalogue makes this an
			// error. It can only be known here, as only Apply may look inside a secret.
			return errors.New("the tunnel's own public key is also one of its peers")
		}
	}
	// A key the kernel already has isn't written, since writing it, even unchanged,
	// would be a write, and a new key expires every peer's session.
	if dev, err := c.Device(t.Name); err == nil && dev.PublicKey.String() == pub {
		return s.record(t.ID, func(ap *WGApplied) { ap.KeyRef, ap.PublicKey = t.KeyRef, pub })
	}
	if err := c.ConfigureDevice(t.Name, wgtypes.Config{PrivateKey: &key}); err != nil {
		return err
	}
	return s.record(t.ID, func(ap *WGApplied) { ap.KeyRef, ap.PublicKey = t.KeyRef, pub })
}

func (s *WireGuard) setDevice(c *wgctrl.Client, t WGTunnelSpec) error {
	cfg := wgtypes.Config{FirewallMark: &t.FwMark}
	if t.Port != 0 {
		cfg.ListenPort = &t.Port
	}
	return c.ConfigureDevice(t.Name, cfg)
}

// endpointFor gives the address to program for a peer, from the cache alone (see peerEndpoint).
func (s *WireGuard) endpointFor(_ context.Context, p *WGPeerSpec) *net.UDPAddr {
	return peerEndpoint(p, s.k.dns.Addr)
}

func (s *WireGuard) peerConfig(ctx context.Context, p *WGPeerSpec, update, endpoint, allowed, keepalive, psk bool) (wgtypes.PeerConfig, WGPeerApplied, error) {
	var out WGPeerApplied
	pub, err := wgtypes.ParseKey(p.PublicKey)
	if err != nil {
		return wgtypes.PeerConfig{}, out, err
	}
	cfg := wgtypes.PeerConfig{PublicKey: pub, UpdateOnly: update}
	if endpoint {
		cfg.Endpoint = s.endpointFor(ctx, p)
	}
	if allowed {
		cfg.ReplaceAllowedIPs = true
		for _, a := range p.Allowed {
			_, n, err := net.ParseCIDR(a)
			if err != nil {
				return cfg, out, err
			}
			cfg.AllowedIPs = append(cfg.AllowedIPs, *n)
		}
	}
	if keepalive {
		d := time.Duration(p.Keepalive) * time.Second
		cfg.PersistentKeepaliveInterval = &d
	}
	if psk {
		var key wgtypes.Key
		if p.PSKRef != "" {
			if key, err = s.resolveKey(p.PSKRef); err != nil {
				return cfg, out, err
			}
		}
		cfg.PresharedKey = &key
		out.PSKRef = p.PSKRef
		if p.PSKRef != "" {
			out.PSKHash = s.k.pskHash(key)
		}
	}
	return cfg, out, nil
}

func (s *WireGuard) addPeer(ctx context.Context, c *wgctrl.Client, t WGTunnelSpec, p WGPeerSpec) error {
	if dev, err := c.Device(t.Name); err == nil && dev.PublicKey.String() == p.PublicKey {
		return errors.New("the tunnel's own public key is also one of its peers, which the kernel would silently ignore")
	}
	cfg, ap, err := s.peerConfig(ctx, &p, false, true, true, true, true)
	if err != nil {
		return err
	}
	defer clearPSK(&cfg)
	ap.Endpoint = p.configuredEndpoint()
	if err := s.record(t.ID, func(a *WGApplied) { a.Peers[p.PublicKey] = ap }); err != nil {
		return err
	}
	return c.ConfigureDevice(t.Name, wgtypes.Config{Peers: []wgtypes.PeerConfig{cfg}})
}

func (s *WireGuard) updatePeer(ctx context.Context, c *wgctrl.Client, a wgAction) error {
	p := a.Peer
	cfg, written, err := s.peerConfig(ctx, &p, true, a.Endpoint, a.AllowedIPs, a.Keepalive, a.PSK)
	if err != nil {
		return err
	}
	defer clearPSK(&cfg)
	if err := c.ConfigureDevice(a.Tunnel.Name, wgtypes.Config{Peers: []wgtypes.PeerConfig{cfg}}); err != nil {
		return err
	}
	return s.record(a.Tunnel.ID, func(ap *WGApplied) {
		cur := ap.Peers[p.PublicKey]
		if a.Endpoint {
			cur.Endpoint = p.configuredEndpoint()
		}
		if a.PSK {
			cur.PSKRef, cur.PSKHash = written.PSKRef, written.PSKHash
		}
		ap.Peers[p.PublicKey] = cur
	})
}

// snapshot is a lazy read of the links and WireGuard devices.
func (s *WireGuard) snapshot() *wgSnapshot {
	return newWGSnapshot(func() (map[string]WGDevice, error) {
		links, err := readLinks()
		if err != nil {
			return nil, err
		}
		return s.k.readWG(links)
	})
}

// RefreshEndpoints looks up hostname endpoints that are due, and writes one only when the
// answer differs from the endpoint in use, touching only that peer (D-41). It's called
// about once a second. It returns anything worth saying.
func (s *WireGuard) RefreshEndpoints(ctx context.Context) []string {
	d := s.last.Load()
	if d == nil {
		return nil
	}
	var notes []string
	// One read of the links and the devices serves every peer due in this pass.
	snap := s.snapshot()
	for ti := range d.Tunnels {
		t := &d.Tunnels[ti]
		for pi := range t.Peers {
			p := &t.Peers[pi]
			if p.Responder || p.EndpointHost == "" || ipBytes(p.EndpointHost) != nil {
				continue
			}
			if note := s.refreshPeer(ctx, t, p, snap); note != "" {
				notes = append(notes, note)
			}
		}
	}
	return notes
}

func (s *WireGuard) refreshPeer(ctx context.Context, t *WGTunnelSpec, p *WGPeerSpec, snap *wgSnapshot) string {
	now := s.k.now()
	key := t.Name + "/" + p.PublicKey
	s.k.mu.Lock()
	st := s.k.wgState[key]
	if st == nil {
		st = &peerRefresh{}
		s.k.wgState[key] = st
	}
	due := now.Sub(st.Last) >= refreshEvery(p)
	if due {
		st.Last = now
	}
	s.k.mu.Unlock()
	if !due {
		return ""
	}
	devs, err := snap.get()
	if err != nil {
		return ""
	}
	info, ok := devs[t.Name].Peers[p.PublicKey]
	if !ok {
		return ""
	}
	if !lookupWanted(p, info.Endpoint, info.Handshake, now) {
		return ""
	}
	s.k.dns.Resolve(ctx, p.EndpointHost)
	addr, ok := s.k.dns.Addr(p.EndpointHost)
	if !ok {
		return ""
	}
	want := net.JoinHostPort(addr, strconv.Itoa(p.EndpointPort))
	if want == info.Endpoint {
		return ""
	}
	c, err := wgctrl.New()
	if err != nil {
		return ""
	}
	defer c.Close()
	pub, err := wgtypes.ParseKey(p.PublicKey)
	if err != nil {
		return ""
	}
	ep := &net.UDPAddr{IP: net.ParseIP(addr), Port: p.EndpointPort}
	if err := c.ConfigureDevice(t.Name, wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: pub, UpdateOnly: true, Endpoint: ep}}}); err != nil {
		return "writing a new endpoint for " + p.EndpointHost + ": " + err.Error()
	}
	return p.EndpointHost + " moved to " + want + ", on " + t.Name
}

// ResolveEndpoint implements the resolve-endpoint action: look up one peer now, whatever
// its schedule says, and write the answer if it differs.
func (s *WireGuard) resolveEndpointNow(ctx context.Context, tunnel, pubkey string) (map[string]any, error) {
	d := s.last.Load()
	if d == nil {
		return nil, recon.Refused("E-NET-4", "not applied yet")
	}
	for ti := range d.Tunnels {
		t := &d.Tunnels[ti]
		if t.Name != tunnel {
			continue
		}
		for pi := range t.Peers {
			p := &t.Peers[pi]
			if p.PublicKey != pubkey {
				continue
			}
			if p.EndpointHost == "" || ipBytes(p.EndpointHost) != nil {
				return map[string]any{"resolved": false, "reason": "this peer has no hostname endpoint"}, nil
			}
			cp := *p
			cp.RefreshEvery, cp.Refresh = 0, "always"
			note := s.refreshPeer(ctx, t, &cp, s.snapshot())
			e := s.k.dns.entry(p.EndpointHost)
			return map[string]any{"resolved": e.Err == "", "address": e.Addr, "error": e.Err, "note": note}, nil
		}
	}
	return nil, recon.Refused("E-NET-4", "this peer isn't applied")
}
