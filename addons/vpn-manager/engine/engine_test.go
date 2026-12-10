package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/addons/vpn-manager/provider"
	"flintwall.org/flintwall/addons/vpn-manager/provider/fake"
)

// box is the tunnel as the managed layer would have it, and every call in order.
type box struct {
	pub       string
	age       time.Duration
	hasPeer   bool
	peer      Peer
	addrs     []netip.Prefix
	port      int
	key       string
	status    string
	failed    bool
	report    Report
	calls     []string
	resolvers []netip.Addr
	probes    int
	probeErr  error
	// ageErr is a handshake read that fails, and dropPeerOnce a replacement that withdraws the old peer and
	// then fails, once.
	ageErr, dropPeerOnce error
	// local are the networks of the box's own addresses, and localErr a failure to read them.
	local    []netip.Prefix
	localErr error
	// failAddrs and failPeer make those calls refuse, for a box that is over its write rate.
	failAddrs, failPeer, failDrop error
}

func (b *box) PublicKey(context.Context) (string, error) { return b.pub, nil }
func (b *box) HandshakeAge(context.Context) (time.Duration, bool, error) {
	return b.age, b.hasPeer, b.ageErr
}
func (b *box) ReplacePeer(_ context.Context, p Peer) error {
	if b.dropPeerOnce != nil {
		// The old peer is withdrawn, then the new one is refused: the tunnel is left with none.
		err := b.dropPeerOnce
		b.dropPeerOnce, b.hasPeer, b.peer = nil, false, Peer{}
		return err
	}
	if b.failPeer != nil {
		return b.failPeer
	}
	b.peer, b.hasPeer, b.age = p, true, 0
	b.calls = append(b.calls, "peer "+p.PublicKey)
	return nil
}
func (b *box) DropPeer(context.Context) error {
	if b.failDrop != nil {
		return b.failDrop
	}
	b.peer, b.hasPeer = Peer{}, false
	b.calls = append(b.calls, "drop-peer")
	return nil
}
func (b *box) SetAddresses(_ context.Context, a []netip.Prefix) error {
	if b.failAddrs != nil {
		return b.failAddrs
	}
	b.addrs = a
	b.calls = append(b.calls, fmt.Sprintf("addresses %v", a))
	return nil
}
func (b *box) SetPrivateKey(_ context.Context, k string) error {
	b.key = k
	b.calls = append(b.calls, "key "+k)
	return nil
}
func (b *box) SetPort(_ context.Context, p int) error {
	b.port = p
	b.calls = append(b.calls, fmt.Sprintf("port %d", p))
	return nil
}
func (b *box) SetResolvers(_ context.Context, a []netip.Addr) error {
	b.resolvers = a
	b.calls = append(b.calls, fmt.Sprintf("resolvers %v", a))
	return nil
}
func (b *box) LocalNets(context.Context) ([]netip.Prefix, error) { return b.local, b.localErr }
func (b *box) Probe(context.Context, provider.Registration) error {
	b.probes++
	return b.probeErr
}
func (b *box) Report(_ context.Context, r Report) {
	b.status, b.failed, b.report = r.Text, r.Degraded, r
}

type rig struct {
	t   *testing.T
	now time.Time
	p   *fake.Provider
	b   *box
	e   *Engine
}

func newRig(t *testing.T, s Settings, st State) *rig {
	r := &rig{t: t, now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), b: &box{pub: "client-key-1"}}
	r.p = fake.New(func() time.Time { return r.now })
	n := 1
	r.e = New(s, r.p, r.b, func() (string, string, error) {
		n++
		return fmt.Sprintf("private-%d", n), fmt.Sprintf("client-key-%d", n), nil
	}, st)
	return r
}

func (r *rig) at(d time.Duration) {
	r.now = r.now.Add(d)
	r.e.Step(context.Background(), r.now)
}

func north() Settings {
	s := Defaults()
	s.Region, s.PortForward = "north", true
	return s
}

func TestChoose(t *testing.T) {
	list := fake.New(time.Now).List
	cases := []struct {
		s     Settings
		avoid []string
		want  string
	}{
		{Settings{Region: "north"}, nil, "s2"}, // least loaded
		{Settings{Region: "north"}, []string{"s2"}, "s1"},
		{Settings{Country: "bb"}, nil, "s3"}, // case doesn't matter
		{Settings{Features: []string{provider.IPv6}}, nil, "s2"},
		{Settings{Region: "south", Features: []string{provider.PortForward}}, nil, ""},
		{Settings{}, nil, "s3"},
	}
	for _, c := range cases {
		got, ok := Choose(list, c.s, c.avoid...)
		if c.want == "" && ok || c.want != "" && got.ID != c.want {
			t.Errorf("%+v avoiding %v: %s %v, want %q", c.s, c.avoid, got.ID, ok, c.want)
		}
	}
}

// The first step connects to the least loaded server that fits, with its peer, its addresses on
// both families, and a forwarded port in the map.
func TestFirstConnect(t *testing.T) {
	r := newRig(t, north(), State{})
	r.at(0)
	if r.b.peer.PublicKey != "server-key-s2" || r.b.peer.Endpoint.String() != "203.0.113.2:51820" || r.b.peer.Keepalive != 25 {
		t.Fatalf("peer: %+v", r.b.peer)
	}
	if fmt.Sprint(r.b.peer.Allowed) != "[0.0.0.0/0 ::/0]" || fmt.Sprint(r.b.addrs) != "[198.51.100.20/32 2001:db8:2::10/128]" {
		t.Fatalf("allowed %v, addresses %v", r.b.peer.Allowed, r.b.addrs)
	}
	if r.b.port != 40000 || r.b.failed || !strings.Contains(r.b.status, "connected to north-2, port 40000") {
		t.Fatalf("port %d, status %q %v", r.b.port, r.b.status, r.b.failed)
	}
	if got := r.p.Registered["s2"]; !slices.Equal(got, []string{"client-key-1"}) {
		t.Fatalf("registered %v", got)
	}
}

// T-VPN-1: a stale handshake changes the server, but not before min-switch-interval since the last
// change, and one change at a time. A fresh handshake changes nothing, as the control.
func TestServerChangeOnStaleHandshake(t *testing.T) {
	r := newRig(t, north(), State{})
	r.at(0)
	r.b.age = 100 * time.Second
	r.at(time.Minute)
	if r.b.peer.PublicKey != "server-key-s2" {
		t.Fatal("changed server with a fresh handshake")
	}
	r.b.age = 200 * time.Second
	r.at(time.Minute)
	if r.b.peer.PublicKey != "server-key-s2" || !r.b.failed || !strings.Contains(r.b.status, "changing server in 3m0s") {
		t.Fatalf("changed within min-switch-interval: %s, %q", r.b.peer.PublicKey, r.b.status)
	}
	r.b.calls = nil
	r.at(3 * time.Minute)
	if r.b.peer.PublicKey != "server-key-s1" || r.e.State().Switches != 1 {
		t.Fatalf("no change at min-switch-interval: %s, %d switches", r.b.peer.PublicKey, r.e.State().Switches)
	}
	// The new peer goes in before the old port goes, and a new port comes from the new server.
	want := []string{"peer server-key-s1", "addresses [198.51.100.10/32]", "resolvers [198.51.100.1]", "port 0", "port 40001"}
	if !slices.Equal(r.b.calls, want) {
		t.Fatalf("calls %q, want %q", r.b.calls, want)
	}
	if fmt.Sprint(r.b.peer.Allowed) != "[0.0.0.0/0]" {
		t.Fatalf("an IPv4-only server's peer allows %v", r.b.peer.Allowed)
	}
	// Stale again at once: no second change until the interval has passed again.
	r.b.age = 300 * time.Second
	r.at(time.Minute)
	if r.b.peer.PublicKey != "server-key-s1" {
		t.Fatal("changed twice within min-switch-interval")
	}
	r.at(4 * time.Minute)
	if r.b.peer.PublicKey != "server-key-s2" || r.e.State().Switches != 2 {
		t.Fatalf("second change: %s", r.b.peer.PublicKey)
	}
}

// T-VPN-3: with the provider's API down, the current server and port stay, however stale the
// handshake, and the status says so. The port goes only once it has expired.
func TestProviderDownKeepsServerAndPort(t *testing.T) {
	r := newRig(t, north(), State{})
	r.p.Lifetime = 30 * time.Minute
	r.at(0)
	r.p.Down = true
	r.b.age = time.Hour
	r.at(6 * time.Minute)
	if r.b.peer.PublicKey != "server-key-s2" || r.b.port != 40000 || !r.b.failed || !strings.Contains(r.b.status, "keeping north-2") {
		t.Fatalf("peer %s, port %d, status %q", r.b.peer.PublicKey, r.b.port, r.b.status)
	}
	// A refresh fails (599 s), and the port is still valid.
	r.at(5 * time.Minute)
	if r.b.port != 40000 || !strings.Contains(r.b.status, "port refresh failed") {
		t.Fatalf("port %d, status %q", r.b.port, r.b.status)
	}
	// Past its lifetime it forwards nothing, so it's withdrawn.
	r.at(20 * time.Minute)
	if r.b.port != 0 {
		t.Fatalf("an expired port is still published: %d", r.b.port)
	}
	// The API comes back: a new port, and a server change once it's allowed.
	r.p.Down = false
	r.at(5 * time.Minute)
	if r.b.port == 0 || r.b.peer.PublicKey != "server-key-s1" {
		t.Fatalf("after the API came back: port %d, peer %s", r.b.port, r.b.peer.PublicKey)
	}
}

// A refresh every port-refresh: a token keeps its port, and a NAT-PMP renewal that gives another is
// published, and notified.
func TestPortRefresh(t *testing.T) {
	r := newRig(t, north(), State{})
	var told []int
	r.e.PortChanged = func(p int) { told = append(told, p) }
	r.at(0)
	r.at(10 * time.Minute)
	if r.p.Forwards != 2 || r.b.port != 40000 {
		t.Fatalf("token refresh: %d forwards, port %d", r.p.Forwards, r.b.port)
	}
	r.at(time.Minute) // not due
	if r.p.Forwards != 2 {
		t.Fatalf("refreshed early: %d", r.p.Forwards)
	}
	r.p.Style, r.p.ChangePort = fake.NATPMP, true
	r.at(10 * time.Minute)
	if r.b.port != 40001 || !slices.Equal(told, []int{40000, 40001}) {
		t.Fatalf("NAT-PMP's new port: %d, told %v", r.b.port, told)
	}
}

// No port is asked for or published without port-forward.
func TestNoPortForward(t *testing.T) {
	s := north()
	s.PortForward = false
	r := newRig(t, s, State{})
	r.at(0)
	if r.p.Forwards != 0 || r.b.port != 0 {
		t.Fatalf("%d forwards, port %d", r.p.Forwards, r.b.port)
	}
}

// key-rotation registers the new key before the tunnel takes it, so the old one works until then.
func TestKeyRotation(t *testing.T) {
	s := north()
	s.KeyRotation = time.Hour
	r := newRig(t, s, State{})
	r.at(0)
	r.b.calls = nil
	r.at(59 * time.Minute)
	if len(r.p.Registered["s2"]) != 1 {
		t.Fatal("rotated early")
	}
	r.at(time.Minute)
	if got := r.p.Registered["s2"]; !slices.Equal(got, []string{"client-key-1", "client-key-2"}) {
		t.Fatalf("registered %v", got)
	}
	if i, j := slices.Index(r.b.calls, "key private-2"), slices.Index(r.b.calls, "peer server-key-s2"); i < 0 || j < i {
		t.Fatalf("calls %q", r.b.calls)
	}
}

// A restart keeps the current server: with a saved state and a fresh handshake, nothing is
// registered or changed.
func TestResumeKeepsServer(t *testing.T) {
	first := newRig(t, north(), State{})
	first.at(0)
	saved := first.e.State()
	r := newRig(t, north(), saved)
	r.now = first.now
	r.b.hasPeer, r.b.age, r.b.port = true, 30*time.Second, saved.Port
	r.at(time.Minute)
	if len(r.p.Registered) != 0 || slices.ContainsFunc(r.b.calls, func(c string) bool { return strings.HasPrefix(c, "peer") }) {
		t.Fatalf("a restart registered %v, calls %q", r.p.Registered, r.b.calls)
	}
	if !strings.Contains(r.b.status, "connected to north-2, port 40000") {
		t.Fatalf("status %q", r.b.status)
	}
}

// No server fits: nothing changes, and the status fails, naming what was asked.
func TestNoServerFits(t *testing.T) {
	s := Defaults()
	s.Region, s.PortForward = "south", true
	r := newRig(t, s, State{})
	r.at(0)
	if r.b.hasPeer || !r.b.failed || !strings.Contains(r.b.status, `region "south"`) {
		t.Fatalf("peer %v, status %q", r.b.hasPeer, r.b.status)
	}
}

// The probe: a tunnel whose handshake is fresh and through which nothing passes changes server once
// no probe has succeeded for handshake-timeout, and not on one failure. The control: a probe that
// keeps succeeding changes nothing, and with no resolver to ask there's no news either way.
func TestProbeThroughTheTunnel(t *testing.T) {
	for _, c := range []struct {
		name   string
		err    error
		change bool
	}{{"failing", errors.New("timeout"), true}, {"ok", nil, false}, {"nothing to ask", ErrNoProbe, false}} {
		t.Run(c.name, func(t *testing.T) {
			s := north()
			s.MinSwitchInterval = time.Minute
			r := newRig(t, s, State{})
			r.at(0)
			first := r.b.peer.PublicKey
			r.b.age = 10 * time.Second
			// Past min-switch-interval with the probe answering, so one failure could change server.
			r.at(2 * time.Minute)
			r.b.probeErr = c.err
			r.at(30 * time.Second)
			if r.b.peer.PublicKey != first {
				t.Fatal("changed server on the first failure")
			}
			for i := 0; i < 7; i++ {
				r.at(30 * time.Second)
			}
			if changed := r.b.peer.PublicKey != first; changed != c.change {
				t.Fatalf("changed=%v, report %q", changed, r.b.status)
			}
			if r.b.probes == 0 {
				t.Fatal("never probed")
			}
		})
	}
}

// The provider's resolvers go to the view as the server is chosen, and its MTU advice is in status.
func TestResolversAndMTU(t *testing.T) {
	r := newRig(t, north(), State{})
	r.at(0)
	if len(r.b.resolvers) == 0 {
		t.Fatal("no resolvers published")
	}
	if r.b.report.MTU != r.e.State().Registration.MTU {
		t.Fatalf("MTU %d, registration says %d", r.b.report.MTU, r.e.State().Registration.MTU)
	}
}

// A server change whose addresses are refused after the peer was replaced records the new server
// (what the box holds), is not reported as connected to the old one, and applies the addresses on a
// later step. Control: with the refusal gone the next step finishes and is not degraded.
func TestHalfAppliedChangeIsRecorded(t *testing.T) {
	r := newRig(t, north(), State{})
	r.at(0)
	r.b.age = 200 * time.Second
	r.b.failAddrs = errors.New("write rate")
	r.at(5 * time.Minute)
	st := r.e.State()
	if r.b.peer.PublicKey != "server-key-s1" || st.Server.ID != "s1" || st.Pending != "addresses" {
		t.Fatalf("peer %s, server %v, pending %q", r.b.peer.PublicKey, st.Server, st.Pending)
	}
	r.b.age = 0
	r.at(10 * time.Second)
	if !r.b.failed || strings.Contains(r.b.status, "north-2") || !strings.Contains(r.b.status, "not applied") {
		t.Fatalf("status %q degraded=%v", r.b.status, r.b.failed)
	}
	r.b.failAddrs = nil
	r.at(10 * time.Second)
	if fmt.Sprint(r.b.addrs) != "[198.51.100.10/32]" || r.e.State().Pending != "" || r.b.failed {
		t.Fatalf("addresses %v, pending %q, degraded %v, status %q", r.b.addrs, r.e.State().Pending, r.b.failed, r.b.status)
	}
}

// A rotation that fails after the key is set registers one key, not one every step.
func TestFailedRotationRegistersOnce(t *testing.T) {
	s := north()
	s.KeyRotation = time.Hour
	r := newRig(t, s, State{})
	r.at(0)
	r.b.failPeer = errors.New("write rate")
	r.at(time.Hour)
	for i := 0; i < 5; i++ {
		r.at(10 * time.Second)
	}
	if got := r.p.Registered["s2"]; len(got) != 2 {
		t.Fatalf("registered %v, want two keys in all", got)
	}
	r.b.failPeer = nil
	r.at(10 * time.Second)
	if r.b.peer.PublicKey != "server-key-s2" || r.e.State().Pending != "" || r.b.key != "private-2" {
		t.Fatalf("not finished: pending %q key %q", r.e.State().Pending, r.b.key)
	}
}

// wide is a provider that answers with prefixes shorter than a host's, as a hostile or broken one
// could.
type wide struct{ *fake.Provider }

func (w wide) Register(ctx context.Context, s provider.Server, k string) (provider.Registration, error) {
	reg, err := w.Provider.Register(ctx, s, k)
	reg.Addresses = []netip.Prefix{netip.MustParsePrefix("198.51.100.130/25"), netip.MustParsePrefix("203.0.113.1/1"),
		netip.MustParsePrefix("2001:db8::1/3"), netip.MustParsePrefix("2001:db8:2::10/128")}
	return reg, err
}

// The tunnel's addresses are published as host addresses, on both families, whatever length the
// provider gave. The control is the fake provider's own /32 and /128, which are published as given.
func TestAddressesArePublishedAsHostAddresses(t *testing.T) {
	r := newRig(t, north(), State{})
	r.e.p = wide{r.p}
	r.at(0)
	for _, a := range r.b.addrs {
		if a.Bits() != a.Addr().BitLen() {
			t.Errorf("published %v, not a host address", a)
		}
	}
	if fmt.Sprint(r.b.addrs) != "[198.51.100.130/32 203.0.113.1/32 2001:db8::1/128 2001:db8:2::10/128]" {
		t.Errorf("addresses %v", r.b.addrs)
	}
	c := newRig(t, north(), State{})
	c.at(0)
	if fmt.Sprint(c.b.addrs) != "[198.51.100.20/32 2001:db8:2::10/128]" {
		t.Errorf("the control: %v", c.b.addrs)
	}
}

// A server change whose new peer is refused after the old one was withdrawn leaves the tunnel
// with none; the new server is recorded with its peer pending, and the next step puts it on, not
// min-switch-interval later. The status names the server it is on.
func TestAFailedPeerReplacementIsRetriedAtOnce(t *testing.T) {
	r := newRig(t, north(), State{})
	r.at(0)
	r.b.age = 200 * time.Second
	r.b.dropPeerOnce = errors.New("write rate")
	r.at(5 * time.Minute)
	if r.b.hasPeer || r.e.State().Pending != "peer" || r.e.State().Server.ID != "s1" {
		t.Fatalf("after the refusal: peer %v, pending %q, server %v", r.b.hasPeer, r.e.State().Pending, r.e.State().Server)
	}
	r.at(10 * time.Second)
	if !r.b.hasPeer || r.b.peer.PublicKey != "server-key-s1" || r.e.State().Pending != "" {
		t.Fatalf("the next step: peer %v %q, pending %q", r.b.hasPeer, r.b.peer.PublicKey, r.e.State().Pending)
	}
	if r.b.failed {
		t.Errorf("still degraded once the peer is back: %q", r.b.status)
	}
}

// A handshake that cannot be read is said in the status, with a handshake that can as the
// control.
func TestAHandshakeThatCannotBeReadIsSaid(t *testing.T) {
	r := newRig(t, north(), State{})
	r.at(0)
	r.at(time.Minute)
	if strings.Contains(r.b.status, "can't be read") {
		t.Fatalf("control: %q", r.b.status)
	}
	r.b.ageErr = errors.New("read refused")
	r.at(time.Minute)
	if !r.b.failed || !strings.Contains(r.b.status, "the handshake can't be read: read refused") {
		t.Fatalf("status %q degraded=%v", r.b.status, r.b.failed)
	}
}

// A forwarded port below 1024 is not published, and a port above is (the control); a resolver
// that is loopback, link-local, inside the box's own networks, or unreadable-networks is left out, both
// families, with a provider's own resolver the control.
func TestTheProvidersPortAndResolversAreChecked(t *testing.T) {
	r := newRig(t, north(), State{})
	r.p.NextPort = 22
	r.at(0)
	if r.b.port != 0 || !strings.Contains(r.b.status, "port refresh failed: the provider offered port 22") {
		t.Fatalf("port %d, status %q", r.b.port, r.b.status)
	}
	r.p.NextPort = 40000
	r.at(10 * time.Minute)
	if r.b.port != 40000 {
		t.Fatalf("control: port %d, status %q", r.b.port, r.b.status)
	}
	e := New(north(), r.p, r.b, nil, State{})
	dns := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1"), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("169.254.1.1"),
		netip.MustParseAddr("192.168.1.53"), netip.MustParseAddr("fd00::53"), netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("ff02::1"),
		netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("2001:db8:2::53"), netip.MustParseAddr("::ffff:127.0.0.1")}
	r.b.local = []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fd00::/64")}
	use, dropped := e.usableResolvers(context.Background(), dns)
	if fmt.Sprint(use) != "[198.51.100.1 2001:db8:2::53]" || len(dropped) != 9 {
		t.Errorf("used %v, dropped %d: %q", use, len(dropped), dropped)
	}
	r.b.localErr = errors.New("no read")
	if use, dropped := e.usableResolvers(context.Background(), dns[8:10]); len(use) != 0 || len(dropped) != 2 {
		t.Errorf("with the box's networks unreadable: %v %q", use, dropped)
	}
}

// The state was saved while the clock was ahead and is loaded with the right time: a server
// with no handshake is left after min-switch-interval from now, and the forwarded port is refreshed
// within its interval, not once the clock catches up.
func TestSavedTimesAfterNowAreTakenAsNow(t *testing.T) {
	r := newRig(t, north(), State{})
	r.at(0)
	st := r.e.State()
	ahead := r.now.Add(2 * 365 * 24 * time.Hour)
	st.SwitchedAt, st.KeyAt, st.NextRefresh = ahead, ahead, ahead
	st.Forward = &provider.Forward{Port: st.Forward.Port, Expires: ahead}
	r2 := newRig(t, north(), st)
	r2.now = r.now
	r2.p = r.p
	r2.e = New(north(), r.p, r2.b, nil, st)
	r2.b.hasPeer, r2.b.age = true, 200*time.Second
	forwards := r.p.Forwards
	r2.at(time.Minute)
	if r2.b.peer.PublicKey == "server-key-s1" {
		t.Fatal("changed server inside min-switch-interval")
	}
	r2.at(6 * time.Minute)
	if r2.b.peer.PublicKey != "server-key-s1" {
		t.Errorf("a server with no handshake was not left after min-switch-interval: peer %q", r2.b.peer.PublicKey)
	}
	r2.at(11 * time.Minute)
	if r.p.Forwards == forwards {
		t.Errorf("the forwarded port was not refreshed within its interval")
	}
}

// A-3972: a tunnel on a box that is not the active one holds no connection to the provider.
// Release withdraws the peer, the addresses, the resolvers and the forwarded port and forgets the server;
// nothing is asked of the provider afterwards; a Release that cannot withdraw keeps what it holds and says
// so, and is done again, never read as released; and Step after it connects afresh (the control: the same
// engine as the active box). Both families' addresses are on the tunnel before it.
func TestAStandbyHoldsNoConnection(t *testing.T) {
	r := newRig(t, north(), State{})
	r.at(0)
	if !r.b.hasPeer || len(r.b.addrs) != 2 || r.b.port == 0 || r.e.State().Server == nil || len(r.b.resolvers) == 0 {
		t.Fatalf("control, the active box: peer %v addresses %v port %d resolvers %v", r.b.hasPeer, r.b.addrs, r.b.port, r.b.resolvers)
	}
	registered, listed, forwards := len(r.p.Registered["s2"]), r.p.Listed, r.p.Forwards

	r.b.failDrop = errors.New("write-rate")
	if err := r.e.Release(context.Background()); err == nil || r.e.State().Server == nil {
		t.Fatalf("a failed release was read as released: %v, server %v", err, r.e.State().Server)
	}
	r.b.failDrop = nil
	if err := r.e.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.b.hasPeer || len(r.b.addrs) != 0 || len(r.b.resolvers) != 0 || r.b.port != 0 {
		t.Fatalf("after the release: peer %v addresses %v resolvers %v port %d", r.b.hasPeer, r.b.addrs, r.b.resolvers, r.b.port)
	}
	if st := r.e.State(); st.Server != nil || st.Registration != nil || st.Forward != nil || st.Port != 0 || st.Pending != "" {
		t.Fatalf("it still holds the server: %+v", st)
	}
	n := len(r.b.calls)
	for i := 0; i < 5; i++ {
		r.now = r.now.Add(time.Minute)
		if err := r.e.Release(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(r.b.calls) != n {
		t.Fatalf("a standby wrote to the box on every pass: %v", r.b.calls[n:])
	}
	if len(r.p.Registered["s2"]) != registered || r.p.Listed != listed || r.p.Forwards != forwards {
		t.Fatalf("a standby asked the provider: registered %d->%d, listed %d->%d, forwards %d->%d", registered, len(r.p.Registered["s2"]), listed, r.p.Listed, forwards, r.p.Forwards)
	}
	// Taking over connects afresh.
	r.at(time.Minute)
	if !r.b.hasPeer || r.e.State().Server == nil || r.b.port == 0 || len(r.p.Registered["s2"]) != registered+1 {
		t.Fatalf("after taking over: peer %v server %v port %d registered %d", r.b.hasPeer, r.e.State().Server, r.b.port, len(r.p.Registered["s2"]))
	}
}
