//go:build linux

// Package l2tp dials /interface/l2tp-client's tunnels: the L2TPv2 control channel with go-l2tp,
// its kernel data plane, and a PPPoL2TP socket handed to pppd, which the ppp package runs and
// supervises as it does a PPPoE client's (interfaces-vpn-ppp.md).
package l2tp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gol2tp "github.com/katalix/go-l2tp/l2tp"

	"flintwall.org/flintwall/internal/recon/ppp"
)

// Dialer dials L2TP tunnels for pppd.
type Dialer struct {
	log *slog.Logger
	// Resolve looks a name up. The default is the system's resolver.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// Kick asks for a reconcile, so an underlay route is put in before dialling.
	Kick func(cause string)
	// RouteReady says whether the kernel has a host route to an address, in any table, and for a
	// strict underlay the rule that sends this box's own packets to it into its table (A-751).
	RouteReady func(dst netip.Addr, strict bool) bool
	// NewTunnel makes the control tunnel. The default is the library's; a test puts its own, to drive
	// the dial's failure path.
	NewTunnel func(lctx *gol2tp.Context, name string, cfg *gol2tp.TunnelConfig) (gol2tp.Tunnel, error)

	once   sync.Once
	ctx    *gol2tp.Context
	ctxErr error

	mu      sync.Mutex
	waiters map[string]chan any // tunnel name to its events
	live    map[string]*liveTunnel
	serial  atomic.Uint64
}

type liveTunnel struct {
	tunnel  gol2tp.Tunnel
	session gol2tp.Session
	note    func(k, v string)
	name    string
}

// New returns a dialer.
func New(log *slog.Logger) *Dialer {
	if log == nil {
		log = slog.Default()
	}
	return &Dialer{log: log, waiters: map[string]chan any{}, live: map[string]*liveTunnel{}}
}

func (d *Dialer) context() (*gol2tp.Context, error) {
	d.once.Do(func() {
		d.ctx, d.ctxErr = gol2tp.NewContext(gol2tp.LinuxNetlinkDataPlane, logAdapter{d.log})
		if d.ctxErr == nil {
			d.ctx.RegisterEventHandler(d)
		}
	})
	return d.ctx, d.ctxErr
}

// HandleEvent implements go-l2tp's EventHandler: events go to whoever waits on that tunnel, and
// a tunnel or session that ends later says why in its client's status.
func (d *Dialer) HandleEvent(ev any) {
	name := ""
	switch e := ev.(type) {
	case *gol2tp.TunnelUpEvent:
		name = e.TunnelName
	case *gol2tp.TunnelDownEvent:
		name = e.TunnelName
	case *gol2tp.SessionUpEvent:
		name = e.TunnelName
	case *gol2tp.SessionDownEvent:
		name = e.TunnelName
	}
	d.mu.Lock()
	ch := d.waiters[name]
	var lt *liveTunnel
	for _, l := range d.live {
		if l.name == name {
			lt = l
		}
	}
	d.mu.Unlock()
	if ch != nil {
		select {
		case ch <- ev:
		default:
		}
	}
	if lt == nil {
		return
	}
	switch e := ev.(type) {
	case *gol2tp.TunnelDownEvent:
		noteResult(lt.note, e.Result, "StopCCN")
		lt.note("tunnel-state", "down")
	case *gol2tp.SessionDownEvent:
		if e.Result != "" {
			lt.note("last-result-code", "CDN: "+e.Result)
		}
		lt.note("session-state", "down")
	}
}

func noteResult(note func(k, v string), r *gol2tp.Result, what string) {
	if r == nil {
		return
	}
	by := "from the server"
	if r.Sent {
		by = "sent by this box"
	}
	note("last-result-code", fmt.Sprintf("%s %s: %s", what, by, StopCCNMeaning(r.Code)))
	note("last-error-code", fmt.Sprintf("%d, %s", r.Error, ErrorMeaning(r.Error)))
	note("last-error-message", r.Message)
}

// Dial implements ppp.Dialer: each address the name has, of the family asked for, in turn,
// resolved again on every attempt.
func (d *Dialer) Dial(ctx context.Context, s *ppp.Spec, note func(k, v string)) ([]string, []*os.File, func(string), error) {
	l := s.L2TP
	if l == nil {
		return nil, nil, nil, errors.New("not an L2TP client")
	}
	lctx, err := d.context()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("the kernel's L2TP isn't there: %w", err)
	}
	addrs, err := d.resolve(ctx, l.ConnectTo, l.Family)
	if err != nil {
		return nil, nil, nil, err
	}
	var last error
	for _, a := range addrs {
		args, files, cleanup, err := d.dialOne(ctx, lctx, s, a, note)
		if err == nil {
			return args, files, cleanup, nil
		}
		last = fmt.Errorf("%s: %w", a, err)
		d.log.Warn("an L2TP server's address didn't answer", "topic", "ppp-client", "client", s.Name, "address", a.String(), "error", err)
	}
	return nil, nil, nil, last
}

func (d *Dialer) resolve(ctx context.Context, host, family string) ([]netip.Addr, error) {
	var all []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		all = []netip.Addr{a}
	} else {
		look := d.Resolve
		if look == nil {
			look = func(ctx context.Context, host string) ([]netip.Addr, error) {
				ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
				return ips, err
			}
		}
		lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		ips, err := look(lctx, host)
		if err != nil {
			return nil, fmt.Errorf("looking up %s: %w", host, err)
		}
		all = ips
	}
	var out []netip.Addr
	for _, a := range all {
		a = a.Unmap()
		if family == "ipv4" && !a.Is4() || family == "ipv6" && !a.Is6() {
			continue
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s has no %s address", host, map[string]string{"ipv4": "IPv4", "ipv6": "IPv6", "any": ""}[family])
	}
	return out, nil
}

func (d *Dialer) dialOne(ctx context.Context, lctx *gol2tp.Context, s *ppp.Spec, a netip.Addr, note func(k, v string)) ([]string, []*os.File, func(string), error) {
	l := s.L2TP
	note("resolved-connect-to", a.String())
	if l.UnderlayGW != "" || l.UnderlayIface != "" {
		note("underlay-route-state", "waiting for the route")
		if d.Kick != nil {
			d.Kick(s.Name + " needs its underlay route to " + a.String())
		}
		ok := pollUntil(ctx, 5*time.Second, 50*time.Millisecond, func() bool { return d.RouteReady == nil || d.RouteReady(a, l.Strict) })
		if !ok {
			if err := ctx.Err(); err != nil {
				return nil, nil, nil, err // stopped while it waited, so nothing was withheld
			}
			note("underlay-route-state", "withheld: the route to "+a.String()+" isn't in the kernel")
			return nil, nil, nil, errors.New("the underlay route isn't there")
		}
		note("underlay-route-state", "installed")
	} else {
		note("underlay-route-state", "off")
	}
	port := l.Port
	if port == 0 {
		port = 1701
	}
	local, sport := "", "0"
	if !l.RandomPort {
		sport = "1701"
	}
	switch {
	case l.SrcAddress != "":
		local = net.JoinHostPort(l.SrcAddress, sport)
	case sport != "0" && a.Is4():
		local = "0.0.0.0:" + sport
	case sport != "0":
		local = "[::]:" + sport
	}
	tname := fmt.Sprintf("%s.%d", s.Name, d.serial.Add(1))
	ch := make(chan any, 16)
	d.mu.Lock()
	d.waiters[tname] = ch
	d.mu.Unlock()
	done := func() {
		d.mu.Lock()
		delete(d.waiters, tname)
		d.mu.Unlock()
	}
	host := l.HostName
	if host == "" {
		host = "flintwall"
	}
	retries := uint(l.MaxRetries)
	if retries == 0 {
		retries = 5
	}
	var framing gol2tp.FramingCapability
	for _, c := range l.FramingCaps {
		switch c {
		case "sync":
			framing |= gol2tp.FramingCapSync
		case "async":
			framing |= gol2tp.FramingCapAsync
		}
	}
	if framing == 0 {
		framing = gol2tp.FramingCapSync | gol2tp.FramingCapAsync
	}
	cfg := &gol2tp.TunnelConfig{Local: local, Peer: net.JoinHostPort(a.String(), strconv.Itoa(port)), Encap: gol2tp.EncapTypeUDP,
		Version: gol2tp.ProtocolVersion2, HostName: host, MaxRetries: retries, StopCCNTimeout: 2 * time.Second,
		FramingCaps: framing, RetryTimeout: l.RetryAfter, WindowSize: uint16(l.WindowSize)}
	if l.Hello > 0 {
		cfg.HelloTimeout = time.Duration(l.Hello) * time.Second
	}
	newTunnel := d.NewTunnel
	if newTunnel == nil {
		newTunnel = func(lctx *gol2tp.Context, name string, cfg *gol2tp.TunnelConfig) (gol2tp.Tunnel, error) {
			return lctx.NewDynamicTunnel(name, cfg)
		}
	}
	tun, err := newTunnel(lctx, tname, cfg)
	if err != nil {
		done()
		return nil, nil, nil, err
	}
	fail := func(why error) ([]string, []*os.File, func(string), error) {
		// Close waits for the tunnel's goroutine, which a library fault can leave waiting for
		// ever, so it is given a moment, and then the control socket is closed from outside: left
		// bound, it fails every later dial of this client at bind. A dial
		// that was stopped is closed the same way, so the stop does not skip the wait.
		closeTunnel(context.WithoutCancel(ctx), tun, 3*time.Second)
		done()
		return nil, nil, nil, why
	}
	timeout := time.Duration(retries+2) * 4 * time.Second
	up, err := waitFor[*gol2tp.TunnelUpEvent](ctx, ch, timeout)
	if err != nil {
		return fail(err)
	}
	notePeer(note, up)
	// NewSession hands the session to the tunnel with no way out, and a tunnel that has ended
	// never takes it (a StopCCN in answer to the SCCCN), so it is held to the attempt's time.
	sess, err := within(ctx, timeout, func() (gol2tp.Session, error) {
		s, err := tun.NewSession(tname+".s", &gol2tp.SessionConfig{Pseudowire: gol2tp.PseudowireTypePPP})
		return s, err
	})
	if err != nil {
		return fail(err)
	}
	sup, err := waitFor[*gol2tp.SessionUpEvent](ctx, ch, timeout)
	if err != nil {
		return fail(err)
	}
	tid, ptid := sup.TunnelConfig.TunnelID, sup.TunnelConfig.PeerTunnelID
	sid, psid := sup.SessionConfig.SessionID, sup.SessionConfig.PeerSessionID
	note("local-tunnel-id", fmt.Sprint(tid))
	note("peer-tunnel-id", fmt.Sprint(ptid))
	note("local-session-id", fmt.Sprint(sid))
	note("peer-session-id", fmt.Sprint(psid))
	note("tunnel-state", "up")
	note("session-state", "up")
	f, err := pppol2tpSocket(uint16(tid), uint16(sid), uint16(ptid), uint16(psid), l.SendSeq, l.RecvSeq)
	if err != nil {
		return fail(fmt.Errorf("the PPPoL2TP socket: %w", err))
	}
	lt := &liveTunnel{tunnel: tun, session: sess, note: note, name: tname}
	d.mu.Lock()
	d.live[s.Name] = lt
	d.mu.Unlock()
	cleanup := func(reason string) {
		d.mu.Lock()
		if d.live[s.Name] == lt {
			delete(d.live, s.Name)
		}
		d.mu.Unlock()
		// Close sends a StopCCN and waits for its ack, which a dead server never gives, for as long
		// as the retries take. Wait a moment for it, and let the rest go on behind.
		closed := make(chan struct{})
		go func() {
			tun.Close()
			close(closed)
			done()
		}()
		select {
		case <-closed:
		case <-time.After(2 * time.Second):
			// Still waiting: the library may be stuck, and then the socket would stay bound for ever
			// Closing it from here lets a stuck tunnel end and frees the port.
			closeSocket(tun)
		}
	}
	// pppd's fds: 3 is the password's pipe, 4 is this socket.
	// Sequencing is set on the socket above. The plugin takes the reorder timeout, which it does set
	// on a socket it's given, read back from the kernel.
	args := []string{"plugin", "pppol2tp.so"}
	if l.ReorderAfter > 0 {
		args = append(args, "pppol2tp_reorderto", fmt.Sprint(l.ReorderAfter.Milliseconds()))
	}
	args = append(args, "pppol2tp", "4", "pppol2tp_tunnel_id", fmt.Sprint(tid), "pppol2tp_session_id", fmt.Sprint(sid))
	return args, []*os.File{f}, cleanup, nil
}

func notePeer(note func(k, v string), e *gol2tp.TunnelUpEvent) {
	p := e.Peer
	note("peer-host-name", p.HostName)
	note("peer-vendor-name", p.VendorName)
	if p.Has["firmware-revision"] {
		note("peer-firmware-revision", fmt.Sprintf("%#04x", p.FirmwareRevision))
	} else {
		note("peer-firmware-revision", "")
	}
	note("peer-framing-caps", caps(p.FramingCaps, "sync", "async"))
	if p.Has["bearer-caps"] {
		note("peer-bearer-caps", caps(p.BearerCaps, "digital", "analog"))
	} else {
		note("peer-bearer-caps", "")
	}
	w := "4"
	if p.Has["receive-window"] {
		w = fmt.Sprint(p.RecvWindow)
	}
	note("peer-receive-window", w)
	note("peer-protocol-version", p.ProtocolVersion)
	if ap, ok := sockaddrAddrPort(e.PeerAddress); ok {
		note("peer-address", ap.Addr().String())
		note("peer-port", fmt.Sprint(ap.Port()))
	}
	if ap, ok := sockaddrAddrPort(e.LocalAddress); ok {
		note("tunnel-local-address", ap.Addr().String())
		note("tunnel-local-port", fmt.Sprint(ap.Port()))
	}
}

// caps reads a capabilities AVP: bit 0 is the first word, bit 1 the second (RFC 2661 4.4.3).
func caps(v uint32, first, second string) string {
	var out []string
	if v&1 != 0 {
		out = append(out, first)
	}
	if v&2 != 0 {
		out = append(out, second)
	}
	return strings.Join(out, ", ")
}

// waitFor waits for one event of a kind, and fails on a tunnel or session going down first.
func waitFor[T any](ctx context.Context, ch chan any, timeout time.Duration) (T, error) {
	var zero T
	t := time.NewTimer(timeout)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case <-t.C:
			return zero, fmt.Errorf("no answer in %s", timeout)
		case ev := <-ch:
			if v, ok := ev.(T); ok {
				return v, nil
			}
			switch e := ev.(type) {
			case *gol2tp.TunnelDownEvent:
				if e.Result != nil && !e.Result.Sent {
					return zero, fmt.Errorf("the server ended the tunnel: %s", StopCCNMeaning(e.Result.Code))
				}
				return zero, errors.New("the tunnel didn't come up: no answer from the server")
			case *gol2tp.SessionDownEvent:
				return zero, fmt.Errorf("the server refused the session: %s", e.Result)
			}
		}
	}
}

// Stats implements what the ppp package asks a dialer for in status: the tunnel and session's
// counters from the kernel, and control retransmits.
func (d *Dialer) Stats(name string) map[string]any {
	d.mu.Lock()
	lt := d.live[name]
	d.mu.Unlock()
	out := map[string]any{}
	if lt == nil {
		return out
	}
	if r, ok := lt.tunnel.(interface{ Retransmits() uint64 }); ok {
		out["control-retransmits"] = r.Retransmits()
	}
	if r, ok := lt.tunnel.(interface{ RxDropped() uint64 }); ok {
		out["control-rx-dropped"] = r.RxDropped()
	}
	if st, ok := lt.session.(interface {
		Statistics() (*gol2tp.SessionDataPlaneStatistics, error)
	}); ok {
		if s, err := st.Statistics(); err == nil {
			out["rx-seq-discards"], out["rx-oos-packets"], out["rx-errors"], out["tx-errors"] = s.RxSeqDiscards, s.RxOOSPackets, s.RxErrors, s.TxErrors
			out["rx-cookie-discards"], out["rx-invalid"] = s.RxCookieDiscards, s.RxInvalid
			// What the server chose: the kernel sends sequence numbers once the server's data has them.
			out["send-sequencing"], out["recv-sequencing"] = s.SendSeq, s.RecvSeq
		}
	}
	return out
}

// StopCCNMeaning is RFC 2661 4.4.2's general result codes for StopCCN.
func StopCCNMeaning(code uint16) string {
	m := map[uint16]string{1: "general request to clear the control connection", 2: "general error", 3: "the control channel already exists",
		4: "requester not authorized to establish a control channel", 5: "the protocol version isn't supported", 6: "the requester is being shut down",
		7: "finite state machine error"}
	if s, ok := m[code]; ok {
		return fmt.Sprintf("%d, %s", code, s)
	}
	return strconv.Itoa(int(code))
}

// ErrorMeaning is RFC 2661 4.4.2's error codes.
func ErrorMeaning(code uint16) string {
	m := map[uint16]string{0: "no general error", 1: "no control connection exists yet", 2: "length is wrong", 3: "a field was out of range",
		4: "insufficient resources", 5: "invalid session id", 6: "a generic vendor-specific error", 7: "try another LNS", 8: "an unknown mandatory AVP"}
	if s, ok := m[code]; ok {
		return s
	}
	return "unknown"
}

// logAdapter turns go-l2tp's go-kit logging into the core's, at debug, with the client's topic.
type logAdapter struct{ l *slog.Logger }

func (a logAdapter) Log(kv ...any) error {
	msg, lvl := "", slog.LevelDebug
	var attrs []any
	for i := 0; i+1 < len(kv); i += 2 {
		k := fmt.Sprint(kv[i])
		switch k {
		case "message":
			msg = fmt.Sprint(kv[i+1])
			continue
		case "level":
			switch fmt.Sprint(kv[i+1]) {
			case "error":
				lvl = slog.LevelWarn
			case "info":
				lvl = slog.LevelInfo
			}
			continue
		}
		attrs = append(attrs, k, fmt.Sprint(kv[i+1]))
	}
	a.l.Log(context.Background(), lvl, "l2tp: "+msg, append([]any{"topic", "ppp-client"}, attrs...)...)
	return nil
}

// closeTunnel closes a tunnel, giving the library limit to do it. When Close does not come back
// (the tunnel's goroutine and a session's each wait to send to the other) the control socket is
// closed from outside, so the next dial of this client can bind the same port.
func closeTunnel(ctx context.Context, tun gol2tp.Tunnel, limit time.Duration) {
	if _, err := within(ctx, limit, func() (struct{}, error) { tun.Close(); return struct{}{}, nil }); err != nil {
		closeSocket(tun)
	}
}

// closeSocket closes a tunnel's control socket without waiting for its goroutine, where the
// carried library offers that.
func closeSocket(tun gol2tp.Tunnel) {
	if c, ok := tun.(interface{ CloseSocket() error }); ok {
		c.CloseSocket()
	}
}
