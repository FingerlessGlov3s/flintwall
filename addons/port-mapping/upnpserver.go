package main

import (
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/addons/port-mapping/upnp"
)

// upnpServer is UPnP's sockets, as A-714 has NAT-PMP's: the control and description over HTTP on
// each served address alone, port 5000, and SSDP on 1900 with the group joined on each served
// interface alone. A search is answered only from a device in the prefixes of the interface it
// came in on, and with that interface's own address in LOCATION.
type upnpServer struct {
	mu       sync.Mutex
	httpPort uint16
	https    map[netip.AddrPort]*http.Server
	owner    map[netip.AddrPort]string // the instance's id
	handlers map[string]*upnp.Handler
	ssdp     map[string]*ssdpConn // by "<interface> 4" or "<interface> 6"
	errors   func(error)
	// listen opens SSDP's socket on an interface, joined to the group there. Tests replace it.
	listen func(network, ifname string, ifindex int, group *net.UDPAddr) (*net.UDPConn, error)
}

// ssdpConn is one interface's SSDP socket and what it serves.
type ssdpConn struct {
	c       *net.UDPConn
	inst    string
	ifname  string
	ifindex int            // what an address's zone reads as when the sandbox has no name for it
	addrs   []netip.Prefix // the interface's own, for LOCATION and for whose searches are answered
}

func newUPnPServer(port uint16) *upnpServer {
	return &upnpServer{httpPort: port, https: map[netip.AddrPort]*http.Server{}, owner: map[netip.AddrPort]string{},
		handlers: map[string]*upnp.Handler{}, ssdp: map[string]*ssdpConn{}, listen: listenSSDP}
}

// upnpWant is what one pass wants served: each instance's handler, the addresses its HTTP answers
// on, and its interfaces with their addresses.
type upnpWant struct {
	handlers map[string]*upnp.Handler
	addrs    map[netip.Addr]string
	ifaces   map[string]ifaceWant
}

type ifaceWant struct {
	inst  string
	index int
	addrs []netip.Prefix
}

func (s *upnpServer) sync(w upnpWant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// The handlers change last, so a socket that goes says byebye with the one it had.
	defer func() { s.handlers = w.handlers }()
	keep := map[netip.AddrPort]bool{}
	for a, inst := range w.addrs {
		ap := netip.AddrPortFrom(a, s.httpPort)
		keep[ap] = true
		s.owner[ap] = inst
		if s.https[ap] != nil {
			continue
		}
		l, err := net.Listen("tcp", ap.String())
		if err != nil {
			s.err(err)
			continue
		}
		l = newLimitListener(l, maxHTTPConns, maxHTTPConnsPerSource)
		srv := &http.Server{Handler: s.handler(ap), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
		s.https[ap] = srv
		go srv.Serve(l)
	}
	for ap, srv := range s.https {
		if !keep[ap] {
			srv.Close()
			delete(s.https, ap)
			delete(s.owner, ap)
		}
	}
	keepS := map[string]bool{}
	for ifname, iw := range w.ifaces {
		for _, fam := range []string{"4", "6"} {
			var mine []netip.Prefix
			for _, p := range iw.addrs {
				if p.Addr().Is4() == (fam == "4") {
					mine = append(mine, p)
				}
			}
			if len(mine) == 0 {
				continue
			}
			key := ifname + " " + fam
			keepS[key] = true
			if sc := s.ssdp[key]; sc != nil {
				sc.inst, sc.addrs = iw.inst, mine
				continue
			}
			group := &net.UDPAddr{IP: net.ParseIP(upnp.SSDPv4), Port: upnp.SSDPPort}
			if fam == "6" {
				group = &net.UDPAddr{IP: net.ParseIP(upnp.SSDPv6), Port: upnp.SSDPPort}
			}
			c, err := s.listen("udp"+fam, ifname, iw.index, group)
			if err != nil {
				s.err(err)
				continue
			}
			sc := &ssdpConn{c: c, inst: iw.inst, ifname: ifname, ifindex: iw.index, addrs: mine}
			s.ssdp[key] = sc
			go s.serveSSDP(sc)
		}
	}
	for k, sc := range s.ssdp {
		if !keepS[k] {
			s.byebye(sc)
			sc.c.Close()
			delete(s.ssdp, k)
		}
	}
}

// The HTTP server's connections are bounded, in all and for one source, as the addon's memory is: a
// device that opens connections and sends nothing holds each for the read timeout, and would otherwise
// hold as many as it likes.
const (
	maxHTTPConns          = 64
	maxHTTPConnsPerSource = 8
)

// limitListener refuses (closes at once) a connection over its limits.
type limitListener struct {
	net.Listener
	max, maxPer int
	mu          sync.Mutex
	n           int
	per         map[netip.Addr]int
}

func newLimitListener(l net.Listener, max, maxPer int) net.Listener {
	return &limitListener{Listener: l, max: max, maxPer: maxPer, per: map[netip.Addr]int{}}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		var src netip.Addr
		if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
			src = ap.Addr().Unmap().WithZone("")
		}
		l.mu.Lock()
		over := l.n >= l.max || l.per[src] >= l.maxPer
		if !over {
			l.n++
			l.per[src]++
		}
		l.mu.Unlock()
		if over {
			c.Close()
			continue
		}
		return &limitedConn{Conn: c, l: l, src: src}, nil
	}
}

type limitedConn struct {
	net.Conn
	l    *limitListener
	src  netip.Addr
	once sync.Once
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.l.mu.Lock()
		c.l.n--
		if c.l.per[c.src]--; c.l.per[c.src] <= 0 {
			delete(c.l.per, c.src)
		}
		c.l.mu.Unlock()
	})
	return err
}

func (s *upnpServer) err(e error) {
	if s.errors != nil {
		s.errors(e)
	}
}

func (s *upnpServer) handler(ap netip.AddrPort) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hostIsBound(r, ap) {
			// A page in a browser on the LAN that has its own name point at the gateway is same-origin with
			// this port and can send a control request as the device it runs on (DNS rebinding): no UPnP
			// client names the gateway by anything but its address, nor sends an Origin.
			http.Error(w, "the address of this device is the only name it answers to", http.StatusForbidden)
			return
		}
		s.mu.Lock()
		h := s.handlers[s.owner[ap]]
		s.mu.Unlock()
		if h == nil {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// location is the description's URL on the interface's address that serves a device: the one whose
// prefix holds it, else the first of its family.
func (s *upnpServer) location(sc *ssdpConn, src netip.Addr) (string, bool) {
	var pick netip.Addr
	for _, p := range sc.addrs {
		if p.Contains(src) {
			pick = p.Addr()
			break
		}
	}
	if !pick.IsValid() {
		return "", false
	}
	host := pick.String()
	if pick.Is6() {
		host = "[" + host + "]"
	}
	return "http://" + host + ":" + strconv.Itoa(int(s.httpPort)) + "/rootDesc.xml", true
}

// served says a search's source is a device on this interface: in one of its prefixes, or an IPv6
// link-local address that came in on it.
func (sc *ssdpConn) served(src netip.Addr) bool {
	if src.Is6() && src.IsLinkLocalUnicast() {
		// The zone is the name where Go can look it up and the number where it cannot, as in the sandbox.
		return src.Zone() == sc.ifname || src.Zone() == strconv.Itoa(sc.ifindex)
	}
	for _, p := range sc.addrs {
		if p.Contains(src.WithZone("")) {
			return true
		}
	}
	return false
}

func (s *upnpServer) serveSSDP(sc *ssdpConn) {
	buf := make([]byte, 2048)
	for {
		n, from, err := sc.c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		src := from.Addr().Unmap()
		s.mu.Lock()
		h := s.handlers[sc.inst]
		s.mu.Unlock()
		if h == nil || !sc.served(src) {
			continue
		}
		loc, ok := s.location(sc, src.WithZone(""))
		if !ok && src.Is6() && src.IsLinkLocalUnicast() {
			// A link-local device asks over link-local: answer with the interface's link-local address.
			for _, p := range sc.addrs {
				if p.Addr().IsLinkLocalUnicast() {
					loc = "http://[" + p.Addr().WithZone("").String() + "%25" + sc.ifname + "]:" + strconv.Itoa(int(s.httpPort)) + "/rootDesc.xml"
					ok = true
					break
				}
			}
		}
		if !ok {
			continue
		}
		for _, msg := range h.C.Answer(buf[:n], loc) {
			sc.c.WriteToUDPAddrPort(msg, from)
		}
	}
}

// announce sends alive from every SSDP socket to its group.
func (s *upnpServer) announce() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sc := range s.ssdp {
		h := s.handlers[sc.inst]
		if h == nil || len(sc.addrs) == 0 {
			continue
		}
		group, host := upnp.SSDPv4, upnp.SSDPv4+":1900"
		if !sc.addrs[0].Addr().Is4() {
			group, host = upnp.SSDPv6, "[ff02::c]:1900"
		}
		loc, ok := s.location(sc, sc.addrs[0].Addr())
		if !ok {
			continue
		}
		to := netip.AddrPortFrom(netip.MustParseAddr(group), upnp.SSDPPort)
		if to.Addr().Is6() {
			to = netip.AddrPortFrom(to.Addr().WithZone(strconv.Itoa(sc.ifindex)), upnp.SSDPPort)
		}
		for _, msg := range h.C.Notify(true, loc, host) {
			sc.c.WriteToUDPAddrPort(msg, to)
		}
	}
}

func (s *upnpServer) byebye(sc *ssdpConn) {
	h := s.handlers[sc.inst]
	if h == nil || len(sc.addrs) == 0 {
		return
	}
	group, host := upnp.SSDPv4, upnp.SSDPv4+":1900"
	if !sc.addrs[0].Addr().Is4() {
		group, host = upnp.SSDPv6, "[ff02::c]:1900"
	}
	to := netip.AddrPortFrom(netip.MustParseAddr(group), upnp.SSDPPort)
	if to.Addr().Is6() {
		to = netip.AddrPortFrom(to.Addr().WithZone(strconv.Itoa(sc.ifindex)), upnp.SSDPPort)
	}
	for _, msg := range h.C.Notify(false, "", host) {
		sc.c.WriteToUDPAddrPort(msg, to)
	}
}

func (s *upnpServer) close() { s.sync(upnpWant{}) }

// hostIsBound is true for a request that names the address and port the socket is bound to, as an IP
// literal, and carries no Origin. An IPv6 literal may have a zone (%25 in a URL's host).
func hostIsBound(r *http.Request, bound netip.AddrPort) bool {
	if r.Header.Get("Origin") != "" {
		return false
	}
	h, p, err := net.SplitHostPort(r.Host)
	if err != nil {
		return false
	}
	if port, err := strconv.Atoi(p); err != nil || port != int(bound.Port()) {
		return false
	}
	if i := strings.IndexAny(h, "%"); i >= 0 {
		h = h[:i]
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.Unmap() == bound.Addr().WithZone("").Unmap()
}
