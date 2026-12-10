package all

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/services"
)

// listener is one service's socket: a protocol, a port, and the addresses it binds.
type listener struct {
	service, field, path string
	tcp, udp             bool
	port                 int64
	any                  bool         // binds every address
	addrs                []netip.Addr // the literal addresses it binds
}

// PortLint refuses two services that bind one port on overlapping addresses (E-PORT-1): the second
// bind fails when the daemon starts, which commit would otherwise find out only at runtime. A
// service listening on an interface's name is left out of the comparison with another that names
// addresses, as which addresses it has isn't known here; one listening on every address is not.
func PortLint(c *schema.LintCheck) {
	ls := listeners(c)
	for i := range ls {
		for j := i + 1; j < len(ls); j++ {
			a, b := ls[i], ls[j]
			if a.port != b.port || !(a.tcp && b.tcp || a.udp && b.udp) || a.service == b.service && a.field == b.field {
				continue
			}
			// web and api on one port share its sockets, if their listen fields agree (E-WEB-5).
			if a.field == "port" && b.field == "port" && a.path != b.path && strings.HasPrefix(a.path, "/system/service/") &&
				(a.path == "/system/service/web" && b.path == "/system/service/api" || a.path == "/system/service/api" && b.path == "/system/service/web") {
				continue
			}
			if !a.any && !b.any && !shareAddr(a.addrs, b.addrs) {
				continue
			}
			c.Error(schema.Problem{Code: "E-PORT-1", Path: b.path, ID: schema.SingletonID, Field: b.field, Rule: "port-clash",
				Message: fmt.Sprintf("%s is on port %d, which %s already uses on an overlapping address: set one of them to another port or another address", b.service, b.port, a.service)})
		}
	}
}

func shareAddr(a, b []netip.Addr) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

// bind reads a listen-address list: empty is every address when emptyIsAny, else the loopback
// addresses. Entries that aren't literal addresses (an interface's name) make the listener
// unknown, which is not compared with named addresses.
func bind(items []schema.Value, emptyIsAny bool) (anyAddr bool, addrs []netip.Addr, known bool) {
	if len(items) == 0 {
		if emptyIsAny {
			return true, nil, true
		}
		return false, []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()}, true
	}
	known = true
	for _, it := range items {
		a, err := netip.ParseAddr(strings.TrimSpace(it.Str()))
		if err != nil {
			known = false
			continue
		}
		addrs = append(addrs, a)
	}
	return false, addrs, known
}

func listeners(c *schema.LintCheck) []listener {
	var out []listener
	get := func(path, field string) schema.Value {
		if r, ok := c.Config.Row(path, schema.SingletonID); ok {
			if v := r.Get(field); !v.IsZero() {
				return v
			}
		}
		if o := c.Registry.Object(path); o != nil {
			if f := o.Field(field); f != nil {
				return f.DefaultValue()
			}
		}
		return schema.Value{}
	}
	on := func(path string) bool {
		_, present := c.Config.Row(path, schema.SingletonID)
		return !get(path, "disabled").Bool() && (present || path == "/system/service/ssh" || path == "/system/service/web")
	}
	add := func(service, path, field string, tcp, udp bool, port int64, items []schema.Value, emptyIsAny bool) {
		anyAddr, addrs, known := bind(items, emptyIsAny)
		if !known && len(addrs) == 0 {
			// Only interface names: everything on those interfaces is unknown, so only a listener
			// on every address can be compared.
			out = append(out, listener{service: service, field: field, path: path, tcp: tcp, udp: udp, port: port})
			return
		}
		out = append(out, listener{service: service, field: field, path: path, tcp: tcp, udp: udp, port: port, any: anyAddr, addrs: addrs})
	}
	if on("/system/service/ssh") {
		for _, p := range get("/system/service/ssh", "port").Items() {
			add("ssh", "/system/service/ssh", "port", true, false, p.Int(), get("/system/service/ssh", "listen-address").Items(), true)
		}
	}
	// The web and API listeners (A-1534). web is on with no row, api is not. The redirect listener
	// counts only while it is on. The ACME responder is not a fixed listener: it yields to the
	// redirect, or binds only while a challenge is open.
	for _, w := range []struct{ service, path string }{{"the web service", "/system/service/web"}, {"the API service", "/system/service/api"}} {
		if !on(w.path) {
			continue
		}
		add(w.service, w.path, "port", true, false, get(w.path, "port").Int(), get(w.path, "listen-address").Items(), true)
		if w.path == "/system/service/web" && get(w.path, "http-redirect").Bool() {
			add("the web redirect", w.path, "http-port", true, false, get(w.path, "http-port").Int(), get(w.path, "listen-address").Items(), true)
		}
	}
	if on("/ip/dns") {
		dnsListen := get("/ip/dns", "listen-address").Items()
		encListen := get("/ip/dns", "encrypted-listen-address").Items()
		if len(encListen) == 0 {
			encListen = dnsListen
		}
		add("the DNS resolver", "/ip/dns", "port", true, true, get("/ip/dns", "port").Int(), dnsListen, false)
		if get("/ip/dns", "dot-server").Bool() {
			add("DNS over TLS", "/ip/dns", "dot-port", true, false, get("/ip/dns", "dot-port").Int(), encListen, false)
		}
		if get("/ip/dns", "doh-server").Bool() {
			add("DNS over HTTPS", "/ip/dns", "doh-port", true, false, get("/ip/dns", "doh-port").Int(), encListen, false)
		}
	}
	if on("/system/ntp/server") {
		ntp := get("/system/ntp/server", "listen-address").Items()
		add("the NTP server", "/system/ntp/server", "disabled", false, true, 123, ntp, true)
		if get("/system/ntp/server", "nts-server").Bool() {
			add("NTS-KE", "/system/ntp/server", "nts-port", true, false, get("/system/ntp/server", "nts-port").Int(), ntp, true)
		}
	}
	// SNMP's agent (A-1195): UDP, each listen-address with its own port or 161. An interface's name
	// makes it an unknown address, compared only with a listener on every address.
	if on("/system/snmp") {
		for _, it := range get("/system/snmp", "listen-address").Items() {
			port := int64(161)
			if _, p, ok := services.SplitListen(it.Str()); ok && p != 0 {
				port = int64(p)
			}
			add("SNMP", "/system/snmp", "listen-address", false, true, port, []schema.Value{it}, true)
		}
	}
	return out
}

// AddonListenLint is E-ADDON-4 (A-2615): an addon granted listen-zones whose manifest names a
// port the box's own services use, the SSH, web, API, DNS, NTP or SNMP ports or an enabled WireGuard
// tunnel's. The grant opens that port in the zone's pair to self for whatever listens on it, so a
// clash would open the box's own service to a zone the operator never gave it to. A disabled addon,
// and one granted no zone, opens nothing.
func AddonListenLint(c *schema.LintCheck) {
	own := listeners(c)
	for _, w := range c.Config.Rows("/interface/wireguard") {
		if w.Get("disabled").Bool() {
			continue
		}
		port := int64(c.IDs[schema.PoolWGPort][w.ID]) // a tunnel on auto has the allocator's number
		if p := w.Get("listen-port"); !p.IsZero() && !p.IsWord("auto") {
			port = p.Int()
		}
		if port > 0 {
			own = append(own, listener{service: "WireGuard " + w.Get("name").Str(), udp: true, port: port, any: true})
		}
	}
	for _, r := range c.Config.Rows("/system/addon") {
		if d := r.Get("disabled"); d.IsZero() || d.Bool() || len(r.Get("listen-zones").Items()) == 0 {
			continue
		}
		name := r.Get("name").Str()
		for _, l := range c.Registry.Listeners() {
			if l.Owner != "addon:"+name {
				continue
			}
			for _, o := range own {
				if o.port == int64(l.Port) && (l.Proto == "tcp" && o.tcp || l.Proto == "udp" && o.udp) {
					c.Error(schema.Problem{Code: "E-ADDON-4", Path: "/system/addon", ID: r.ID, Field: "listen-zones", Rule: "own-port",
						Message: fmt.Sprintf("addon %s listens on %s %d, which %s uses, so granting it listen-zones would open that service to those zones. Move that service to another port, or clear listen-zones", name, l.Proto, l.Port, o.service)})
				}
			}
		}
	}
}

// ListenPorts is every port the box's own services and its enabled WireGuard tunnels are set to
// listen on, TCP or UDP, sorted and without repeats. The kernel's client port range reserves these
// A program that asks for any free port must never be given a port a service of the box
// is about to bind.
func ListenPorts(reg *schema.Registry, cfg *schema.Config) []int {
	c := &schema.LintCheck{Registry: reg, Config: cfg}
	seen := map[int]bool{}
	for _, l := range listeners(c) {
		seen[int(l.port)] = true
	}
	for _, w := range cfg.Rows("/interface/wireguard") {
		if w.Get("disabled").Bool() {
			continue
		}
		if p := w.Get("listen-port"); !p.IsZero() && !p.IsWord("auto") {
			seen[int(p.Int())] = true
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		if p > 0 && p < 65536 {
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

// BoxPorts is every port the box's own services and its WireGuard tunnels listen on that is not bound
// to loopback alone, for the rules that keep a mapping off them: the services' settings
// (SSH, web, API, DNS and its encrypted ports, NTP and NTS, SNMP) and each enabled tunnel's port, which
// is the allocator's number for one on auto. A tunnel on auto with no number yet listens nowhere known,
// and is looked at again at the next commit. A listener that binds only loopback is left out, as no
// translation of a packet from outside reaches it.
func BoxPorts(reg *schema.Registry, cfg *schema.Config, ids map[schema.PoolName]map[string]uint32) []schema.PortUse {
	var out []schema.PortUse
	for _, l := range listeners(&schema.LintCheck{Registry: reg, Config: cfg}) {
		if !l.any && len(l.addrs) > 0 && !slices.ContainsFunc(l.addrs, func(a netip.Addr) bool { return !a.IsLoopback() }) {
			continue
		}
		for _, p := range []struct {
			on    bool
			proto string
		}{{l.tcp, "tcp"}, {l.udp, "udp"}} {
			if p.on && l.port > 0 && l.port < 65536 {
				out = append(out, schema.PortUse{Service: l.service, Proto: p.proto, Port: int(l.port)})
			}
		}
	}
	for _, w := range cfg.Rows("/interface/wireguard") {
		if w.Get("disabled").Bool() {
			continue
		}
		port := int64(0)
		if p := w.Get("listen-port"); p.IsWord("auto") || p.IsZero() {
			port = int64(ids[schema.PoolWGPort][w.ID])
		} else {
			port = p.Int()
		}
		if port > 0 && port < 65536 {
			out = append(out, schema.PortUse{Service: "WireGuard " + w.Get("name").Str(), Proto: "udp", Port: int(port)})
		}
	}
	return out
}
