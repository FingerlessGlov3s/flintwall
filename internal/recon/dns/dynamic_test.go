package dns

import (
	"strings"
	"testing"
	"time"

	dnss "flintwall.org/flintwall/internal/schema/dns"
)

func dyn(id, owner, addr string, excl bool) DynServer {
	s, err := dnss.ParseServer(addr)
	if err != nil {
		panic(err)
	}
	return DynServer{ID: id, Owner: owner, Iface: "wan0", Server: s, Exclusive: excl}
}

// forwardAddrs is the root forward-zone's forward-addr lines, in order.
func forwardAddrs(text string) []string {
	var out []string
	in := false
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "forward-zone:":
			in = false
		case l == `name: "."`:
			in = true
		case in && strings.HasPrefix(l, "forward-addr: "):
			out = append(out, strings.TrimPrefix(l, "forward-addr: "))
		}
	}
	return out
}

// A-480: learned servers come after configured ones, each once; use-dynamic-servers=no leaves them
// out, which is the control; exclusively leaves configured ones out; use-tls leaves learned ones out
// and says why; with no configured server, a learned one ends the wait, and its going brings it back.
func TestDynamicServers(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	p := Paths{Dir: "/run/u"}
	learned := []DynServer{dyn("a", "/ip/dhcp-client wan0", "198.51.100.53", false), dyn("b", "/ipv6/dhcp-client wan0", "2001:db8:ff::53", false),
		dyn("c", "/ip/dhcp-client wan1", "192.0.2.53", false)}
	c := cfg(t, map[string][]map[string]any{dnss.Path: {{"servers": []string{"192.0.2.53"}}}})
	r := Render(c, p, now, Inputs{Dyn: learned})
	if got := strings.Join(forwardAddrs(r.Text), " "); got != "192.0.2.53 198.51.100.53 2001:db8:ff::53" {
		t.Errorf("forwarders %q", got)
	}
	if len(r.Dynamic) != 3 || !r.Dynamic[0].InUse || !r.Dynamic[2].InUse || r.Dynamic[2].Reason == "" {
		t.Errorf("uses %+v", r.Dynamic)
	}

	off := cfg(t, map[string][]map[string]any{dnss.Path: {{"servers": []string{"192.0.2.53"}, "use-dynamic-servers": false}}})
	r = Render(off, p, now, Inputs{Dyn: learned})
	if got := strings.Join(forwardAddrs(r.Text), " "); got != "192.0.2.53" {
		t.Errorf("use-dynamic-servers=no: forwarders %q", got)
	}
	if r.Dynamic[0].InUse || !strings.Contains(r.Dynamic[0].Reason, "use-dynamic-servers=no") {
		t.Errorf("use-dynamic-servers=no: %+v", r.Dynamic[0])
	}

	r = Render(c, p, now, Inputs{Dyn: []DynServer{dyn("p", "pppoe-client:ppp0", "198.51.100.1", true)}})
	if got := strings.Join(forwardAddrs(r.Text), " "); got != "198.51.100.1" {
		t.Errorf("exclusively: forwarders %q", got)
	}

	tls := cfg(t, map[string][]map[string]any{dnss.Path: {{"servers": []string{"192.0.2.53#dns.example.net"}, "use-tls": true}}})
	r = Render(tls, p, now, Inputs{Dyn: learned})
	if got := strings.Join(forwardAddrs(r.Text), " "); got != "192.0.2.53@853#dns.example.net" {
		t.Errorf("use-tls: forwarders %q", got)
	}
	if r.Dynamic[0].InUse || !strings.Contains(r.Dynamic[0].Reason, "TLS") {
		t.Errorf("use-tls: %+v", r.Dynamic[0])
	}

	none := cfg(t, map[string][]map[string]any{dnss.Path: {{"listen-address": []string{"192.0.2.1"}}}})
	if r := Render(none, p, now, Inputs{}); r.Enabled || r.Waiting == "" {
		t.Errorf("no servers at all should wait: %+v", r.Waiting)
	}
	if r := Render(none, p, now, Inputs{Dyn: learned[:1]}); !r.Enabled || r.Waiting != "" || strings.Join(forwardAddrs(r.Text), " ") != "198.51.100.53" {
		t.Errorf("a learned server should end the wait: %q %q", r.Waiting, forwardAddrs(r.Text))
	}
}
