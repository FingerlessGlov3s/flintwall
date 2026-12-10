// Package web is the logic of flintwall-web, the process that faces the network for the web UI and the
// REST API (A-1531). It holds no secret and no privilege: TLS, the Host and origin checks, the
// headers, the limits, the login pages, and a proxy to the core's web socket. Everything that
// decides who somebody is happens in the core.
package web

import (
	"net"
	"net/netip"
	"strings"
)

// NormalizeHost reduces a Host header or a configured name to one form: lower case, no port, no
// brackets, no trailing dot, no zone on an IPv6 link-local address, and an IPv4-mapped IPv6 address as
// the IPv4 one. A name that is neither
// an address nor shaped like a DNS name comes back empty.
func NormalizeHost(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if i := strings.IndexByte(h, '%'); i >= 0 {
		// A zone names the client's own interface, so it says nothing about the box: it is dropped, and
		// only from an IPv6 link-local address, the one kind that needs it to be reached (A-5470). A zone on
		// any other address, or a zone that is not one, is no name the box answers to.
		a, err := netip.ParseAddr(h[:i])
		if err != nil || !a.Is6() || a.Is4In6() || !a.IsLinkLocalUnicast() || !zoneShaped(h[i+1:]) {
			return ""
		}
		return a.String()
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap().String()
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "" || len(h) > 253 || strings.ContainsAny(h, " /\\@?#[]\x00\r\n\t") || strings.Contains(h, ":") {
		return ""
	}
	return h
}

// zoneShaped says whether the text after the '%' of a Host is a zone: an interface's name or index as a
// browser sends it, raw (%eth0) or with its '%' percent-encoded (%25eth0, RFC 6874).
func zoneShaped(z string) bool {
	// "%25" is always read as the encoded '%' (a raw zone named 25 is sent as %2525), so "%25" alone is no zone.
	z = strings.TrimPrefix(z, "25")
	if z == "" || len(z) > 64 {
		return false
	}
	for i := 0; i < len(z); i++ {
		c := z[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// hostZone is the zone of a Host that names an IPv6 link-local address, as "%25" and the zone, for a URL;
// empty for any other Host.
func hostZone(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	i := strings.IndexByte(h, '%')
	if i < 0 || NormalizeHost(h) == "" {
		return ""
	}
	z := h[i+1:]
	return "%25" + strings.TrimPrefix(z, "25")
}

// HostSet is the names and addresses the box may be reached by (A-1532). A request whose Host is
// not in it is refused, which is what stops a DNS-rebinding page reaching the UI.
type HostSet struct{ names map[string]bool }

// NewHostSet builds the set from names and addresses in any spelling.
func NewHostSet(names []string) *HostSet {
	s := &HostSet{names: map[string]bool{}}
	for _, n := range names {
		if v := NormalizeHost(n); v != "" {
			s.names[v] = true
		}
	}
	return s
}

// Allows says whether a Host header names the box.
func (s *HostSet) Allows(hostHeader string) bool {
	if s == nil {
		return false
	}
	v := NormalizeHost(hostHeader)
	return v != "" && s.names[v]
}

// List is the set, for the status field.
func (s *HostSet) List() []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.names))
	for n := range s.names {
		out = append(out, n)
	}
	sortStrings(out)
	return out
}
