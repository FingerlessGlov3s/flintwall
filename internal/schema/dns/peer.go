package dns

import "flintwall.org/flintwall/internal/schema"

// PeerClientPaths are the WAN clients whose use-peer-dns feeds /ip/dns/dynamic-server (A-480).
var PeerClientPaths = []string{"/ip/dhcp-client", "/ipv6/dhcp-client", "/interface/pppoe-client", "/interface/l2tp-client"}

// peerDNSClient names an enabled WAN client with use-peer-dns on, or "". Its default is no
// everywhere, so an unset one is off.
func peerDNSClient(c *schema.Config) string {
	for _, p := range PeerClientPaths {
		for _, r := range c.Rows(p) {
			v := r.Get("use-peer-dns")
			if r.Get("disabled").Bool() || !(v.Bool() || v.Str() == "yes" || v.Str() == "exclusively") {
				continue
			}
			name := r.Get("name").Str()
			if name == "" {
				name = r.Get("interface").Str()
			}
			return p + " " + name
		}
	}
	return ""
}
