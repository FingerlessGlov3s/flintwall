package dhcp

import (
	"fmt"
	"net/netip"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	dschema "flintwall.org/flintwall/internal/schema/dhcp"
)

// Paths the peer rows go to: the resolver's learned servers, and the NTP client's sources (A-480).
const (
	DNSServerPath = "/ip/dns/dynamic-server"
	NTPSourcePath = "/system/ntp/client/server"
)

// PeerRows is what a lease's DNS and NTP servers put in the layer, with use-peer-dns and
// use-peer-ntp: one row each, named for the client, while the lease lasts. A server that couldn't
// be one, such as loopback, multicast, link-local (a zone can't be a forwarder's), IPv4-mapped,
// unspecified or the box's own address, is left out, and so is every server past MaxPeerServers;
// the second result says each and why (A-1160). own are the prefixes the box has. Pure.
func PeerRows(r schema.EffRow, fam int, dns, ntp []string, own []netip.Prefix) ([]LayerRow, []string) {
	path, prefix := dschema.DHCP4ClientPath, "dhcp4"
	if fam == 6 {
		path, prefix = dschema.DHCP6ClientPath, "dhcp6"
	}
	iface := r.Get("interface").Str()
	owner := Owner(path, iface)
	var out []LayerRow
	var refused []string
	if r.Get("use-peer-dns").Bool() {
		seen := map[string]bool{}
		for _, s := range dns {
			s = strings.TrimSpace(s)
			a, err := netip.ParseAddr(s)
			if err != nil {
				refused = append(refused, fmt.Sprintf("DNS server %q: not an address", s))
				continue
			}
			if why := serverFault(a, own); why != "" {
				refused = append(refused, fmt.Sprintf("DNS server %s: %s", a, why))
				continue
			}
			if seen[a.String()] {
				continue
			}
			if len(seen) >= MaxPeerServers {
				seen[a.String()] = true
				continue
			}
			seen[a.String()] = true
			out = append(out, LayerRow{Path: DNSServerPath, ID: fmt.Sprintf("%s-%s-dns-%d", prefix, r.ID, len(out)+1), Owner: owner,
				Fields: map[string]any{"address": a.String(), "interface": iface}})
		}
		refused = capped("DNS servers", len(seen), refused)
	}
	if r.Get("use-peer-ntp").Bool() {
		seen := map[string]bool{}
		n := 0
		for _, s := range ntp {
			s = strings.TrimSuffix(strings.TrimSpace(s), ".")
			if s == "" {
				continue
			}
			if a, err := netip.ParseAddr(s); err == nil {
				if why := serverFault(a, own); why != "" {
					refused = append(refused, fmt.Sprintf("NTP server %s: %s", a, why))
					continue
				}
			}
			if seen[s] {
				continue
			}
			seen[s] = true
			if len(seen) > MaxPeerServers {
				continue
			}
			n++
			out = append(out, LayerRow{Path: NTPSourcePath, ID: fmt.Sprintf("%s-%s-ntp-%d", prefix, r.ID, n), Owner: owner,
				Fields: map[string]any{"address": s}})
		}
		refused = capped("NTP servers", len(seen), refused)
	}
	return out, refused
}
