package fw

import (
	"fmt"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/recon"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// masqMissing lists, for one masquerade row, each interface it leaves by that is there now and holds
// no usable global address of a family the row translates (A-861), as "ppp0 ipv6". A masquerade
// takes the egress's own address, so with none the row can't translate, and a PPP session that
// has only a link-local address, and a delegated prefix, is the case that went unnoticed. An
// interface that isn't there is not listed: its own subsystem says it is down. A deprecated address
// is one the kernel no longer picks for new connections, so it doesn't count.
func masqMissing(w World, mc fwschema.MasqCover) []string {
	var out []string
	for _, n := range mc.Ifaces {
		if _, up := w.MTU[n]; !up {
			continue
		}
		var has4, has6 bool
		for _, a := range w.Addrs[n] {
			if !a.Global || a.Deprecated {
				continue
			}
			if a.Addr.Is4() {
				has4 = true
			} else {
				has6 = true
			}
		}
		if mc.V4 && !has4 {
			out = append(out, n+" ipv4")
		}
		if mc.V6 && !has6 {
			out = append(out, n+" ipv6")
		}
	}
	return out
}

// masqAlerts is the masquerade-no-address alarm, one for each row with a family missing.
func masqAlerts(w World, covers []fwschema.MasqCover) []recon.Alert {
	var out []recon.Alert
	for _, mc := range covers {
		miss := masqMissing(w, mc)
		if len(miss) == 0 {
			continue
		}
		sort.Strings(miss)
		out = append(out, recon.Alert{Kind: "masquerade-no-address:" + mc.ID, Detail: fmt.Sprintf("masquerade %q has no global address to translate to on: %s. Traffic of that family that leaves there is not translated, and a session may have only a link-local address and a delegated prefix. Give the interface an address of that family (a SLAAC address, or a DHCPv6 client that requests address), or take that family out of the row", mc.Name, strings.Join(miss, ", "))})
	}
	return out
}
