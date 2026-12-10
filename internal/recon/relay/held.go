package relay

import (
	"log/slog"
	"net/netip"
	"slices"
	"sort"

	"flintwall.org/flintwall/internal/store"
)

// heldFile is the file of the delegation routes the relays have installed, kept so a core that is
// killed and started again can take them out: the kernel keeps a route after the process that made
// it is gone, for up to the delegation's valid lifetime (A-1162). The kernel marks them protocol
// dhcp, which the DHCP server's delegation routes share, so the file is what says which are the
// relays'.
const heldFile = "relay-routes.json"

type heldRoute struct {
	Prefix string `json:"prefix"`
	Via    string `json:"via"`
	Iface  string `json:"iface"`
	Relay  string `json:"relay"`
}

type heldRoutes struct {
	Routes []heldRoute `json:"routes"`
}

// attach keeps the table in dir from now on, and first removes the routes the file says an earlier
// core installed and never took out: exactly those, matched by prefix, next hop and interface, so
// the DHCP server's routes of the same protocol, and any other, stay. Called once, before any relay
// runs.
func (r *routes) attach(dir *store.Dir, log *slog.Logger) {
	var old heldRoutes
	if _, err := dir.Load(heldFile, &old); err != nil {
		log.Warn("the DHCP relays' delegation routes file can't be read, so routes an earlier run made may stay", "error", err)
	}
	for _, h := range old.Routes {
		p, err1 := netip.ParsePrefix(h.Prefix)
		via, err2 := netip.ParseAddr(h.Via)
		if err1 != nil || err2 != nil {
			continue
		}
		if err := r.install(p, via, h.Iface, false); err != nil {
			log.Info("a delegation route an earlier run made was already gone", "prefix", h.Prefix, "relay", h.Relay, "detail", err.Error())
			continue
		}
		log.Warn("removed a delegation route a DHCP relay of an earlier run left in the kernel", "prefix", h.Prefix, "relay", h.Relay)
	}
	r.dir, r.log = dir, log
	r.persist()
}

// persist writes the table. The caller holds r.mu, or is attach.
func (r *routes) persist() {
	if r.dir == nil {
		return
	}
	var f heldRoutes
	for p, pr := range r.m {
		f.Routes = append(f.Routes, heldRoute{Prefix: p.String(), Via: pr.via.String(), Iface: pr.iface, Relay: pr.relay})
	}
	sort.Slice(f.Routes, func(i, j int) bool { return f.Routes[i].Prefix < f.Routes[j].Prefix })
	// The file holds what a renewal never changes (prefix, next hop, interface, relay, no lifetime), so a
	// table the same as the last written is not written again: a synced write for each renewal was the
	// state dataset's steady load.
	if r.savedOK && slices.Equal(f.Routes, r.saved) {
		return
	}
	r.saves++
	if err := r.dir.Save(heldFile, f); err != nil {
		r.savedOK = false
		if r.log != nil {
			r.log.Warn("keeping the DHCP relays' delegation routes", "error", err)
		}
		return
	}
	r.saved, r.savedOK = f.Routes, true
}

// dropRelay takes out every route a relay holds, for a relay that was stopped or changed.
func (r *routes) dropRelay(relay string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for p, pr := range r.m {
		if pr.relay != relay {
			continue
		}
		if err := r.install(p, pr.via, pr.iface, false); err != nil && r.log != nil {
			r.log.Warn("a delegation route of a DHCP relay that stopped could not be removed", "relay", relay, "prefix", p.String(), "error", err)
		}
		delete(r.m, p)
	}
	r.persist()
}
