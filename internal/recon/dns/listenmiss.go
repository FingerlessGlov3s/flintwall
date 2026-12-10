package dns

import (
	"net/netip"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/recon"
)

// missingListen is the literal addresses unbound was told to listen on that the box does not hold:
// no interface has them, or duplicate address detection has not finished or failed. With ip-freebind
// the resolver starts anyway and answers nothing there, so this is what says so (A-3953). ok is false
// when the kernel could not be read: nothing is claimed either way then.
func missingListen(listen []string) (missing []string, ok bool) {
	if len(listen) == 0 {
		return nil, true
	}
	held, err := heldAddrs()
	if err != nil {
		return nil, false
	}
	for _, l := range listen {
		a, err := netip.ParseAddr(l)
		if err != nil {
			continue
		}
		if !held[a.WithZone("").Unmap()] {
			missing = append(missing, l)
		}
	}
	sort.Strings(missing)
	return missing, true
}

// listenMissAlert is the alarm for those addresses, or none.
func (s *Subsystem) listenMissAlert(listen []string) []recon.Alert {
	missing, ok := missingListen(listen)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ok {
		// A failed read keeps what the last good one said, so one failed look neither raises nor clears.
		missing = s.listenMissed
	} else {
		s.listenMissed = missing
	}
	if len(missing) == 0 {
		return nil
	}
	return []recon.Alert{{Kind: "dns-listen-address-missing", Detail: "the resolver is told to listen on " + strings.Join(missing, ", ") + ", which no interface of the box holds (or whose duplicate address detection has not finished or failed), so nothing answers there"}}
}
