package dhcpd

import (
	"fmt"
	"os/user"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/compile/nft"
)

// userLookup reads an account by name; tests replace it.
var userLookup = user.Lookup

// keaAccount is the uid and gid Kea runs as: an account by name, or uid:gid as the core's other
// helper accounts take it (for a lab whose accounts are not numbered as the image's are). An account
// whose uid is one of the helper users is refused: the firewall drops everything such a uid sends
// (nft.HelperUsers), so kea-dhcp6, which answers over a UDP socket, would count every Solicit and
// answer none while its status said running. kea-dhcp4 sends on a packet socket that the output hook
// never sees, so DHCPv4 alone would have hidden it (A-5651).
func keaAccount(name string) (uid, gid int, err error) {
	uidText, gidText := "", ""
	if a, b, ok := strings.Cut(name, ":"); ok {
		uidText, gidText = a, b
	} else {
		u, err := userLookup(name)
		if err != nil {
			return 0, 0, fmt.Errorf("Kea's user %s doesn't exist: %w", name, err)
		}
		uidText, gidText = u.Uid, u.Gid
	}
	uid, err1 := strconv.Atoi(uidText)
	gid, err2 := strconv.Atoi(gidText)
	if err1 != nil || err2 != nil || uid < 0 || gid < 0 {
		return 0, 0, fmt.Errorf("Kea's user %s has no usable uid and gid", name)
	}
	if h, ok := nft.HelperByUID(uid); ok {
		return 0, 0, fmt.Errorf("Kea's user %s has uid %d, the %s helper's, whose traffic the firewall drops, so the DHCP servers could not answer; give Kea an account of its own (--kea-user)", name, uid, h)
	}
	return uid, gid, nil
}
