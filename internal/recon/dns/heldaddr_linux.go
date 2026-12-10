//go:build linux

package dns

import (
	"net/netip"

	"github.com/vishvananda/netlink"

	"flintwall.org/flintwall/internal/recon/linkread"
)

// The kernel's address flags that say an address is not one the box answers on yet or ever: IFA_F_TENTATIVE
// (duplicate address detection has not finished) and IFA_F_DADFAILED (it lost).
const (
	flagDADFailed = 0x08
	flagTentative = 0x40
)

// heldAddrs is every address the kernel holds and can be answered on, tentative and failed ones left out.
// A read that fails is an error: it is never "no addresses".
var heldAddrs = func() (map[netip.Addr]bool, error) {
	addrs, err := linkread.Retry(func() ([]netlink.Addr, error) { return netlink.AddrList(nil, netlink.FAMILY_ALL) })
	if err != nil {
		return nil, err
	}
	out := map[netip.Addr]bool{}
	for _, a := range addrs {
		if a.Flags&(flagDADFailed|flagTentative) != 0 {
			continue
		}
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			out[ip.Unmap()] = true
		}
	}
	return out, nil
}
