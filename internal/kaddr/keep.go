package kaddr

import (
	"sync"

	"flintwall.org/flintwall/internal/recon/linkread"
	"flintwall.org/flintwall/internal/schema/liveaddr"
)

// The kernel's address flags that say an address is not held: IFA_F_DADFAILED (the address lost duplicate
// detection) and IFA_F_TENTATIVE (detection has not finished). Neither is an address the box answers
// for, so neither is in a zone's alias or an address-alias record.
const (
	flagDADFailed = 0x08
	flagTentative = 0x40
)

// held says an address with these flags is one the interface holds.
func held(flags int) bool { return flags&(flagDADFailed|flagTentative) == 0 }

// keepers holds, for each interface, the last read of it that worked.
var (
	keepMu  sync.Mutex
	keepers = map[string]*linkread.Keeper[[]liveaddr.KernelAddr]{}
)

// kept runs read for iface through that interface's keeper: an interrupted dump is read again, and a read
// that still fails answers what the last good read did, not "no addresses" (a failed look is not an empty
// answer). With no earlier good read the answer is nil, and the failure is logged.
func kept(iface string, read func(string) ([]liveaddr.KernelAddr, error)) []liveaddr.KernelAddr {
	keepMu.Lock()
	k := keepers[iface]
	if k == nil {
		k = &linkread.Keeper[[]liveaddr.KernelAddr]{}
		keepers[iface] = k
	}
	keepMu.Unlock()
	out, _ := k.Read("addresses of "+iface, nil, func() ([]liveaddr.KernelAddr, error) { return read(iface) })
	return out
}
