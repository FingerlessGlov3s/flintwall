//go:build linux

package netdev

import (
	"errors"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
)

// dumpTries bounds how often an interrupted dump is repeated. The kernel flags a dump
// NLM_F_DUMP_INTR when the table changed while it was being sent in parts; the result may be
// inconsistent, so it is read again, and only a dump that keeps being interrupted is an error.
const dumpTries = 5

// retryDump runs f up to dumpTries times while it reports an interrupted dump. The last error
// is returned as it is, so a persistent interruption is still reported, never hidden.
func retryDump[T any](f func() (T, error)) (T, error) {
	var out T
	var err error
	for try := 0; try < dumpTries; try++ {
		out, err = f()
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	return out, err
}

// The dump calls, as variables so a test can make the kernel interrupt one.
var (
	execDump = func(req *nl.NetlinkRequest, sockType int, resType uint16) ([][]byte, error) {
		return req.Execute(sockType, resType)
	}
	addrListAll  = func() ([]netlink.Addr, error) { return netlink.AddrList(nil, netlink.FAMILY_ALL) }
	neighListFor = netlink.NeighList
	// neighListAll is the neighbour table of one family, whole: the plain entries, or the proxy ones.
	neighListAll = func(family int, proxy bool) ([]netlink.Neigh, error) {
		if proxy {
			return netlink.NeighProxyList(0, family)
		}
		return netlink.NeighList(0, family)
	}
)
