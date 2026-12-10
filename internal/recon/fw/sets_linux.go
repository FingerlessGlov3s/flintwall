//go:build linux

package fw

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/compile/nft"
)

// readAliasSets reads interval sets through netlink, not nft: the memory spike saw nft take 674 MiB
// to read large sets back. limit stops a read at that many ranges, and that set is left out of the
// answer, so a caller that can't wait for a large one can treat it as unknown. 0 means read it all.
func (s *Firewall) readAliasSets(names []string, limit int) (map[string][]nft.Range, error) {
	out := make(map[string][]nft.Range, len(names))
	if len(names) == 0 {
		return out, nil
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 1<<22)
	tv := unix.NsecToTimeval(int64(5 * time.Minute))
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	for _, name := range names {
		rs, ok, err := dumpSet(fd, name, limit)
		if err != nil {
			return nil, fmt.Errorf("reading set %s: %w", name, err)
		}
		if ok {
			out[name] = rs
		}
	}
	return out, nil
}

type setKey struct {
	addr netip.Addr
	end  bool
}

// errDumpInterrupted is a dump the kernel flagged NLM_F_DUMP_INTR: the set changed while the dump
// was sent in parts, so what was read may miss elements or repeat them.
var errDumpInterrupted = errors.New("the set changed while it was being read")

// setDumpTries bounds how often an interrupted dump is read again. A dump that keeps being
// interrupted is an error, never a short list taken for the set's contents.
const setDumpTries = 5

// dumpSet reads one set's elements, again while a change to the set interrupts the read.
func dumpSet(fd int, name string, limit int) ([]nft.Range, bool, error) {
	return retrySetDump(func() ([]nft.Range, bool, error) { return dumpSetOnce(fd, name, limit) })
}

func retrySetDump(f func() ([]nft.Range, bool, error)) (rs []nft.Range, ok bool, err error) {
	for try := 0; try < setDumpTries; try++ {
		rs, ok, err = f()
		if !errors.Is(err, errDumpInterrupted) {
			break
		}
	}
	return rs, ok, err
}

func dumpSetOnce(fd int, name string, limit int) ([]nft.Range, bool, error) {
	r := &batch{}
	off := r.begin(nfnlSubsysNFT<<8|unix.NFT_MSG_GETSETELEM, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, nfInet, 0)
	r.attrStr(unix.NFTA_SET_ELEM_LIST_TABLE, nft.Table)
	r.attrStr(unix.NFTA_SET_ELEM_LIST_SET, name)
	r.finish(off)
	if err := unix.Sendto(fd, r.b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, false, err
	}
	return readSetDump(fd, r.seq, limit)
}

// readSetDump reads the answer to one dump request, up to its end.
func readSetDump(fd int, seq uint32, limit int) ([]nft.Range, bool, error) {
	var keys []setKey
	buf := make([]byte, 1<<18)
	tooBig, interrupted := false, false
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, false, err
		}
		p := buf[:n]
		for len(p) >= 16 {
			l := int(binary.NativeEndian.Uint32(p))
			if l < 16 || l > len(p) {
				return nil, false, errors.New("a bad netlink message")
			}
			typ := binary.NativeEndian.Uint16(p[4:])
			flags := binary.NativeEndian.Uint16(p[6:])
			msgSeq := binary.NativeEndian.Uint32(p[8:])
			if msgSeq == seq && flags&unix.NLM_F_DUMP_INTR != 0 {
				interrupted = true
			}
			switch {
			case msgSeq != seq:
			case typ == unix.NLMSG_DONE:
				if interrupted {
					return nil, false, errDumpInterrupted
				}
				if tooBig {
					return nil, false, nil
				}
				return rangesFromKeys(keys), true, nil
			case typ == unix.NLMSG_ERROR:
				if e := int32(binary.NativeEndian.Uint32(p[16:])); e != 0 {
					return nil, false, unix.Errno(-e)
				}
			case !tooBig && l > 20:
				// The kernel has to finish the dump either way, so a set over the limit is read to
				// its end and dropped, holding nothing.
				keys = appendKeys(keys, p[20:l])
				if limit > 0 && len(keys) > limit*2 {
					tooBig, keys = true, nil
				}
			}
			p = p[min((l+3)&^3, len(p)):]
		}
	}
}

func appendKeys(keys []setKey, msg []byte) []setKey {
	nlAttrs(msg, func(t uint16, v []byte) {
		if t != unix.NFTA_SET_ELEM_LIST_ELEMENTS {
			return
		}
		nlAttrs(v, func(_ uint16, item []byte) {
			var k setKey
			nlAttrs(item, func(t uint16, a []byte) {
				switch t {
				case unix.NFTA_SET_ELEM_FLAGS:
					k.end = len(a) >= 4 && binary.BigEndian.Uint32(a)&nftSetElemEnd != 0
				case unix.NFTA_SET_ELEM_KEY:
					nlAttrs(a, func(_ uint16, d []byte) {
						if x, ok := netip.AddrFromSlice(d); ok {
							k.addr = x
						}
					})
				}
			})
			if k.addr.IsValid() {
				keys = append(keys, k)
			}
		})
	})
	return keys
}

func nlAttrs(b []byte, f func(t uint16, v []byte)) {
	for len(b) >= 4 {
		l := int(binary.NativeEndian.Uint16(b))
		t := binary.NativeEndian.Uint16(b[2:]) & 0x3fff
		if l < 4 || l > len(b) {
			return
		}
		f(t, b[4:l])
		b = b[min((l+3)&^3, len(b)):]
	}
}

// rangesFromKeys turns a dump back into ranges. A start with no end runs to the top of the address
// space. nft also writes an end at address zero, which starts nothing.
func rangesFromKeys(keys []setKey) []nft.Range {
	slices.SortFunc(keys, func(a, b setKey) int { return a.addr.Compare(b.addr) })
	out := make([]nft.Range, 0, len(keys)/2)
	for i := 0; i < len(keys); i++ {
		if keys[i].end {
			continue
		}
		first := keys[i].addr
		last := first
		if i+1 < len(keys) && keys[i+1].end {
			last = keys[i+1].addr.Prev()
			i++
		} else if i+1 == len(keys) {
			last = topOf(first)
		}
		out = append(out, nft.Range{First: first, Last: last})
	}
	return nft.Canonical(out)
}

func topOf(a netip.Addr) netip.Addr {
	if a.Is4() {
		return netip.AddrFrom4([4]byte{255, 255, 255, 255})
	}
	var b [16]byte
	for i := range b {
		b[i] = 0xff
	}
	return netip.AddrFrom16(b)
}
