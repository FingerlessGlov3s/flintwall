//go:build linux

package fw

import (
	"encoding/binary"
	"errors"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/compile/nft"
)

// readCounters reads every named counter in the firewall's table straight from the kernel, by netlink,
// as nft -j list counters would list them (A-4604). A status window asks for the counters every second or
// few, and nft as a process each time (a fork, an exec, its whole cache of the table, JSON out and back)
// was most of what an open rule list cost the box. The answer is the kernel's own, read at the moment.
// A table that isn't there is no counters and the error nft would give, "No such file".
func readCounters() (map[string][2]uint64, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 1<<22)
	tv := unix.NsecToTimeval(int64(10 * time.Second))
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	var out map[string][2]uint64
	for try := 0; try < setDumpTries; try++ {
		out, err = dumpCountersOnce(fd)
		if !errors.Is(err, errDumpInterrupted) {
			break
		}
	}
	return out, err
}

func dumpCountersOnce(fd int) (map[string][2]uint64, error) {
	r := &batch{}
	off := r.begin(nfnlSubsysNFT<<8|unix.NFT_MSG_GETOBJ, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, nfInet, 0)
	r.attrStr(unix.NFTA_OBJ_TABLE, nft.Table)
	r.b = binary.NativeEndian.AppendUint16(r.b, 8)
	r.b = binary.NativeEndian.AppendUint16(r.b, unix.NFTA_OBJ_TYPE)
	r.b = binary.BigEndian.AppendUint32(r.b, unix.NFT_OBJECT_COUNTER)
	r.finish(off)
	if err := unix.Sendto(fd, r.b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	out := map[string][2]uint64{}
	buf := make([]byte, 1<<18)
	interrupted := false
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, err
		}
		p := buf[:n]
		for len(p) >= 16 {
			l := int(binary.NativeEndian.Uint32(p))
			if l < 16 || l > len(p) {
				return nil, errors.New("a bad netlink message")
			}
			typ := binary.NativeEndian.Uint16(p[4:])
			flags := binary.NativeEndian.Uint16(p[6:])
			seq := binary.NativeEndian.Uint32(p[8:])
			if seq == r.seq && flags&unix.NLM_F_DUMP_INTR != 0 {
				interrupted = true
			}
			switch {
			case seq != r.seq:
			case typ == unix.NLMSG_DONE:
				if interrupted {
					return nil, errDumpInterrupted
				}
				return out, nil
			case typ == unix.NLMSG_ERROR:
				if e := int32(binary.NativeEndian.Uint32(p[16:])); e != 0 {
					if unix.Errno(-e) == unix.ENOENT {
						return nil, errors.New("No such file or directory: table " + nft.Family + " " + nft.Table)
					}
					return nil, unix.Errno(-e)
				}
			case l > 20:
				name, v, ok := counterObj(p[20:l])
				if ok {
					out[name] = v
				}
			}
			p = p[min((l+3)&^3, len(p)):]
		}
	}
}

// counterObj reads one object of a dump: its name, and its packets and bytes when it is a counter.
func counterObj(msg []byte) (name string, v [2]uint64, ok bool) {
	isCounter := false
	nlAttrs(msg, func(t uint16, a []byte) {
		switch t {
		case unix.NFTA_OBJ_NAME:
			if len(a) > 0 && a[len(a)-1] == 0 {
				a = a[:len(a)-1]
			}
			name = string(a)
		case unix.NFTA_OBJ_TYPE:
			isCounter = len(a) >= 4 && binary.BigEndian.Uint32(a) == unix.NFT_OBJECT_COUNTER
		case unix.NFTA_OBJ_DATA:
			nlAttrs(a, func(t uint16, d []byte) {
				if len(d) < 8 {
					return
				}
				switch t {
				case unix.NFTA_COUNTER_PACKETS:
					v[0] = binary.BigEndian.Uint64(d)
				case unix.NFTA_COUNTER_BYTES:
					v[1] = binary.BigEndian.Uint64(d)
				}
			})
		}
	})
	return name, v, isCounter && name != ""
}
