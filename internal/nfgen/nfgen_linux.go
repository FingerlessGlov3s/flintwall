//go:build linux

package nfgen

import (
	"encoding/binary"
	"errors"
	"time"

	"golang.org/x/sys/unix"
)

// nfnlSubsysNFT is nfnetlink's subsystem number for nf_tables.
const nfnlSubsysNFT = 0x0a

// Generation is nf_tables' ruleset generation, read by netlink (NFT_MSG_GETGEN) in this process's network
// namespace.
func Generation() (uint32, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, err
	}
	tv := unix.NsecToTimeval(int64(5 * time.Second))
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	const seq = 1
	req := make([]byte, 0, 20)
	req = binary.NativeEndian.AppendUint32(req, 20)
	req = binary.NativeEndian.AppendUint16(req, nfnlSubsysNFT<<8|unix.NFT_MSG_GETGEN)
	req = binary.NativeEndian.AppendUint16(req, unix.NLM_F_REQUEST)
	req = binary.NativeEndian.AppendUint32(req, seq)
	req = binary.NativeEndian.AppendUint32(req, 0)
	req = append(req, unix.AF_UNSPEC, 0, 0, 0) // nfgenmsg: family, version, resource id
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, err
	}
	buf := make([]byte, 4096)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return 0, err
		}
		p := buf[:n]
		for len(p) >= 16 {
			l := int(binary.NativeEndian.Uint32(p))
			if l < 16 || l > len(p) {
				return 0, errors.New("a bad netlink message")
			}
			typ := binary.NativeEndian.Uint16(p[4:])
			if binary.NativeEndian.Uint32(p[8:]) == seq {
				switch {
				case typ == unix.NLMSG_ERROR && l >= 20:
					if e := int32(binary.NativeEndian.Uint32(p[16:])); e != 0 {
						return 0, unix.Errno(-e)
					}
				case typ == nfnlSubsysNFT<<8|unix.NFT_MSG_NEWGEN && l > 20:
					if gen, ok := genAttr(p[20:l]); ok {
						return gen, nil
					}
					return 0, errors.New("the generation answer has no generation")
				}
			}
			p = p[min((l+3)&^3, len(p)):]
		}
	}
}

// genAttr finds NFTA_GEN_ID among a message's attributes.
func genAttr(b []byte) (uint32, bool) {
	for len(b) >= 4 {
		l := int(binary.NativeEndian.Uint16(b))
		t := binary.NativeEndian.Uint16(b[2:]) & 0x3fff
		if l < 4 || l > len(b) {
			return 0, false
		}
		if t == unix.NFTA_GEN_ID && l >= 8 {
			return binary.BigEndian.Uint32(b[4:8]), true
		}
		b = b[min((l+3)&^3, len(b)):]
	}
	return 0, false
}
