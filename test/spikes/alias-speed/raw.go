package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

// A batch writer with no library: one flat buffer, one sendmsg. It exists to find out what the
// library costs, in time and memory, against the same kernel path.

const (
	nfnlMsgBatchBegin = 0x10
	nfnlMsgBatchEnd   = 0x11
	nfnlSubsysNFT     = 0x0a
	nftSetElemEnd     = 1
)

type rawBuf struct {
	b   []byte
	seq uint32
}

func (r *rawBuf) align() {
	for len(r.b)%4 != 0 {
		r.b = append(r.b, 0)
	}
}
func (r *rawBuf) attrStr(t uint16, s string) {
	n := 4 + len(s) + 1
	r.b = binary.NativeEndian.AppendUint16(r.b, uint16(n))
	r.b = binary.NativeEndian.AppendUint16(r.b, t)
	r.b = append(r.b, s...)
	r.b = append(r.b, 0)
	r.align()
}

// begin opens a message and returns its offset for finish to fill in the length.
func (r *rawBuf) begin(typ, flags uint16, family uint8, resID uint16) int {
	off := len(r.b)
	r.seq++
	r.b = binary.NativeEndian.AppendUint32(r.b, 0)
	r.b = binary.NativeEndian.AppendUint16(r.b, typ)
	r.b = binary.NativeEndian.AppendUint16(r.b, flags)
	r.b = binary.NativeEndian.AppendUint32(r.b, r.seq)
	r.b = binary.NativeEndian.AppendUint32(r.b, 0)
	r.b = append(r.b, family, 0)
	r.b = binary.BigEndian.AppendUint16(r.b, resID)
	return off
}
func (r *rawBuf) finish(off int) {
	binary.NativeEndian.PutUint32(r.b[off:], uint32(len(r.b)-off))
}

func (r *rawBuf) elemMsg(typ uint16, family uint8, table, set string, es []elem) {
	const flags = unix.NLM_F_REQUEST | unix.NLM_F_ACK
	off := r.begin(nfnlSubsysNFT<<8|typ, flags, family, 0)
	r.attrStr(unix.NFTA_SET_ELEM_LIST_TABLE, table)
	r.attrStr(unix.NFTA_SET_ELEM_LIST_SET, set)
	listOff := len(r.b)
	r.b = append(r.b, 0, 0, 0, 0)
	for i, e := range es {
		itemOff := len(r.b)
		r.b = binary.NativeEndian.AppendUint16(r.b, 0)
		r.b = binary.NativeEndian.AppendUint16(r.b, uint16(i+1)|unix.NLA_F_NESTED)
		if e.end {
			r.b = binary.NativeEndian.AppendUint16(r.b, 8)
			r.b = binary.NativeEndian.AppendUint16(r.b, unix.NFTA_SET_ELEM_FLAGS)
			r.b = binary.BigEndian.AppendUint32(r.b, nftSetElemEnd)
		}
		key := keyBytes(e.key)
		r.b = binary.NativeEndian.AppendUint16(r.b, uint16(8+len(key)))
		r.b = binary.NativeEndian.AppendUint16(r.b, unix.NFTA_SET_ELEM_KEY|unix.NLA_F_NESTED)
		r.b = binary.NativeEndian.AppendUint16(r.b, uint16(4+len(key)))
		r.b = binary.NativeEndian.AppendUint16(r.b, unix.NFTA_DATA_VALUE)
		r.b = append(r.b, key...)
		binary.NativeEndian.PutUint16(r.b[itemOff:], uint16(len(r.b)-itemOff))
	}
	binary.NativeEndian.PutUint16(r.b[listOff:], uint16(len(r.b)-listOff))
	binary.NativeEndian.PutUint16(r.b[listOff+2:], unix.NFTA_SET_ELEM_LIST_ELEMENTS|unix.NLA_F_NESTED)
	r.finish(off)
}

// rawApply sends one transaction: optional flush, deletes, then adds.
func rawApply(family uint8, table, set string, fam int, flush *bool, del, add []elem, chunk int, addFirst bool) error {
	r := &rawBuf{b: make([]byte, 0, (len(del)+len(add))*40+4096)}
	off := r.begin(nfnlMsgBatchBegin, unix.NLM_F_REQUEST, 0, nfnlSubsysNFT)
	r.finish(off)
	if flush != nil && *flush {
		// A delete of set elements with no element list flushes the set.
		off := r.begin(nfnlSubsysNFT<<8|unix.NFT_MSG_DELSETELEM, unix.NLM_F_REQUEST|unix.NLM_F_ACK, family, 0)
		r.attrStr(unix.NFTA_SET_ELEM_LIST_TABLE, table)
		r.attrStr(unix.NFTA_SET_ELEM_LIST_SET, set)
		r.finish(off)
	}
	push := func(typ uint16, es []elem) {
		for len(es) > 0 {
			n := min(chunk, len(es))
			r.elemMsg(typ, family, table, set, es[:n])
			es = es[n:]
		}
	}
	if addFirst {
		push(unix.NFT_MSG_NEWSETELEM, add)
		push(unix.NFT_MSG_DELSETELEM, del)
	} else {
		push(unix.NFT_MSG_DELSETELEM, del)
		push(unix.NFT_MSG_NEWSETELEM, add)
	}
	endOff := r.begin(nfnlMsgBatchEnd, unix.NLM_F_REQUEST, 0, nfnlSubsysNFT)
	r.finish(endOff)

	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, len(r.b)+1<<20); err != nil {
		return err
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 1<<24); err != nil {
		return err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	if err := unix.Sendto(fd, r.b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("sendto: %w", err)
	}
	// One ack per message except the batch markers. The first failure is the answer.
	want := int(r.seq) - 2
	buf := make([]byte, 1<<16)
	var first error
	for want > 0 {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return fmt.Errorf("recv: %w", err)
		}
		p := buf[:n]
		for len(p) >= 16 {
			l := int(binary.NativeEndian.Uint32(p))
			if l < 16 || l > len(p) {
				break
			}
			if binary.NativeEndian.Uint16(p[4:]) == unix.NLMSG_ERROR {
				if e := int32(binary.NativeEndian.Uint32(p[16:])); e != 0 && first == nil {
					first = unix.Errno(-e)
				}
				want--
			}
			p = p[(l+3)&^3:]
		}
		if first != nil {
			return first
		}
	}
	return nil
}

// cmdRaw is the raw writer's counterpart to nl: replace, load, diff.
func cmdRaw(args []string) error {
	fs := flag.NewFlagSet("raw", flag.ExitOnError)
	op := fs.String("op", "replace", "load, replace, diff")
	famS := fs.String("fam", "inet", "family")
	setN := fs.String("set", "big", "set")
	oldF := fs.String("old", "", "old list")
	newF := fs.String("new", "", "new list")
	chunk := fs.Int("chunk", defaultChunk, "elements per message")
	family := fs.Int("family", 4, "4 or 6")
	addFirst := fs.Bool("addfirst", false, "diff: adds first")
	order := fs.String("order", "asc", "order")
	fs.Parse(args)
	t0 := time.Now()
	newI, err := loadCanon(*newF)
	if err != nil {
		return err
	}
	var oldI []iv
	if *oldF != "" {
		if oldI, err = loadCanon(*oldF); err != nil {
			return err
		}
	}
	tParse := time.Since(t0)
	fam := uint8(familyOf(*famS))
	t1 := time.Now()
	var del, add []elem
	flush := false
	switch *op {
	case "replace":
		flush = true
		add = ivsToElems(newI)
	case "load":
		add = ivsToElems(newI)
	case "diff":
		del, add = diffRangeElems(oldI, newI)
	default:
		return fmt.Errorf("op %s", *op)
	}
	if *order == "desc" {
		slices.Reverse(add)
	}
	if err := rawApply(fam, "t", *setN, *family, &flush, del, add, *chunk, *addFirst); err != nil {
		return err
	}
	fmt.Printf("op=raw-%s ranges=%d del=%d add=%d parse_ms=%d apply_ms=%d total_ms=%d %s\n", *op, len(newI), len(del), len(add),
		tParse.Milliseconds(), time.Since(t1).Milliseconds(), time.Since(t0).Milliseconds(), heapReport())
	return nil
}
