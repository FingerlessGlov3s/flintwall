package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// cmdNLParse reads the hex dump strace gives for sendmsg (strace -e trace=sendmsg -e write=all)
// and lists each set-element message in the nf_tables batch: how many elements it holds, its first
// and last, and any element sent twice. That shows what nft really asks the kernel to do.
func cmdNLParse(args []string) error {
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	// Dump lines look like: " | 00000  10 00 00 00 ...  ascii |". Each sendmsg starts at offset 0.
	var bufs [][]byte
	var cur []byte
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		l := sc.Text()
		if !strings.HasPrefix(l, " | ") {
			continue
		}
		fields := strings.Fields(l[3:])
		if len(fields) < 2 {
			continue
		}
		if fields[0] == "00000" && len(cur) > 0 {
			bufs = append(bufs, cur)
			cur = nil
		}
		for _, h := range fields[1:] {
			if len(h) != 2 {
				break
			}
			b, err := hex.DecodeString(h)
			if err != nil {
				break
			}
			cur = append(cur, b...)
		}
	}
	if len(cur) > 0 {
		bufs = append(bufs, cur)
	}
	type key struct {
		k   string
		end bool
	}
	seen := map[key]int{}
	msgNo := 0
	for _, p := range bufs {
		for len(p) >= 20 {
			l := int(binary.NativeEndian.Uint32(p))
			if l < 16 || l > len(p) {
				break
			}
			typ := binary.NativeEndian.Uint16(p[4:])
			if typ>>8 == nfnlSubsysNFT && (typ&0xff == unix.NFT_MSG_NEWSETELEM || typ&0xff == unix.NFT_MSG_DELSETELEM) {
				msgNo++
				name := "NEWSETELEM"
				if typ&0xff == unix.NFT_MSG_DELSETELEM {
					name = "DELSETELEM"
				}
				var list []key
				attrs(p[20:l], func(t uint16, v []byte) {
					if t&0x3fff != unix.NFTA_SET_ELEM_LIST_ELEMENTS {
						return
					}
					attrs(v, func(_ uint16, item []byte) {
						var e key
						attrs(item, func(t uint16, a []byte) {
							switch t & 0x3fff {
							case unix.NFTA_SET_ELEM_FLAGS:
								e.end = binary.BigEndian.Uint32(a)&nftSetElemEnd != 0
							case unix.NFTA_SET_ELEM_KEY:
								attrs(a, func(_ uint16, d []byte) {
									if addr, ok := netip.AddrFromSlice(d); ok {
										e.k = addr.String()
									}
								})
							}
						})
						list = append(list, e)
					})
				})
				dup := 0
				for _, e := range list {
					seen[e]++
					if seen[e] > 1 {
						dup++
						fmt.Printf("    sent again: %s end=%v\n", e.k, e.end)
					}
				}
				if len(list) > 0 {
					fmt.Printf("msg %d %s bytes=%d elements=%d first=%s(end=%v) last=%s(end=%v) repeated=%d\n", msgNo, name, l, len(list), list[0].k, list[0].end, list[len(list)-1].k, list[len(list)-1].end, dup)
				}
			}
			p = p[min((l+3)&^3, len(p)):]
		}
	}
	return nil
}

func attrs(b []byte, f func(t uint16, v []byte)) {
	for len(b) >= 4 {
		l := int(binary.NativeEndian.Uint16(b))
		t := binary.NativeEndian.Uint16(b[2:])
		if l < 4 || l > len(b) {
			return
		}
		f(t, b[4:l])
		b = b[min((l+3)&^3, len(b)):]
	}
}
