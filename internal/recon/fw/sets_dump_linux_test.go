//go:build linux

package fw

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/compile/nft"
)

func tnlAttr(t uint16, payload ...[]byte) []byte {
	var body []byte
	for _, p := range payload {
		body = append(body, p...)
	}
	b := binary.NativeEndian.AppendUint16(nil, uint16(4+len(body)))
	b = binary.NativeEndian.AppendUint16(b, t)
	b = append(b, body...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// setElemMsg is a NEWSETELEM message with the given elements (address, is-end), as the kernel sends
// a dump of an interval set: a start and an end element for each range.
func setElemMsg(seq uint32, flags uint16, elems ...setKey) []byte {
	var items []byte
	for _, e := range elems {
		var item []byte
		item = append(item, tnlAttr(unix.NFTA_SET_ELEM_KEY, tnlAttr(unix.NFTA_DATA_VALUE, e.addr.AsSlice()))...)
		if e.end {
			item = append(item, tnlAttr(unix.NFTA_SET_ELEM_FLAGS, binary.BigEndian.AppendUint32(nil, nftSetElemEnd))...)
		}
		items = append(items, tnlAttr(1, item)...)
	}
	payload := append([]byte{unix.AF_INET, 0, 0, 0}, tnlAttr(unix.NFTA_SET_ELEM_LIST_ELEMENTS, items)...)
	return nlMsg(nfnlSubsysNFT<<8|unix.NFT_MSG_NEWSETELEM, flags|unix.NLM_F_MULTI, seq, payload)
}

func nlMsg(typ, flags uint16, seq uint32, payload []byte) []byte {
	b := binary.NativeEndian.AppendUint32(nil, uint32(16+len(payload)))
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = binary.NativeEndian.AppendUint16(b, flags)
	b = binary.NativeEndian.AppendUint32(b, seq)
	b = binary.NativeEndian.AppendUint32(b, 0)
	return append(b, payload...)
}

func dumpDone(seq uint32, flags uint16) []byte {
	return nlMsg(unix.NLMSG_DONE, flags|unix.NLM_F_MULTI, seq, []byte{0, 0, 0, 0})
}

// feed returns the read end of a datagram socket that holds these messages, one datagram each.
func feedDump(t *testing.T, msgs ...[]byte) int {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fds[0]); unix.Close(fds[1]) })
	for _, m := range msgs {
		if _, err := unix.Write(fds[1], m); err != nil {
			t.Fatal(err)
		}
	}
	return fds[0]
}

// A dump the kernel flags NLM_F_DUMP_INTR is not taken as the set's contents. The flag is
// set by the kernel on a data message or on the last one, and the messages are built by hand from
// the format. The control is the same messages without the flag, which read as the range.
func TestSetDumpInterrupted(t *testing.T) {
	const seq = 7
	a := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	elems := []setKey{{addr: a("192.0.2.0")}, {addr: a("192.0.3.0"), end: true}}
	want := []nft.Range{{First: a("192.0.2.0"), Last: a("192.0.2.255")}}

	rs, ok, err := readSetDump(feedDump(t, setElemMsg(seq, 0, elems...), dumpDone(seq, 0)), seq, 0)
	if err != nil || !ok || len(rs) != 1 || rs[0] != want[0] {
		t.Fatalf("the control: %v %v %v", rs, ok, err)
	}
	for name, msgs := range map[string][][]byte{
		"on the data":     {setElemMsg(seq, unix.NLM_F_DUMP_INTR, elems...), dumpDone(seq, 0)},
		"on the last one": {setElemMsg(seq, 0, elems...), dumpDone(seq, unix.NLM_F_DUMP_INTR)},
		"on a later part": {setElemMsg(seq, 0, elems[0]), setElemMsg(seq, unix.NLM_F_DUMP_INTR, elems[1]), dumpDone(seq, 0)},
	} {
		rs, ok, err := readSetDump(feedDump(t, msgs...), seq, 0)
		if !errors.Is(err, errDumpInterrupted) || ok || rs != nil {
			t.Errorf("%s: %v %v %v", name, rs, ok, err)
		}
	}
	// A flag on another request's message (another sequence number) says nothing about this one.
	rs, ok, err = readSetDump(feedDump(t, setElemMsg(seq+1, unix.NLM_F_DUMP_INTR, elems...), setElemMsg(seq, 0, elems...), dumpDone(seq, 0)), seq, 0)
	if err != nil || !ok || len(rs) != 1 {
		t.Errorf("another sequence's flag: %v %v %v", rs, ok, err)
	}
}

func TestSetDumpRetries(t *testing.T) {
	good := []nft.Range{{First: netip.MustParseAddr("192.0.2.0"), Last: netip.MustParseAddr("192.0.2.255")}}
	calls := 0
	rs, ok, err := retrySetDump(func() ([]nft.Range, bool, error) {
		calls++
		if calls < 3 {
			return nil, false, errDumpInterrupted
		}
		return good, true, nil
	})
	if err != nil || !ok || len(rs) != 1 || calls != 3 {
		t.Errorf("interrupted twice, then clean: %v %v %v after %d", rs, ok, err, calls)
	}
	// An interruption that never ends is an error, reported, and not a short list.
	calls = 0
	rs, ok, err = retrySetDump(func() ([]nft.Range, bool, error) { calls++; return nil, false, errDumpInterrupted })
	if !errors.Is(err, errDumpInterrupted) || ok || rs != nil || calls != setDumpTries {
		t.Errorf("always interrupted: %v %v %v after %d", rs, ok, err, calls)
	}
	// Another error is not retried.
	calls = 0
	boom := errors.New("boom")
	_, _, err = retrySetDump(func() ([]nft.Range, bool, error) { calls++; return nil, false, boom })
	if err != boom || calls != 1 {
		t.Errorf("another error: %v after %d", err, calls)
	}
}
