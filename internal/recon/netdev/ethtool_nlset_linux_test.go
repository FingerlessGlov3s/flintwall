//go:build linux

package netdev

import (
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/mdlayher/netlink"
	vnl "github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/testenv"
)

// attrsOf decodes a request's top-level attributes, with each one's payload.
func attrsOf(t *testing.T, b []byte) map[uint16][]byte {
	t.Helper()
	ad, err := netlink.NewAttributeDecoder(b)
	if err != nil {
		t.Fatal(err)
	}
	out := map[uint16][]byte{}
	for ad.Next() {
		out[ad.Type()] = slices.Clone(ad.Bytes())
	}
	if err := ad.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// default is an empty indirection table, which the kernel takes as "give it back to the driver"; a
// table is its entries as native u32s; a key is its bytes; and nothing asked for is sent. The
// numbers are linux/ethtool_netlink_generated.h's: header 1, indir 4, hkey 5 (A-2722).
func TestRSSRequest(t *testing.T) {
	b, err := rssData("eth0", true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := attrsOf(t, b)
	if v, ok := got[4]; !ok || len(v) != 0 || len(got) != 2 {
		t.Errorf("default: %v", got)
	}
	b, _ = rssData("eth0", false, []uint32{0, 1, 0, 1}, nil)
	got = attrsOf(t, b)
	if v := got[4]; len(v) != 16 || nl.NativeEndian().Uint32(v[4:8]) != 1 || nl.NativeEndian().Uint32(v[8:12]) != 0 {
		t.Errorf("table: % x", got[4])
	}
	if _, ok := got[5]; ok {
		t.Error("a table alone sends a key")
	}
	// The control: a key alone leaves the table out, so the kernel doesn't reset it.
	b, _ = rssData("eth0", false, nil, []byte{0x6d, 0x5a})
	got = attrsOf(t, b)
	if _, ok := got[4]; ok || !slices.Equal(got[5], []byte{0x6d, 0x5a}) {
		t.Errorf("key only: %v", got)
	}
}

// The wanted features go as a compact bitset of the kernel's feature count, with the fields'
// changeable features in the mask and those turned on in the value. Size 2, value 4, mask 5.
func TestFeaturesRequest(t *testing.T) {
	names := make([]string, 40)
	for i := range names {
		names[i] = "x"
	}
	names[3], names[33], names[34] = "tx-scatter-gather", "rx-ntuple-filter", "tx-scatter-gather-fraglist"
	cur := []featureBlock{{available: 1 << 3}, {available: 1<<1 | 1<<2}}
	val, mask := featureWords(names, cur, map[string]string{"sg": "on", "ntuple": "off"})
	if !slices.Equal(mask, []uint32{1 << 3, 1<<1 | 1<<2}) || !slices.Equal(val, []uint32{1 << 3, 1 << 2}) {
		t.Errorf("val %x mask %x", val, mask)
	}
	// The control: a feature the driver can't change isn't asked for.
	cur[1].available = 1 << 2
	if _, mask := featureWords(names, cur, map[string]string{"ntuple": "on"}); mask[1] != 0 {
		t.Errorf("ntuple not available, mask %x", mask)
	}
	b, err := featuresData("eth0", len(names), val, mask)
	if err != nil {
		t.Fatal(err)
	}
	ad, _ := netlink.NewAttributeDecoder(attrsOf(t, b)[3])
	bs, err := parseBitset(ad)
	if err != nil || bs.Size != 40 || !slices.Equal(bs.Value, val) || !slices.Equal(bs.Mask, mask) {
		t.Errorf("%+v %v", bs, err)
	}
}

// The kernel's reason travels with its errno, and errText gives both.
func TestKernelRefusalKeepsTheReason(t *testing.T) {
	err := kernelRefusal(&netlink.OpError{Op: "receive", Err: unix.EINVAL, Message: "requested channel counts are too low for existing indirection table (1)"})
	if !errors.Is(err, unix.EINVAL) {
		t.Errorf("the errno is lost: %v", err)
	}
	if got := errText(err); got != "invalid argument: requested channel counts are too low for existing indirection table (1)" {
		t.Errorf("%q", got)
	}
	// The control: with no reason, the errno alone, as the ioctl gave.
	if got := errText(kernelRefusal(&netlink.OpError{Op: "receive", Err: unix.EOPNOTSUPP})); got != "operation not supported" {
		t.Errorf("%q", got)
	}
	if !strings.Contains(errText(errors.New("other")), "other") {
		t.Error("an error that isn't the kernel's is lost")
	}
}

// On a real kernel, as root: a refusal comes back with the kernel's reason, the one ethtool's netlink
// path is given, and a value the kernel takes is written. A veth is the port: its channels are the
// core's to check (A-2723).
func TestNetlinkSetCarriesTheKernelsReason(t *testing.T) {
	testenv.NeedRoot(t, "root is needed")
	la := vnl.NewLinkAttrs()
	la.Name = "fwnlt0"
	if err := vnl.LinkAdd(&vnl.Veth{LinkAttrs: la, PeerName: "fwnlt1"}); err != nil {
		t.Skip("can't make a veth here: ", err)
	}
	defer func() {
		if l, err := vnl.LinkByName("fwnlt0"); err == nil {
			vnl.LinkDel(l)
		}
	}()
	err := ethnlSet(ethnlMsgChannelsSet, "fwnlt0", putU32s(u32Attr{Type: ethnlAChannelsRx, Val: 100000, Set: true}))
	var ne *nlError
	if !errors.As(err, &ne) || ne.Errno != unix.EINVAL || ne.Msg == "" {
		t.Fatalf("rx channels 100000 on a veth: %v", err)
	}
	t.Logf("the kernel said: %v", err)
	if out, xerr := exec.Command("ethtool", "-L", "fwnlt0", "rx", "100000").CombinedOutput(); xerr == nil {
		t.Errorf("ethtool lowered nothing, but succeeded: %s", out)
	} else if !strings.Contains(string(out), "netlink error: "+ne.Msg) {
		t.Errorf("ethtool was told %q, and Flintwall %q", out, ne.Msg)
	}
	// The positive control: one rx channel, which a veth always has, is taken.
	if err := ethnlSet(ethnlMsgChannelsSet, "fwnlt0", putU32s(u32Attr{Type: ethnlAChannelsRx, Val: 1, Set: true})); err != nil {
		t.Errorf("rx channels 1: %v", err)
	}
	// A missing device is the kernel's answer too.
	if err := ethnlSet(ethnlMsgRingsSet, "nosuchdev0", putU32s(u32Attr{Type: ethnlARingsRx, Val: 64, Set: true})); !errors.Is(err, unix.ENODEV) {
		t.Errorf("a missing device: %v", err)
	}
}
