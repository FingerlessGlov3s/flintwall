//go:build linux

package netdev

import (
	"errors"
	"slices"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/testenv"
)

// linux/ethtool.h link mode bits, written out so the test doesn't use the table it checks.
const (
	bitHundredFull = 3
	bitGigFull     = 5
	bit2500Full    = 47
	bit5000Full    = 48
	linkModeBits   = 125 // __ETHTOOL_LINK_MODE_MASK_NBITS of the pinned kernel, three words and a bit of a fourth
)

func setBits(words []uint32, bits ...int) []uint32 {
	for _, b := range bits {
		words[b/32] |= 1 << (b % 32)
	}
	return words
}

// An EEE reply as the kernel builds it (compact bitsets, attribute numbers from
// ethtool_netlink_generated.h: modes-ours 2, active 4, enabled 5, tx-lpi 6, timer 7; bitset size 2,
// value 4, mask 5), with modes above bit 31 among those advertised.
func eeeReply(t *testing.T, advertised, supported []int) []byte {
	t.Helper()
	ae := netlink.NewAttributeEncoder()
	ae.Nested(1, func(nae *netlink.AttributeEncoder) error { nae.String(2, "eth0"); return nil })
	ae.Nested(2, func(nae *netlink.AttributeEncoder) error {
		nae.Uint32(2, linkModeBits)
		nae.Bytes(4, wordsBytes(setBits(make([]uint32, 4), advertised...)))
		nae.Bytes(5, wordsBytes(setBits(make([]uint32, 4), supported...)))
		return nil
	})
	ae.Uint8(4, 1)
	ae.Uint8(5, 1)
	ae.Uint8(6, 0)
	ae.Uint32(7, 17)
	b, err := ae.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseEEEKeepsModesAbove31(t *testing.T) {
	e, err := parseEEE(eeeReply(t, []int{bitGigFull, bit2500Full, bit5000Full}, []int{bitHundredFull, bitGigFull, bit2500Full, bit5000Full}))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := modeNames(e.Ours.Value), []string{"1G-baseT-full", "2.5G-baseT-full", "5G-baseT-full"}; !slices.Equal(got, want) {
		t.Errorf("advertised %v, want %v", got, want)
	}
	if got, want := modeNames(e.Ours.Mask), []string{"100M-baseT-full", "1G-baseT-full", "2.5G-baseT-full", "5G-baseT-full"}; !slices.Equal(got, want) {
		t.Errorf("supported %v, want %v", got, want)
	}
	if !e.Active || !e.Enabled || e.TxLPI || e.TxTimer != 17 || e.Ours.Size != linkModeBits {
		t.Errorf("%+v", e)
	}
	// The control, what the legacy ioctl could see: a port advertising only modes below bit 32.
	e, err = parseEEE(eeeReply(t, []int{bitHundredFull, bitGigFull}, []int{bitHundredFull, bitGigFull}))
	if err != nil || !slices.Equal(modeNames(e.Ours.Value), []string{"100M-baseT-full", "1G-baseT-full"}) {
		t.Errorf("%v %v", e, err)
	}
}

// A set carries only what changed, so a timer change doesn't rewrite the advertised modes (and
// drop 2.5G and 5G with a 32-bit mask), and a mode change carries the whole list at the kernel's size.
func TestEEESetCarriesOnlyWhatChanged(t *testing.T) {
	attrs := func(c eeeChange) map[uint16]bool {
		b, err := c.encode("eth0")
		if err != nil {
			t.Fatal(err)
		}
		ad, err := netlink.NewAttributeDecoder(b)
		if err != nil {
			t.Fatal(err)
		}
		got := map[uint16]bool{}
		for ad.Next() {
			got[ad.Type()] = true
		}
		return got
	}
	timer := uint32(50)
	if got := attrs(eeeChange{TxTimer: &timer}); !got[1] || !got[7] || got[2] || got[5] || got[6] || len(got) != 2 {
		t.Errorf("timer only: %v", got)
	}
	words, err := eeeModeWords([]string{"1G-baseT-full", "2.5G-baseT-full", "5G-baseT-full"}, linkModeBits)
	if err != nil {
		t.Fatal(err)
	}
	if want := setBits(make([]uint32, 4), bitGigFull, bit2500Full, bit5000Full); !slices.Equal(words, want) {
		t.Errorf("modes %x, want %x", words, want)
	}
	if got := attrs(eeeChange{Modes: words, ModesSize: linkModeBits}); !got[2] || len(got) != 2 {
		t.Errorf("modes only: %v", got)
	}
	// A mode the kernel's list doesn't reach is refused by name, and one inside it isn't.
	if _, err := eeeModeWords([]string{"1G-baseT-full"}, 32); err != nil {
		t.Errorf("1G fits in 32 bits: %v", err)
	}
	if _, err := eeeModeWords([]string{"2.5G-baseT-full"}, 32); err == nil {
		t.Error("2.5G is bit 47 and can't be expressed in 32 bits")
	}
}

// The request reaches the kernel's ethtool family. A device that isn't there is told apart from
// one with no EEE, so the answer is the kernel's and not a failure of ours.
func TestEEEGetAsksTheKernel(t *testing.T) {
	testenv.NeedRoot(t, "root is needed")
	_, err := eeeGet("lo")
	if !errors.Is(err, unix.EOPNOTSUPP) {
		t.Errorf("lo has no EEE, want operation not supported: %v", err)
	}
	_, err = eeeGet("nosuchdev0")
	if !errors.Is(err, unix.ENODEV) {
		t.Errorf("a missing device, want no such device: %v", err)
	}
}
