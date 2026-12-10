//go:build linux

package netdev

import (
	"errors"
	"fmt"
	"sync"

	"github.com/mdlayher/genetlink"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nlenc"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/schema/iface"
)

// EEE goes through ethtool's netlink interface. The ETHTOOL_GEEE and SETEEE ioctls carry 32-bit
// masks, so a mode above bit 31 (2500baseT is bit 47, 5000baseT bit 48) can't be read or written
// there, and the kernel holds EEE modes as link-mode bitmaps since 6.9. The numbers are
// from linux/ethtool_netlink_generated.h.
const (
	ethnlFamily = "ethtool"

	ethnlMsgEEEGet = 23 // ETHTOOL_MSG_EEE_GET
	ethnlMsgEEESet = 24 // ETHTOOL_MSG_EEE_SET

	ethnlAHeader      = 1 // ETHTOOL_A_EEE_HEADER
	ethnlAEEEOurs     = 2 // ETHTOOL_A_EEE_MODES_OURS
	ethnlAEEEPeer     = 3 // ETHTOOL_A_EEE_MODES_PEER
	ethnlAEEEActive   = 4 // ETHTOOL_A_EEE_ACTIVE
	ethnlAEEEEnabled  = 5 // ETHTOOL_A_EEE_ENABLED
	ethnlAEEETxLPI    = 6 // ETHTOOL_A_EEE_TX_LPI_ENABLED
	ethnlAEEETxTimer  = 7 // ETHTOOL_A_EEE_TX_LPI_TIMER
	ethnlAHeaderName  = 2 // ETHTOOL_A_HEADER_DEV_NAME
	ethnlAHeaderFlags = 3 // ETHTOOL_A_HEADER_FLAGS

	ethnlABitsetNoMask = 1 // ETHTOOL_A_BITSET_NOMASK
	ethnlABitsetSize   = 2 // ETHTOOL_A_BITSET_SIZE
	ethnlABitsetValue  = 4 // ETHTOOL_A_BITSET_VALUE
	ethnlABitsetMask   = 5 // ETHTOOL_A_BITSET_MASK

	ethnlFlagCompact   = 1 // ETHTOOL_FLAG_COMPACT_BITSETS
	ethnlFlagOmitReply = 2 // ETHTOOL_FLAG_OMIT_REPLY
)

// The driver settings are written through ethtool netlink too, for its extended acknowledgements:
// the ioctl answers a refusal with an errno alone ("invalid argument"), and netlink with the
// kernel's reason as well ("requested channel counts are too low for existing indirection table").
// Reads stay on the ioctl, which reports the same values (A-2723). Numbers from
// linux/ethtool_netlink_generated.h of the pinned kernel.
const (
	ethnlMsgFeaturesSet = 12 // ETHTOOL_MSG_FEATURES_SET
	ethnlMsgRingsSet    = 16 // ETHTOOL_MSG_RINGS_SET
	ethnlMsgChannelsSet = 18 // ETHTOOL_MSG_CHANNELS_SET
	ethnlMsgCoalesceSet = 20 // ETHTOOL_MSG_COALESCE_SET
	ethnlMsgRSSSet      = 48 // ETHTOOL_MSG_RSS_SET, since 6.17

	ethnlAFeaturesWanted = 3 // ETHTOOL_A_FEATURES_WANTED

	ethnlARingsRx = 6 // ETHTOOL_A_RINGS_RX
	ethnlARingsTx = 9 // ETHTOOL_A_RINGS_TX

	ethnlAChannelsRx       = 6 // ETHTOOL_A_CHANNELS_RX_COUNT
	ethnlAChannelsTx       = 7 // ETHTOOL_A_CHANNELS_TX_COUNT
	ethnlAChannelsCombined = 9 // ETHTOOL_A_CHANNELS_COMBINED_COUNT

	ethnlACoalesceRxUsecs = 2 // ETHTOOL_A_COALESCE_RX_USECS
	ethnlACoalesceTxUsecs = 6 // ETHTOOL_A_COALESCE_TX_USECS

	ethnlARSSIndir = 4 // ETHTOOL_A_RSS_INDIR, an array of u32; empty gives the table back to the driver
	ethnlARSSHkey  = 5 // ETHTOOL_A_RSS_HKEY
)

// nlError is a refusal from the kernel over netlink: the errno, and the reason the kernel gave in
// its extended acknowledgement, if it gave one.
type nlError struct {
	Errno unix.Errno
	Msg   string
}

func (e *nlError) Error() string {
	if e.Msg == "" {
		return e.Errno.Error()
	}
	return e.Errno.Error() + ": " + e.Msg
}

func (e *nlError) Unwrap() error { return e.Errno }

// kernelRefusal turns the library's error into the kernel's errno and reason. Anything that is not
// the kernel's answer comes back as it was.
func kernelRefusal(err error) error {
	var oe *netlink.OpError
	var en unix.Errno
	if errors.As(err, &oe) && errors.As(oe.Err, &en) {
		return &nlError{Errno: en, Msg: oe.Message}
	}
	return err
}

// ethnl is one netlink socket to the ethtool family, kept for every call: opening one and asking
// for the family costs more than the call.
var ethnl struct {
	mu      sync.Mutex
	c       *genetlink.Conn
	id      uint16
	version uint8
}

// ethnlDo sends one request and returns its replies. A kernel answer, such as operation not
// supported, leaves the socket as it is, and anything else drops it so the next call dials again.
func ethnlDo(cmd uint8, flags netlink.HeaderFlags, data []byte) ([]genetlink.Message, error) {
	ethnl.mu.Lock()
	defer ethnl.mu.Unlock()
	if ethnl.c == nil {
		c, err := genetlink.Dial(nil)
		if err != nil {
			return nil, err
		}
		// Without extended acknowledgements a refusal would come back with no reason, which is what
		// moving the writes here is for, so a socket that can't have them isn't used.
		if err := c.SetOption(netlink.ExtendedAcknowledge, true); err != nil {
			c.Close()
			return nil, fmt.Errorf("asking netlink for the kernel's reasons: %w", err)
		}
		f, err := c.GetFamily(ethnlFamily)
		if err != nil {
			c.Close()
			return nil, err
		}
		ethnl.c, ethnl.id, ethnl.version = c, f.ID, f.Version
	}
	msgs, err := ethnl.c.Execute(genetlink.Message{
		Header: genetlink.Header{Command: cmd, Version: ethnl.version},
		Data:   data,
	}, ethnl.id, flags)
	if err != nil {
		var en unix.Errno
		if !errors.As(err, &en) {
			ethnl.c.Close()
			ethnl.c = nil
		}
		return nil, kernelRefusal(err)
	}
	return msgs, nil
}

// ethnlHeader encodes the request header every ethtool netlink request starts with.
func ethnlHeader(ae *netlink.AttributeEncoder, name string, flags uint32) {
	ae.Nested(ethnlAHeader, func(nae *netlink.AttributeEncoder) error {
		nae.String(ethnlAHeaderName, name)
		nae.Uint32(ethnlAHeaderFlags, flags)
		return nil
	})
}

// bitset is an ethtool netlink bitset in its compact form: Size bits, as 32-bit words, with the
// bits that are set in Value and, in a reply, the bits that exist in Mask.
type bitset struct {
	Size        uint32
	Value, Mask []uint32
}

func bytesWords(b []byte) []uint32 {
	out := make([]uint32, 0, (len(b)+3)/4)
	for i := 0; i < len(b); i += 4 {
		var w [4]byte
		copy(w[:], b[i:])
		out = append(out, nlenc.Uint32(w[:]))
	}
	return out
}

func wordsBytes(w []uint32) []byte {
	b := make([]byte, 4*len(w))
	for i, v := range w {
		nlenc.PutUint32(b[4*i:4*i+4], v)
	}
	return b
}

func parseBitset(nad *netlink.AttributeDecoder) (bitset, error) {
	var bs bitset
	for nad.Next() {
		switch nad.Type() {
		case ethnlABitsetSize:
			bs.Size = nad.Uint32()
		case ethnlABitsetValue:
			bs.Value = bytesWords(nad.Bytes())
		case ethnlABitsetMask:
			bs.Mask = bytesWords(nad.Bytes())
		case ethnlABitsetNoMask:
		default:
			// ETHTOOL_A_BITSET_BITS is the verbose form, which a request without the compact flag gets.
			return bs, fmt.Errorf("the kernel answered with a bitset in a form this reader doesn't take (attribute %d)", nad.Type())
		}
	}
	return bs, nad.Err()
}

// eeeInfo is what ETHTOOL_MSG_EEE_GET answers.
type eeeInfo struct {
	Enabled, TxLPI, Active bool
	TxTimer                uint32
	Ours                   bitset // the modes advertised, with the modes the port can advertise as its mask
}

func parseEEE(data []byte) (eeeInfo, error) {
	var e eeeInfo
	ad, err := netlink.NewAttributeDecoder(data)
	if err != nil {
		return e, err
	}
	for ad.Next() {
		switch ad.Type() {
		case ethnlAEEEOurs:
			ad.Nested(func(nad *netlink.AttributeDecoder) error {
				var err error
				e.Ours, err = parseBitset(nad)
				return err
			})
		case ethnlAEEEActive:
			e.Active = ad.Uint8() != 0
		case ethnlAEEEEnabled:
			e.Enabled = ad.Uint8() != 0
		case ethnlAEEETxLPI:
			e.TxLPI = ad.Uint8() != 0
		case ethnlAEEETxTimer:
			e.TxTimer = ad.Uint32()
		}
	}
	return e, ad.Err()
}

// eeeGet reads a port's EEE settings, every mode of them.
func eeeGet(name string) (eeeInfo, error) {
	ae := netlink.NewAttributeEncoder()
	ethnlHeader(ae, name, ethnlFlagCompact)
	data, err := ae.Encode()
	if err != nil {
		return eeeInfo{}, err
	}
	msgs, err := ethnlDo(ethnlMsgEEEGet, netlink.Request, data)
	if err != nil {
		return eeeInfo{}, err
	}
	if len(msgs) == 0 {
		return eeeInfo{}, errors.New("the kernel gave no EEE answer")
	}
	return parseEEE(msgs[0].Data)
}

// eeeChange is what to write. A nil field is left as it is, so a row that sets only the timer
// doesn't touch the advertised modes.
type eeeChange struct {
	Enabled, TxLPI *bool
	TxTimer        *uint32
	Modes          []uint32 // the whole advertisement, in Size bits
	ModesSize      uint32
}

func (c eeeChange) encode(name string) ([]byte, error) {
	ae := netlink.NewAttributeEncoder()
	ethnlHeader(ae, name, ethnlFlagOmitReply)
	if c.Modes != nil {
		ae.Nested(ethnlAEEEOurs, func(nae *netlink.AttributeEncoder) error {
			nae.Flag(ethnlABitsetNoMask, true)
			nae.Uint32(ethnlABitsetSize, c.ModesSize)
			nae.Bytes(ethnlABitsetValue, wordsBytes(c.Modes))
			return nil
		})
	}
	if c.Enabled != nil {
		ae.Uint8(ethnlAEEEEnabled, uint8(b2u(*c.Enabled)))
	}
	if c.TxLPI != nil {
		ae.Uint8(ethnlAEEETxLPI, uint8(b2u(*c.TxLPI)))
	}
	if c.TxTimer != nil {
		ae.Uint32(ethnlAEEETxTimer, *c.TxTimer)
	}
	return ae.Encode()
}

func eeeSet(name string, c eeeChange) error {
	data, err := c.encode(name)
	if err != nil {
		return err
	}
	_, err = ethnlDo(ethnlMsgEEESet, netlink.Request|netlink.Acknowledge, data)
	return err
}

// eeeModeWords turns link mode names into the words of a bitset of size bits. A mode beyond the
// kernel's list can't be written and is refused by name, where the legacy ioctl dropped it.
func eeeModeWords(names []string, size uint32) ([]uint32, error) {
	out := make([]uint32, (size+31)/32)
	for _, name := range names {
		if name == "" {
			continue
		}
		bit, ok := iface.LinkModeBit(name)
		if !ok {
			return nil, fmt.Errorf("unknown link mode %s", name)
		}
		if uint32(bit) >= size {
			return nil, fmt.Errorf("link mode %s is beyond the %d modes this kernel holds EEE for", name, size)
		}
		out[bit/32] |= 1 << (bit % 32)
	}
	return out, nil
}

// ethnlSet sends one set request, with the attributes put adds after the header, and waits for the
// kernel's acknowledgement. A refusal comes back with the kernel's reason.
func ethnlSet(cmd uint8, name string, put func(ae *netlink.AttributeEncoder)) error {
	data, err := ethnlSetData(name, put)
	if err != nil {
		return err
	}
	_, err = ethnlDo(cmd, netlink.Request|netlink.Acknowledge, data)
	return err
}

func ethnlSetData(name string, put func(ae *netlink.AttributeEncoder)) ([]byte, error) {
	ae := netlink.NewAttributeEncoder()
	ethnlHeader(ae, name, ethnlFlagOmitReply)
	put(ae)
	return ae.Encode()
}

// u32Attr is one numeric attribute of a set request, written only when Set.
type u32Attr struct {
	Type uint16
	Val  uint32
	Set  bool
}

func putU32s(attrs ...u32Attr) func(ae *netlink.AttributeEncoder) {
	return func(ae *netlink.AttributeEncoder) {
		for _, a := range attrs {
			if a.Set {
				ae.Uint32(a.Type, a.Val)
			}
		}
	}
}

// featuresData is a FEATURES_SET request's wanted bitset: the features in mask to change, each to
// its bit in val, numbered as the kernel's feature string set is, of which there are n.
func featuresData(name string, n int, val, mask []uint32) ([]byte, error) {
	return ethnlSetData(name, func(ae *netlink.AttributeEncoder) {
		ae.Nested(ethnlAFeaturesWanted, func(nae *netlink.AttributeEncoder) error {
			nae.Uint32(ethnlABitsetSize, uint32(n))
			nae.Bytes(ethnlABitsetValue, wordsBytes(val))
			nae.Bytes(ethnlABitsetMask, wordsBytes(mask))
			return nil
		})
	})
}

// rssData is an RSS_SET request for the port's main table: reset hands the table back to the
// driver, a table writes that one, and a key writes the hash key. Nil leaves either as it is.
func rssData(name string, reset bool, table []uint32, key []byte) ([]byte, error) {
	return ethnlSetData(name, func(ae *netlink.AttributeEncoder) {
		switch {
		case reset:
			ae.Bytes(ethnlARSSIndir, []byte{})
		case table != nil:
			ae.Bytes(ethnlARSSIndir, wordsBytes(table))
		}
		if key != nil {
			ae.Bytes(ethnlARSSHkey, key)
		}
	})
}
