//go:build linux

package netdev

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// headerValues reads the #define lines of linux/ethtool.h that are a number or 1 << n.
func headerValues(t *testing.T) map[string]uint64 {
	t.Helper()
	b, err := os.ReadFile("/usr/include/linux/ethtool.h")
	if err != nil {
		t.Skip("no kernel headers on this machine: ", err)
	}
	out := map[string]uint64{}
	re := regexp.MustCompile(`(?m)^#define\s+(\w+)\s+(?:(0[xX][0-9a-fA-F]+)|\(1\s*<<\s*(\d+)\))`)
	for _, m := range re.FindAllStringSubmatch(string(b), -1) {
		if m[2] != "" {
			v, _ := strconv.ParseUint(m[2], 0, 64)
			out[m[1]] = v
		} else {
			n, _ := strconv.Atoi(m[3])
			out[m[1]] = 1 << n
		}
	}
	// ETHTOOL_FEC_* are 1 << (the enum's position), the enum counting from ETHTOOL_FEC_NONE_BIT.
	if i := strings.Index(string(b), "ETHTOOL_FEC_NONE_BIT,"); i >= 0 {
		n := 0
		for _, line := range strings.Split(string(b)[i:], "\n") {
			name, _, _ := strings.Cut(strings.TrimSpace(line), ",")
			if !strings.HasPrefix(name, "ETHTOOL_FEC_") || !strings.HasSuffix(name, "_BIT") {
				break
			}
			out[strings.TrimSuffix(name, "_BIT")] = 1 << n
			n++
		}
	}
	return out
}

// Every command number and bit the knobs use, against the header on this machine, so a typo in a
// constant or a table can't agree with itself.
func TestKnobConstantsMatchTheHeader(t *testing.T) {
	h := headerValues(t)
	for name, got := range map[string]uint64{
		"ETHTOOL_GWOL": ethtoolGWol, "ETHTOOL_SWOL": ethtoolSWol,
		"ETHTOOL_GCOALESCE": ethtoolGCoalesce, "ETHTOOL_GRINGPARAM": ethtoolGRingParam,
		"ETHTOOL_GRXFH": ethtoolGRxFH, "ETHTOOL_SRXFH": ethtoolSRxFH, "ETHTOOL_GRXRINGS": ethtoolGRxRings,
		"ETHTOOL_GCHANNELS": ethtoolGChannels, "ETHTOOL_GRSSH": ethtoolGRSSH,
		"ETHTOOL_GFECPARAM": ethtoolGFecParam, "ETHTOOL_SFECPARAM": ethtoolSFecParam,
		// The bits the tests hold as literals.
		"RXH_L2DA": rxhL2DA, "RXH_VLAN": rxhVLAN, "RXH_L3_PROTO": rxhL3Proto, "RXH_IP_SRC": rxhIPSrc,
		"RXH_IP_DST": rxhIPDst, "RXH_L4_B_0_1": rxhL4B01, "RXH_L4_B_2_3": rxhL4B23,
		"RXH_GTP_TEID": rxhGTPTEID, "RXH_IP6_FL": rxhIP6FL, "RXH_DISCARD": rxhDiscard,
		"ETHTOOL_FEC_NONE": fecNone, "ETHTOOL_FEC_AUTO": fecAuto, "ETHTOOL_FEC_OFF": fecOff,
		"ETHTOOL_FEC_RS": fecRS, "ETHTOOL_FEC_BASER": fecBaseR, "ETHTOOL_FEC_LLRS": fecLLRS,
		"WAKE_PHY": 1 << 0, "WAKE_UCAST": 1 << 1, "WAKE_MCAST": 1 << 2, "WAKE_BCAST": 1 << 3,
		"WAKE_ARP": 1 << 4, "WAKE_MAGIC": 1 << 5, "WAKE_MAGICSECURE": 1 << 6, "WAKE_FILTER": 1 << 7,
	} {
		want, ok := h[name]
		if !ok {
			t.Errorf("%s isn't in this machine's linux/ethtool.h", name)
			continue
		}
		if want != got {
			t.Errorf("%s = %#x here, %#x in the header", name, got, want)
		}
	}
	// The control: the reader sees a value it should not match.
	if v, ok := h["ETHTOOL_GWOL"]; !ok || v == ethtoolSWol {
		t.Errorf("the header read gives GWOL %#x (found %v)", v, ok)
	}
	// The knobs' own tables, against the header.
	for _, w := range fecWords {
		name := map[string]string{"auto": "ETHTOOL_FEC_AUTO", "off": "ETHTOOL_FEC_OFF", "rs": "ETHTOOL_FEC_RS", "baser": "ETHTOOL_FEC_BASER", "llrs": "ETHTOOL_FEC_LLRS"}[w.word]
		if h[name] != uint64(w.bit) {
			t.Errorf("fec %s = %#x, header %s = %#x", w.word, w.bit, name, h[name])
		}
	}
	for _, f := range flowFields {
		name := map[byte]string{'m': "RXH_L2DA", 'v': "RXH_VLAN", 't': "RXH_L3_PROTO", 's': "RXH_IP_SRC", 'd': "RXH_IP_DST", 'f': "RXH_L4_B_0_1", 'n': "RXH_L4_B_2_3", 'e': "RXH_GTP_TEID", 'l': "RXH_IP6_FL"}[f.letter]
		if h[name] != f.bit {
			t.Errorf("flow letter %c = %#x, header %s = %#x", f.letter, f.bit, name, h[name])
		}
	}
}

// enumValues reads the enumerators of every enum in a header, counting as C does.
func enumValues(src string) map[string]uint64 {
	out := map[string]uint64{}
	for _, blk := range regexp.MustCompile(`(?s)enum\s*\w*\s*\{(.*?)\}`).FindAllStringSubmatch(src, -1) {
		body := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(blk[1], "")
		next := uint64(0)
		for _, item := range strings.Split(body, ",") {
			name, val, has := strings.Cut(strings.TrimSpace(item), "=")
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if has {
				v, err := strconv.ParseUint(strings.TrimSpace(val), 0, 64)
				if err != nil {
					// An enumerator defined by another (__X_CNT, X_MAX = __X_CNT - 1) ends what can be counted.
					break
				}
				next = v
			}
			out[name] = next
			next++
		}
	}
	return out
}

// The ethtool netlink numbers the writes use, against the kernel's generated header on this
// machine (A-2723). The values are written by hand in the code, so a wrong one can't agree with
// itself.
func TestNetlinkConstantsMatchTheHeader(t *testing.T) {
	b, err := os.ReadFile("/usr/include/linux/ethtool_netlink_generated.h")
	if err != nil {
		t.Skip("no ethtool netlink header on this machine: ", err)
	}
	h := enumValues(string(b))
	for name, got := range map[string]uint64{
		"ETHTOOL_MSG_FEATURES_SET": ethnlMsgFeaturesSet, "ETHTOOL_MSG_RINGS_SET": ethnlMsgRingsSet,
		"ETHTOOL_MSG_CHANNELS_SET": ethnlMsgChannelsSet, "ETHTOOL_MSG_COALESCE_SET": ethnlMsgCoalesceSet,
		"ETHTOOL_MSG_RSS_SET": ethnlMsgRSSSet, "ETHTOOL_MSG_EEE_GET": ethnlMsgEEEGet, "ETHTOOL_MSG_EEE_SET": ethnlMsgEEESet,
		"ETHTOOL_A_FEATURES_WANTED": ethnlAFeaturesWanted, "ETHTOOL_A_RINGS_RX": ethnlARingsRx, "ETHTOOL_A_RINGS_TX": ethnlARingsTx,
		"ETHTOOL_A_CHANNELS_RX_COUNT": ethnlAChannelsRx, "ETHTOOL_A_CHANNELS_TX_COUNT": ethnlAChannelsTx,
		"ETHTOOL_A_CHANNELS_COMBINED_COUNT": ethnlAChannelsCombined,
		"ETHTOOL_A_COALESCE_RX_USECS":       ethnlACoalesceRxUsecs, "ETHTOOL_A_COALESCE_TX_USECS": ethnlACoalesceTxUsecs,
		"ETHTOOL_A_RSS_INDIR": ethnlARSSIndir, "ETHTOOL_A_RSS_HKEY": ethnlARSSHkey,
		"ETHTOOL_A_BITSET_SIZE": ethnlABitsetSize, "ETHTOOL_A_BITSET_VALUE": ethnlABitsetValue, "ETHTOOL_A_BITSET_MASK": ethnlABitsetMask,
		"ETHTOOL_FLAG_COMPACT_BITSETS": ethnlFlagCompact, "ETHTOOL_FLAG_OMIT_REPLY": ethnlFlagOmitReply,
	} {
		want, ok := h[name]
		if !ok {
			t.Errorf("%s isn't in this machine's ethtool_netlink_generated.h", name)
			continue
		}
		if want != got {
			t.Errorf("%s = %d here, %d in the header", name, got, want)
		}
	}
}

func TestEnumValuesCounts(t *testing.T) {
	h := enumValues(`enum {
	A_UNSPEC,
	A_ONE, /* one */
	A_FIVE = 5,
	A_SIX,
	__A_CNT,
	A_MAX = (__A_CNT - 1)
};`)
	if h["A_ONE"] != 1 || h["A_FIVE"] != 5 || h["A_SIX"] != 6 {
		t.Fatalf("got %v", h)
	}
	// The control: a value the counting must not give.
	if h["A_SIX"] == 2 {
		t.Fatal("A_SIX counted without the assignment")
	}
}
