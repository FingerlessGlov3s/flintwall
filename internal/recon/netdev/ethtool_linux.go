//go:build linux

package netdev

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/schema/iface"
)

// ethtool commands, from ethtool.h. Reads, link modes and pause go through the ioctl (A-30); the
// driver settings' writes, features among them, go through ethtool netlink for the kernel's
// reasons (A-2723, ethtool_nl_linux.go).
const (
	ethtoolGDrvInfo      = 0x03
	ethtoolGPauseParam   = 0x12
	ethtoolSPauseParam   = 0x13
	ethtoolGStrings      = 0x1b
	ethtoolPhysID        = 0x1c
	ethtoolGStats        = 0x1d
	ethtoolGSSetInfo     = 0x37
	ethtoolGFeatures     = 0x3a
	ethtoolGLinkSettings = 0x4c
	ethtoolSLinkSettings = 0x4d

	ethSSStats    = 1
	ethSSFeatures = 4

	duplexHalf    = 0
	duplexFull    = 1
	autonegBit    = 6
	stringLen     = 32
	featureGroups = 7
)

type ifreqPtr struct {
	name [16]byte
	data unsafe.Pointer
	pad  [16]byte
}

func ethtoolCall(name string, data unsafe.Pointer) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var r ifreqPtr
	copy(r.name[:], name)
	r.data = data
	_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&r)))
	if e != 0 {
		return e
	}
	return nil
}

// linkSettings is struct ethtool_link_settings and its bitmaps.
type linkSettings struct {
	Cmd        uint32
	Speed      uint32
	Duplex     uint8
	Port       uint8
	PhyAddress uint8
	Autoneg    uint8
	MdioSup    uint8
	Mdix       uint8
	MdixCtrl   uint8
	NWords     int8
	Transceiv  uint8
	MSCfg      uint8
	MSState    uint8
	RateMatch  uint8
	Reserved   [7]uint32
	Masks      [3 * 32]uint32
}

func getLinkSettings(name string) (*linkSettings, error) {
	var ls linkSettings
	ls.Cmd = ethtoolGLinkSettings
	if err := ethtoolCall(name, unsafe.Pointer(&ls)); err != nil {
		return nil, err
	}
	if ls.NWords >= 0 {
		return nil, errors.New("the driver's link mode handshake failed")
	}
	ls.NWords = -ls.NWords
	if int(ls.NWords) > 32 {
		return nil, errors.New("too many link modes")
	}
	ls.Cmd = ethtoolGLinkSettings
	if err := ethtoolCall(name, unsafe.Pointer(&ls)); err != nil {
		return nil, err
	}
	return &ls, nil
}

// Link mode names are the catalogue's, from the kernel's own list of link modes (iface.KernelLinkModes):
// 1G-baseT-full, 25G-baseCR-full, 400G-baseDR4-full. A port advertises any of the kernel's, and
// each has a name here.
func modeName(bit int) (string, bool) { return iface.LinkModeName(bit) }

// unknownModePrefix names a set bit that is none of the names: a mode a newer kernel added, which
// the diff must see rather than leave out. A row never asks for one.
const unknownModePrefix = "unknown-mode-bit-"

func modeNames(masks []uint32) []string {
	var out []string
	for w, m := range masks {
		for b := 0; b < 32; b++ {
			if m&(1<<b) == 0 {
				continue
			}
			bit := w*32 + b
			if name, ok := modeName(bit); ok {
				out = append(out, name)
			} else if !iface.LinkModeNotSpeed(bit) {
				out = append(out, unknownModePrefix+strconv.Itoa(bit))
			}
		}
	}
	slices.Sort(out)
	return out
}

// advertiseMask is the advertising bitmap to write for a row: auto-negotiation, the requested
// modes, and whatever else the port advertises that is not a speed (pause, connector types,
// forward error correction) as it is. Speed modes it advertises and the row does not name are
// cleared, and so are bits this kernel's list does not reach, or the diff would never settle.
func advertiseMask(cur []uint32, names []string) ([]uint32, error) {
	n := len(cur)
	out := make([]uint32, n)
	for bit := 0; bit < n*32; bit++ {
		if iface.LinkModeNotSpeed(bit) && cur[bit/32]&(1<<(bit%32)) != 0 {
			out[bit/32] |= 1 << (bit % 32)
		}
	}
	out[autonegBit/32] |= 1 << (autonegBit % 32)
	for _, name := range names {
		bit, ok := iface.LinkModeBit(name)
		if !ok {
			return nil, fmt.Errorf("unknown link mode %s", name)
		}
		if bit/32 >= n {
			return nil, fmt.Errorf("link mode %s is not in this driver's list of modes", name)
		}
		out[bit/32] |= 1 << (bit % 32)
	}
	return out, nil
}

// linkSpeed is a port's negotiated speed in Mb/s, 0 when the driver doesn't say: the one value of readEth the
// interface view uses, read alone (A-4640). readEth asks the driver for every setting a row can set as well (rings,
// channels, coalescing, EEE, wake-on-LAN, error correction, features, driver info), a dozen calls a port, some of
// which go out to the PHY; the view, which a page reads every few seconds, needs none of them.
func linkSpeed(name string) int {
	ls, err := getLinkSettings(name)
	if err != nil || ls.Speed == 0xffffffff {
		return 0
	}
	return int(ls.Speed)
}

func readEth(name string) (EthInfo, error) {
	var e EthInfo
	e.Features, e.FeatureFixed = map[string]string{}, map[string]bool{}
	ls, err := getLinkSettings(name)
	if err == nil {
		n := int(ls.NWords)
		sup, adv, peer := ls.Masks[:n], ls.Masks[n:2*n], ls.Masks[2*n:3*n]
		e.Supported, e.Advertising, e.Partner = modeNames(sup), modeNames(adv), modeNames(peer)
		e.Autoneg = ls.Autoneg == 1
		e.AutonegSupported = sup[autonegBit/32]&(1<<(autonegBit%32)) != 0
		if ls.Speed != 0xffffffff {
			e.SpeedMbps = int(ls.Speed)
		}
		switch ls.Duplex {
		case duplexHalf:
			e.Duplex = "half"
		case duplexFull:
			e.Duplex = "full"
		}
	}
	var pause [4]uint32
	pause[0] = ethtoolGPauseParam
	if err := ethtoolCall(name, unsafe.Pointer(&pause)); err == nil {
		e.PauseSupported = true
		e.PauseAuto = pause[1] != 0
		e.RxPause, e.TxPause = onOff(pause[2] != 0), onOff(pause[3] != 0)
	}
	readFeatures(name, &e)
	readKnobs(name, &e)
	if d, err := drvInfo(name); err == nil {
		e.Driver, e.Version, e.Firmware, e.BusID = d[0], d[1], d[2], d[3]
	}
	return e, nil
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func drvInfo(name string) ([4]string, error) {
	var buf [196]byte
	binary.NativeEndian.PutUint32(buf[:], ethtoolGDrvInfo)
	if err := ethtoolCall(name, unsafe.Pointer(&buf)); err != nil {
		return [4]string{}, err
	}
	s := func(off, n int) string { return strings.TrimRight(string(buf[off:off+n]), "\x00") }
	return [4]string{s(4, 32), s(36, 32), s(68, 32), s(100, 32)}, nil
}

// A row's offload field turns on or off a group of kernel features, as ethtool -K does.
var featureGroup = map[string][]string{
	"gro":                {"rx-gro"},
	"gro-list":           {"rx-gro-list"},
	"udp-gro-forwarding": {"rx-udp-gro-forwarding"},
	"gso":                {"tx-generic-segmentation"},
	"tso":                {"tx-tcp-segmentation", "tx-tcp-ecn-segmentation", "tx-tcp-mangleid-segmentation", "tx-tcp6-segmentation", "tx-tcp-accecn-segmentation"},
	"lro":                {"rx-lro"},
	"rx-checksum":        {"rx-checksum"},
	"tx-checksum":        {"tx-checksum-ipv4", "tx-checksum-ip-generic", "tx-checksum-ipv6", "tx-checksum-fcoe-crc", "tx-checksum-sctp"},
	"rx-vlan":            {"rx-vlan-hw-parse"},
	"tx-vlan":            {"tx-vlan-hw-insert"},
	"sg":                 {"tx-scatter-gather", "tx-scatter-gather-fraglist"},
	"rx-hash":            {"rx-hashing"},
	"ntuple":             {"rx-ntuple-filter"},
}

func stringSet(name string, set uint32) ([]string, error) {
	var info struct {
		Cmd, Reserved uint32
		Mask          uint64
		Data          uint32
	}
	info.Cmd = ethtoolGSSetInfo
	info.Mask = 1 << set
	if err := ethtoolCall(name, unsafe.Pointer(&info)); err != nil {
		return nil, err
	}
	n := int(info.Data)
	if n == 0 {
		return nil, nil
	}
	buf := make([]byte, 12+n*stringLen)
	binary.NativeEndian.PutUint32(buf[0:], ethtoolGStrings)
	binary.NativeEndian.PutUint32(buf[4:], set)
	binary.NativeEndian.PutUint32(buf[8:], uint32(n))
	if err := ethtoolCall(name, unsafe.Pointer(&buf[0])); err != nil {
		return nil, err
	}
	out := make([]string, n)
	for i := range out {
		off := 12 + i*stringLen
		out[i] = strings.TrimRight(string(buf[off:off+stringLen]), "\x00")
	}
	return out, nil
}

type featureBlock struct{ available, requested, active, never uint32 }

func getFeatures(name string, n int) ([]featureBlock, error) {
	blocks := (n + 31) / 32
	buf := make([]uint32, 2+blocks*4)
	buf[0] = ethtoolGFeatures
	buf[1] = uint32(blocks)
	if err := ethtoolCall(name, unsafe.Pointer(&buf[0])); err != nil {
		return nil, err
	}
	out := make([]featureBlock, blocks)
	for i := range out {
		b := buf[2+i*4:]
		out[i] = featureBlock{b[0], b[1], b[2], b[3]}
	}
	return out, nil
}

func readFeatures(name string, e *EthInfo) {
	names, err := stringSet(name, ethSSFeatures)
	if err != nil {
		return
	}
	blocks, err := getFeatures(name, len(names))
	if err != nil {
		return
	}
	index := map[string]int{}
	for i, n := range names {
		index[n] = i
		if blocks[i/32].active&(1<<(i%32)) != 0 {
			e.Active = append(e.Active, n)
		}
	}
	for field, group := range featureGroup {
		state, changeable := "off", false
		seen := false
		for _, n := range group {
			i, ok := index[n]
			if !ok {
				continue
			}
			bit := uint32(1) << (i % 32)
			b := blocks[i/32]
			if b.available&bit != 0 && b.never&bit == 0 {
				changeable = true
			}
			if b.active&bit != 0 {
				state = "on"
			}
			seen = true
		}
		if seen {
			e.Features[field] = state
		}
		e.FeatureFixed[field] = !changeable
	}
}

func setFeatures(name string, want map[string]string) error {
	names, err := stringSet(name, ethSSFeatures)
	if err != nil {
		return err
	}
	cur, err := getFeatures(name, len(names))
	if err != nil {
		return err
	}
	if err := writeFeatures(name, names, cur, want); err != nil {
		return err
	}
	// The ioctl succeeds when the driver keeps a feature as it was, saying so only in a flag
	// beside success (ETHTOOL_F_WISH), so what it did is read back here. Refused now, it names
	// the setting, where Verify would only see a difference. The wish is withdrawn, so the
	// kernel isn't left wanting what nobody asked for once another setting changes.
	after := EthInfo{Features: map[string]string{}, FeatureFixed: map[string]bool{}}
	readFeatures(name, &after)
	kept := featuresKept(want, after.Features)
	if kept != nil {
		back := map[string]string{}
		for f := range want {
			if v, ok := after.Features[f]; ok && v != want[f] {
				back[f] = v
			}
		}
		if err := writeFeatures(name, names, cur, back); err != nil {
			return fmt.Errorf("%w, and withdrawing the write: %v", kept, err)
		}
	}
	return kept
}

// writeFeatures asks the kernel for each field's features, on or off, where it has them. It goes
// through ethtool netlink, so a refusal carries the kernel's reason (A-2723).
func writeFeatures(name string, names []string, cur []featureBlock, want map[string]string) error {
	val, mask := featureWords(names, cur, want)
	data, err := featuresData(name, len(names), val, mask)
	if err != nil {
		return err
	}
	_, err = ethnlDo(ethnlMsgFeaturesSet, netlink.Request|netlink.Acknowledge, data)
	return err
}

// featureWords is the wanted bitset for want: in mask, every feature of each field the driver can
// change, and in val those to turn on. Bits are numbered as the kernel's feature string set is.
func featureWords(names []string, cur []featureBlock, want map[string]string) (val, mask []uint32) {
	blocks := (len(names) + 31) / 32
	val, mask = make([]uint32, blocks), make([]uint32, blocks)
	for field, v := range want {
		for _, n := range featureGroup[field] {
			i := slices.Index(names, n)
			if i < 0 {
				continue
			}
			bit := uint32(1) << (i % 32)
			if cur[i/32].available&bit == 0 {
				continue
			}
			mask[i/32] |= bit
			if v == "on" {
				val[i/32] |= bit
			}
		}
	}
	return val, mask
}

// applyEth writes what changed. Link modes go in one call, as each call resets the NIC on
// igb and e1000e.
// rss is told of each write of the indirection table, as applyKnobs says.
func applyEth(old, name string, d *EthSpec, cs []change, rss func(written bool) error) error {
	if _, err := readSysString(name); err != nil {
		name = old
	}
	var modes, pause, mdix bool
	features := map[string]string{}
	var knobs []change
	for _, c := range cs {
		switch {
		case c.Field == "mdix":
			mdix = true
		case c.Knob != "":
			knobs = append(knobs, c)
		case c.Field == "auto-negotiation", c.Field == "advertise", c.Field == "speed", c.Field == "duplex":
			modes = true
		case c.Field == "rx-flow-control", c.Field == "tx-flow-control":
			pause = true
		default:
			features[c.Field] = c.To
		}
	}
	if modes {
		if err := setLinkModes(name, d); err != nil {
			return fmt.Errorf("setting link modes: %w", err)
		}
	}
	if pause {
		if err := setPause(name, d); err != nil {
			return fmt.Errorf("setting flow control: %w", err)
		}
	}
	if mdix {
		if err := setMDIX(name, d.Knobs["mdix"]); err != nil {
			return fmt.Errorf("setting mdix: %w", err)
		}
	}
	if len(features) > 0 {
		if err := setFeatures(name, features); err != nil {
			return fmt.Errorf("setting offloads: %w", err)
		}
	}
	return applyKnobs(name, d, knobs, rss)
}

func readSysString(name string) (string, error) {
	if _, ok := readSysInt(ifaceDir(name) + "/ifindex"); !ok {
		return "", errors.New("no such interface")
	}
	return name, nil
}

func setLinkModes(name string, d *EthSpec) error {
	ls, err := getLinkSettings(name)
	if err != nil {
		return err
	}
	ls.Cmd = ethtoolSLinkSettings
	n := int(ls.NWords)
	if d.Autoneg {
		ls.Autoneg = 1
		if len(d.Advertise) > 0 {
			adv, err := advertiseMask(ls.Masks[n:2*n], d.Advertise)
			if err != nil {
				return err
			}
			copy(ls.Masks[n:2*n], adv)
		}
	} else {
		ls.Autoneg = 0
		if m := speedMbps(d.Speed); m != 0 {
			ls.Speed = uint32(m)
		}
		switch d.Duplex {
		case "half":
			ls.Duplex = duplexHalf
		case "full":
			ls.Duplex = duplexFull
		}
	}
	return ethtoolCall(name, unsafe.Pointer(ls))
}

func setPause(name string, d *EthSpec) error {
	var p [4]uint32
	p[0] = ethtoolGPauseParam
	if err := ethtoolCall(name, unsafe.Pointer(&p)); err != nil {
		return err
	}
	p[0] = ethtoolSPauseParam
	if d.RxPause == "auto" || d.TxPause == "auto" {
		p[1] = 1
	} else {
		p[1] = 0
	}
	set := func(i int, v string) {
		switch v {
		case "on", "auto":
			p[i] = 1
		case "off":
			p[i] = 0
		}
	}
	set(2, d.RxPause)
	set(3, d.TxPause)
	return ethtoolCall(name, unsafe.Pointer(&p))
}

// blink blinks a port's LED. The call blocks for as long as it runs.
func blink(name string, seconds uint32) error {
	v := [2]uint32{ethtoolPhysID, seconds}
	return ethtoolCall(name, unsafe.Pointer(&v))
}

// queueStats reads the driver's per-queue counters. Names vary by driver, so anything
// naming a queue is reported under the name the driver gives it.
func queueStats(name string) (rx, tx []string) {
	names, err := stringSet(name, ethSSStats)
	if err != nil || len(names) == 0 {
		return nil, nil
	}
	buf := make([]uint64, 1+len(names))
	binary.NativeEndian.PutUint32(unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), 8), ethtoolGStats)
	binary.NativeEndian.PutUint32(unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), 8)[4:], uint32(len(names)))
	if err := ethtoolCall(name, unsafe.Pointer(&buf[0])); err != nil {
		return nil, nil
	}
	for i, n := range names {
		v := n + "=" + strconv.FormatUint(buf[1+i], 10)
		switch {
		case strings.HasPrefix(n, "rx") && strings.Contains(n, "queue"), strings.HasPrefix(n, "rx_queue"):
			rx = append(rx, v)
		case strings.HasPrefix(n, "tx") && strings.Contains(n, "queue"), strings.HasPrefix(n, "tx_queue"):
			tx = append(tx, v)
		}
	}
	return rx, tx
}
