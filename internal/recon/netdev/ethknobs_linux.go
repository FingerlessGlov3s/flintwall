//go:build linux

package netdev

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unsafe"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/schema/iface"
)

// More ethtool commands, from ethtool.h. The ioctl reads all of them; writes of rings, channels,
// coalescing and RSS go through ethtool netlink instead (A-2723).
const (
	ethtoolGWol       = 0x05
	ethtoolSWol       = 0x06
	ethtoolGCoalesce  = 0x0e
	ethtoolGRingParam = 0x10
	ethtoolGRxFH      = 0x29
	ethtoolSRxFH      = 0x2a
	ethtoolGRxRings   = 0x2d
	ethtoolGChannels  = 0x3c
	ethtoolGRSSH      = 0x46
	ethtoolGFecParam  = 0x50
	ethtoolSFecParam  = 0x51
	coalesceWords     = 23
	coalesceRxUsecs   = 1
	coalesceTxUsecs   = 5
	ethTpMdiInvalid   = 0
	ethTpMdi          = 1
	ethTpMdiX         = 2
	ethTpMdiAuto      = 3
	// rxnfcWords is room for struct ethtool_rxnfc, of which the kernel copies only what the command uses.
	rxnfcWords = 64
)

// errText gives the kernel's answer in its own words, with its reason when netlink gave one.
func errText(err error) string {
	var ne *nlError
	if errors.As(err, &ne) {
		return ne.Error()
	}
	var en unix.Errno
	if errors.As(err, &en) {
		return en.Error()
	}
	return err.Error()
}

// readKnobs reads every driver setting a row can set. What the driver can't report is kept
// with its reason, so a row asking for it is refused with that reason.
func readKnobs(name string, e *EthInfo) {
	e.Knobs, e.KnobErr = map[string]string{}, map[string]string{}
	bad := func(err error, keys ...string) {
		for _, k := range keys {
			e.KnobErr[k] = errText(err)
		}
	}
	var ring [9]uint32
	ring[0] = ethtoolGRingParam
	if err := ethtoolCall(name, unsafe.Pointer(&ring)); err != nil {
		bad(err, "rx-ring", "tx-ring")
	} else {
		e.RxRingMax, e.TxRingMax, e.RxRing, e.TxRing = int(ring[1]), int(ring[4]), int(ring[5]), int(ring[8])
		e.Knobs["rx-ring"], e.Knobs["tx-ring"] = strconv.Itoa(e.RxRing), strconv.Itoa(e.TxRing)
	}
	var ch [9]uint32
	ch[0] = ethtoolGChannels
	if err := ethtoolCall(name, unsafe.Pointer(&ch)); err != nil {
		bad(err, "channels", "rx-channels", "tx-channels")
	} else {
		e.CombinedMax, e.Combined = int(ch[4]), int(ch[8])
		e.Knobs["channels"] = strconv.Itoa(e.Combined)
		// A veth's are receive and transmit, with no combined ones.
		e.Knobs["rx-channels"], e.Knobs["tx-channels"] = strconv.Itoa(int(ch[5])), strconv.Itoa(int(ch[6]))
	}
	var co [coalesceWords]uint32
	co[0] = ethtoolGCoalesce
	if err := ethtoolCall(name, unsafe.Pointer(&co)); err != nil {
		bad(err, "rx-usecs", "tx-usecs")
	} else {
		e.Knobs["rx-usecs"], e.Knobs["tx-usecs"] = strconv.Itoa(int(co[coalesceRxUsecs])), strconv.Itoa(int(co[coalesceTxUsecs]))
	}
	if ee, err := eeeGet(name); err != nil {
		bad(err, "eee", "eee-advertise", "eee-tx-lpi", "eee-tx-timer")
	} else {
		e.EEEActive = ee.Active
		e.Knobs["eee"], e.Knobs["eee-tx-lpi"] = onOff(ee.Enabled), onOff(ee.TxLPI)
		e.Knobs["eee-advertise"] = strings.Join(modeNames(ee.Ours.Value), ",")
		e.EEESupported = modeNames(ee.Ours.Mask)
		e.Knobs["eee-tx-timer"] = strconv.Itoa(int(ee.TxTimer))
	}
	var wol [20]byte
	binary.NativeEndian.PutUint32(wol[:], ethtoolGWol)
	if err := ethtoolCall(name, unsafe.Pointer(&wol)); err != nil {
		bad(err, "wol")
	} else {
		e.Knobs["wol"] = wakeLetters(binary.NativeEndian.Uint32(wol[8:]))
		e.WakeSupported = wakeLetters(binary.NativeEndian.Uint32(wol[4:]))
	}
	var fec [4]uint32
	fec[0] = ethtoolGFecParam
	if err := ethtoolCall(name, unsafe.Pointer(&fec)); err != nil {
		bad(err, "fec-mode")
	} else {
		// fec[1] is the mode in use, fec[2] the modes configured, and a driver may set several.
		e.FECActive, _ = fecKnob(fec[1])
		if val, why := fecKnob(fec[2]); why != "" {
			e.KnobErr["fec-mode"] = why
		} else {
			e.Knobs["fec-mode"] = val
		}
	}
	if ls, err := getLinkSettings(name); err != nil {
		bad(err, "mdix")
	} else {
		switch ls.MdixCtrl {
		case ethTpMdi:
			e.Knobs["mdix"] = onOff(false)
		case ethTpMdiX:
			e.Knobs["mdix"] = onOff(true)
		case ethTpMdiAuto:
			e.Knobs["mdix"] = "auto"
		default:
			e.KnobErr["mdix"] = "the driver doesn't report a crossover setting, so it can't be set"
		}
		switch ls.Mdix {
		case ethTpMdi:
			e.MDIX = "off"
		case ethTpMdiX:
			e.MDIX = "on"
		}
	}
	for typ, ft := range flowTypes {
		var rx [rxnfcWords]uint32
		rx[0], rx[1] = ethtoolGRxFH, ft
		key := flowKnob + typ
		if err := ethtoolCall(name, unsafe.Pointer(&rx)); err != nil {
			bad(err, key)
		} else {
			e.Knobs[key] = flowLetters(uint64(rx[2]) | uint64(rx[3])<<32)
		}
	}
	readPriv(ioctlPriv(name), e)
	readRSS(name, e)
	readQueues(name, e)
	readIRQs(name, e)
}

// rxfh is struct ethtool_rxfh, with room for what follows it.
type rxfhHeader struct {
	Cmd, Context, IndirSize, KeySize uint32
	Hfunc, Xfrm                      uint8
	_                                [2]uint8
	_                                uint32
}

func readRSS(name string, e *EthInfo) {
	h := rxfhHeader{Cmd: ethtoolGRSSH}
	if err := ethtoolCall(name, unsafe.Pointer(&h)); err != nil {
		e.KnobErr["rss-table"], e.KnobErr["rss-key"] = errText(err), errText(err)
		return
	}
	buf := make([]byte, int(unsafe.Sizeof(h))+int(h.IndirSize)*4+int(h.KeySize))
	full := (*rxfhHeader)(unsafe.Pointer(&buf[0]))
	*full = rxfhHeader{Cmd: ethtoolGRSSH, IndirSize: h.IndirSize, KeySize: h.KeySize}
	if err := ethtoolCall(name, unsafe.Pointer(&buf[0])); err != nil {
		e.KnobErr["rss-table"], e.KnobErr["rss-key"] = errText(err), errText(err)
		return
	}
	off := int(unsafe.Sizeof(h))
	table := make([]uint32, h.IndirSize)
	for i := range table {
		table[i] = binary.NativeEndian.Uint32(buf[off+i*4:])
	}
	e.RSSSize = int(h.IndirSize)
	if h.IndirSize > 0 {
		e.Knobs["rss-table"] = joinTable(table)
	} else {
		e.KnobErr["rss-table"] = "the driver has no indirection table"
	}
	key := buf[off+int(h.IndirSize)*4:]
	if len(key) > 0 {
		parts := make([]string, len(key))
		for i, b := range key {
			parts[i] = fmt.Sprintf("%02x", b)
		}
		e.Knobs["rss-key"] = strings.Join(parts, ":")
	} else {
		e.KnobErr["rss-key"] = "the driver has no hash key"
	}
}

// queueFiles lists one per-queue file for every queue of a direction, in order.
func queueFiles(name, dir, file string) []string {
	matches, _ := filepath.Glob(filepath.Join(ifaceDir(name), "queues", dir+"-*", file))
	sort.Slice(matches, func(i, j int) bool { return queueNum(matches[i]) < queueNum(matches[j]) })
	return matches
}

func queueNum(path string) int {
	base := filepath.Base(filepath.Dir(path))
	_, n, _ := strings.Cut(base, "-")
	i, _ := strconv.Atoi(n)
	return i
}

// readPerQueue reads one setting from every queue. Queues that agree give one value, and queues
// that don't are listed, which never equals what a row asks for.
func readPerQueue(files []string, canon func(string) string) (string, error) {
	if len(files) == 0 {
		return "", errors.New("not in this kernel, or the driver has no queues for it")
	}
	var vals []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", err
		}
		vals = append(vals, canon(strings.TrimSpace(string(b))))
	}
	if slices.Min(vals) == slices.Max(vals) {
		return vals[0], nil
	}
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = filepath.Base(filepath.Dir(files[i])) + "=" + v
	}
	return strings.Join(parts, " "), nil
}

func plainInt(s string) string {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return s
	}
	return strconv.FormatInt(n, 10)
}

func readQueues(name string, e *EthInfo) {
	for _, q := range []struct{ key, dir, file string }{
		{"rps-cpus", "rx", "rps_cpus"}, {"rps-flow-count", "rx", "rps_flow_cnt"}, {"xps-cpus", "tx", "xps_cpus"},
	} {
		canon := canonMask
		if q.key == "rps-flow-count" {
			canon = plainInt
		}
		v, err := readPerQueue(queueFiles(name, q.dir, q.file), canon)
		if err != nil {
			e.KnobErr[q.key] = errText(err)
			continue
		}
		e.Knobs[q.key] = v
	}
}

// portIRQs finds a port's interrupts: its PCI device's MSI vectors, or the one line interrupt.
// A virtio port's device is the virtio one, whose PCI device is its parent.
func portIRQs(name string) []int {
	dev, err := filepath.EvalSymlinks(filepath.Join(ifaceDir(name), "device"))
	if err != nil {
		return nil
	}
	for _, d := range []string{dev, filepath.Dir(dev)} {
		entries, err := os.ReadDir(filepath.Join(d, "msi_irqs"))
		if err == nil && len(entries) > 0 {
			var out []int
			for _, en := range entries {
				if n, err := strconv.Atoi(en.Name()); err == nil {
					out = append(out, n)
				}
			}
			sort.Ints(out)
			return out
		}
		if n, ok := readSysInt(filepath.Join(d, "irq")); ok && n > 0 {
			return []int{int(n)}
		}
	}
	return nil
}

func irqFiles(name string) []string {
	var out []string
	for _, n := range portIRQs(name) {
		out = append(out, fmt.Sprintf("/proc/irq/%d/smp_affinity", n))
	}
	return out
}

func readIRQs(name string, e *EthInfo) {
	files := irqFiles(name)
	if len(files) == 0 {
		e.KnobErr["irq-affinity"] = "no interrupts were found for this port"
		return
	}
	v, err := readPerQueue(files, canonMask)
	if err != nil {
		e.KnobErr["irq-affinity"] = errText(err)
		return
	}
	e.Knobs["irq-affinity"] = v
}

func writeEach(files []string, v string) error {
	if len(files) == 0 {
		return errors.New("not in this kernel, or the driver has no queues for it")
	}
	for _, f := range files {
		if err := os.WriteFile(f, []byte(v), 0o644); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
	}
	return nil
}

// applyKnobs writes the knobs that changed, one call for each group, as each call can reset the
// NIC. Rings, channels, coalescing and RSS go through ethtool netlink, so a refusal carries the
// kernel's reason (A-2723). rss is told of each write of the indirection table: true for a table
// of the row's, false for the driver's default given back, before and after the write respectively,
// so the record never says a table is the driver's while one of ours may be in place.
func applyKnobs(name string, d *EthSpec, cs []change, rss func(written bool) error) error {
	changed := map[string]bool{}
	for _, c := range cs {
		if c.Knob != "" {
			changed[c.Knob] = true
		}
	}
	any := func(keys ...string) bool {
		for _, k := range keys {
			if changed[k] {
				return true
			}
		}
		return false
	}
	num := func(key string) u32Attr {
		v, ok := d.Knobs[key]
		n, _ := strconv.ParseUint(v, 10, 32)
		return u32Attr{Val: uint32(n), Set: ok}
	}
	with := func(t uint16, a u32Attr) u32Attr { a.Type = t; return a }
	if any("rx-ring", "tx-ring") {
		if err := ethnlSet(ethnlMsgRingsSet, name, putU32s(with(ethnlARingsRx, num("rx-ring")), with(ethnlARingsTx, num("tx-ring")))); err != nil {
			return fmt.Errorf("setting rx-ring and tx-ring: %w", err)
		}
	}
	// Private flags first: one can change what the driver takes below, such as a receive mode.
	privChanged := map[string]bool{}
	for k := range changed {
		if strings.HasPrefix(k, privKnob) {
			privChanged[k] = true
		}
	}
	if len(privChanged) > 0 {
		if err := writePriv(ioctlPriv(name), d.Knobs, privChanged); err != nil {
			return fmt.Errorf("setting priv-flags: %w", err)
		}
	}
	rssDone := false
	if any("channels") {
		var ch [9]uint32
		ch[0] = ethtoolGChannels
		if err := ethtoolCall(name, unsafe.Pointer(&ch)); err != nil {
			return fmt.Errorf("setting channels: %w", err)
		}
		if any("rss-table", "rss-key") && rssBeforeChannels(int(ch[8]), int(num("channels").Val)) {
			if err := writeRSS(name, d, rss); err != nil {
				return err
			}
			rssDone = true
		}
		if err := ethnlSet(ethnlMsgChannelsSet, name, putU32s(with(ethnlAChannelsCombined, num("channels")))); err != nil {
			return fmt.Errorf("setting channels: %w", err)
		}
	}
	if any("rx-channels", "tx-channels") {
		if err := ethnlSet(ethnlMsgChannelsSet, name, putU32s(with(ethnlAChannelsRx, num("rx-channels")), with(ethnlAChannelsTx, num("tx-channels")))); err != nil {
			return fmt.Errorf("setting rx-channels and tx-channels: %w", err)
		}
	}
	if any("rx-usecs", "tx-usecs") {
		if err := ethnlSet(ethnlMsgCoalesceSet, name, putU32s(with(ethnlACoalesceRxUsecs, num("rx-usecs")), with(ethnlACoalesceTxUsecs, num("tx-usecs")))); err != nil {
			return fmt.Errorf("setting rx-usecs and tx-usecs: %w", err)
		}
	}
	if any("eee", "eee-advertise", "eee-tx-lpi", "eee-tx-timer") {
		if err := applyEEE(name, d, changed); err != nil {
			return err
		}
	}
	if any("wol") {
		var wol [20]byte
		binary.NativeEndian.PutUint32(wol[:], ethtoolSWol)
		binary.NativeEndian.PutUint32(wol[8:], wakeOpts(d.Knobs["wol"]))
		if err := ethtoolCall(name, unsafe.Pointer(&wol)); err != nil {
			return fmt.Errorf("setting wol: %w", err)
		}
	}
	if any("fec-mode") {
		fec := [4]uint32{ethtoolSFecParam, 0, fecBit(d.Knobs["fec-mode"])}
		if err := ethtoolCall(name, unsafe.Pointer(&fec)); err != nil {
			return fmt.Errorf("setting fec-mode: %w", err)
		}
	}
	for typ, ft := range flowTypes {
		key := flowKnob + typ
		if !changed[key] {
			continue
		}
		data := flowData(d.Knobs[key])
		rx := [rxnfcWords]uint32{ethtoolSRxFH, ft, uint32(data), uint32(data >> 32)}
		if err := ethtoolCall(name, unsafe.Pointer(&rx)); err != nil {
			return fmt.Errorf("setting rx-flow-hash %s: %w", typ, err)
		}
	}
	if !rssDone && any("rss-table", "rss-key") {
		if err := writeRSS(name, d, rss); err != nil {
			return err
		}
	}
	if any("rps-cpus") {
		if err := writeEach(queueFiles(name, "rx", "rps_cpus"), sysMask(d.Knobs["rps-cpus"])); err != nil {
			return fmt.Errorf("setting rps-cpus: %w", err)
		}
	}
	if any("rps-flow-count") {
		if err := writeEach(queueFiles(name, "rx", "rps_flow_cnt"), d.Knobs["rps-flow-count"]); err != nil {
			return fmt.Errorf("setting rps-flow-count: %w", err)
		}
	}
	if any("xps-cpus") {
		if err := writeEach(queueFiles(name, "tx", "xps_cpus"), sysMask(d.Knobs["xps-cpus"])); err != nil {
			return fmt.Errorf("setting xps-cpus: %w", err)
		}
	}
	if any("irq-affinity") {
		if err := writeEach(irqFiles(name), sysMask(d.Knobs["irq-affinity"])); err != nil {
			return fmt.Errorf("setting irq-affinity: %w", err)
		}
	}
	return nil
}

func b2u(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

// modeMask turns link mode names into the kernel's bitmap, of n 32-bit words.
func modeMask(names []string, n int) ([]uint32, error) {
	out := make([]uint32, n)
	for _, name := range names {
		bit, ok := iface.LinkModeBit(name)
		if !ok {
			return nil, fmt.Errorf("unknown link mode %s", name)
		}
		if bit/32 >= n {
			return nil, fmt.Errorf("link mode %s is beyond the %d bits this setting takes", name, n*32)
		}
		out[bit/32] |= 1 << (bit % 32)
	}
	return out, nil
}

// writeRSS writes the indirection table, the hash key, or both, through ethtool netlink. default
// gives the table back to the driver. rss is told before a table of the row's is written, and after
// the driver's is given back (A-2722).
func writeRSS(name string, d *EthSpec, rss func(written bool) error) error {
	h := rxfhHeader{Cmd: ethtoolGRSSH}
	if err := ethtoolCall(name, unsafe.Pointer(&h)); err != nil {
		return fmt.Errorf("setting rss-table: %w", err)
	}
	var table []uint32
	spec, hasTable := d.Knobs["rss-table"]
	reset := hasTable && spec == rssDefault
	if hasTable && !reset {
		t, ok := rssExpand(spec, int(h.IndirSize))
		if !ok {
			return errors.New("setting rss-table: the driver has no indirection table")
		}
		table = t
		rings := [rxnfcWords]uint32{ethtoolGRxRings}
		if err := ethtoolCall(name, unsafe.Pointer(&rings)); err == nil {
			for _, q := range table {
				if q >= rings[2] {
					return fmt.Errorf("setting rss-table: queue %d is beyond the %d the port has", q, rings[2])
				}
			}
		}
	}
	var key []byte
	if k, ok := d.Knobs["rss-key"]; ok {
		for _, p := range strings.Split(k, ":") {
			b, _ := strconv.ParseUint(p, 16, 8)
			key = append(key, byte(b))
		}
		if len(key) != int(h.KeySize) {
			return fmt.Errorf("setting rss-key: the driver's key is %d bytes, not %d", h.KeySize, len(key))
		}
	}
	data, err := rssData(name, reset, table, key)
	if err != nil {
		return err
	}
	if table != nil && rss != nil {
		if err := rss(true); err != nil {
			return fmt.Errorf("recording the rss-table write: %w", err)
		}
	}
	if _, err := ethnlDo(ethnlMsgRSSSet, netlink.Request|netlink.Acknowledge, data); err != nil {
		return fmt.Errorf("setting rss-table and rss-key: %w", err)
	}
	if reset && rss != nil {
		if err := rss(false); err != nil {
			return fmt.Errorf("recording the rss-table write: %w", err)
		}
	}
	return nil
}

// setMDIX writes the crossover setting through the link settings call, which the driver
// answers with a reset, as the catalogue's flap says.
func setMDIX(name, want string) error {
	ls, err := getLinkSettings(name)
	if err != nil {
		return err
	}
	ls.Cmd = ethtoolSLinkSettings
	switch want {
	case "on":
		ls.MdixCtrl = ethTpMdiX
	case "off":
		ls.MdixCtrl = ethTpMdi
	default:
		ls.MdixCtrl = ethTpMdiAuto
	}
	return ethtoolCall(name, unsafe.Pointer(ls))
}

// applyEEE writes the EEE settings that changed, and only those, through netlink. A row that sets
// only the timer leaves the advertised modes alone, where the legacy ioctl wrote them all back
// from a 32-bit mask.
func applyEEE(name string, d *EthSpec, changed map[string]bool) error {
	var c eeeChange
	onoff := func(key string) *bool {
		if !changed[key] {
			return nil
		}
		v := d.Knobs[key] == "on"
		return &v
	}
	c.Enabled, c.TxLPI = onoff("eee"), onoff("eee-tx-lpi")
	if changed["eee-tx-timer"] {
		n, _ := strconv.ParseUint(d.Knobs["eee-tx-timer"], 10, 32)
		v := uint32(n)
		c.TxTimer = &v
	}
	if changed["eee-advertise"] {
		cur, err := eeeGet(name)
		if err != nil {
			return fmt.Errorf("setting eee-advertise: %w", err)
		}
		words, err := eeeModeWords(strings.Split(d.Knobs["eee-advertise"], ","), cur.Ours.Size)
		if err != nil {
			return fmt.Errorf("setting eee-advertise: %w", err)
		}
		c.Modes, c.ModesSize = words, cur.Ours.Size
	}
	if err := eeeSet(name, c); err != nil {
		return fmt.Errorf("setting eee: %w", err)
	}
	return nil
}
