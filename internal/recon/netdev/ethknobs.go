package netdev

import (
	"slices"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// A port's driver settings beyond link modes, pause and offloads. Each is one value, read from
// the driver and written to it as text in one canonical form, so comparing what's wanted with
// what the kernel has is comparing two strings. A field that's unset isn't here, and nothing is
// written for it: the driver's value stays.

// knobInts are the plain numbers.
var knobInts = []string{"rx-ring", "tx-ring", "channels", "rx-usecs", "tx-usecs", "eee-tx-timer", "rps-flow-count"}

// flowTypes are the flow types rx-flow-hash takes, in ethtool's numbering.
var flowTypes = map[string]uint32{
	"tcp4": 1, "udp4": 2, "sctp4": 3, "ah4": 9, "esp4": 10,
	"tcp6": 5, "udp6": 6, "sctp6": 7, "ah6": 11, "esp6": 12,
}

// flowFields are the fields a flow can hash on, in ethtool's order, with their bits: the RXH_*
// values of linux/ethtool.h. e is RXH_GTP_TEID (1<<8) and l is RXH_IP6_FL (1<<9). The
// discard bit is left out on purpose: dropping traffic belongs in the firewall.
var flowFields = []struct {
	letter byte
	bit    uint64
}{{'m', 1 << 1}, {'v', 1 << 2}, {'t', 1 << 3}, {'s', 1 << 4}, {'d', 1 << 5}, {'f', 1 << 6}, {'n', 1 << 7}, {'e', 1 << 8}, {'l', 1 << 9}}

const flowKnob = "rx-flow-hash:"

// wakeBits are the Wake-on-LAN letters in ethtool's order.
var wakeBits = []struct {
	letter byte
	bit    uint32
}{{'p', 1}, {'u', 2}, {'m', 4}, {'b', 8}, {'a', 16}, {'g', 32}, {'s', 64}, {'f', 128}}

// ethKnobs gives what a row asks of the driver, field by field, in canonical form.
func ethKnobs(r schema.EffRow) map[string]string {
	out := map[string]string{}
	for _, f := range knobInts {
		if v := r.Get(f); !v.IsZero() {
			out[f] = strconv.FormatInt(v.Int(), 10)
		}
	}
	for _, f := range []string{"eee", "eee-tx-lpi"} {
		if v := r.Get(f).Str(); v != "" && v != "driver" {
			out[f] = kernelWord(v)
		}
	}
	for _, f := range []string{"mdix", "fec-mode"} {
		if v := r.Get(f).Str(); v != "" {
			if f == "fec-mode" && v == "none" {
				v = "off" // the kernel's word for no forward error correction
			}
			out[f] = kernelWord(v)
		}
	}
	if v := r.Get("eee-advertise"); !v.IsZero() {
		out["eee-advertise"] = canonModes(strList(v))
	}
	if v := r.Get("wol"); !v.IsZero() {
		out["wol"] = canonWake(strList(v))
	}
	if v := r.Get("rss-table").Str(); v != "" {
		out["rss-table"] = v
	}
	if v := r.Get("rss-key").Str(); v != "" {
		out["rss-key"] = strings.ToLower(v)
	}
	if v := r.Get("rps-cpus").Str(); v != "" {
		out["rps-cpus"] = canonMask(v)
	}
	if v := r.Get("xps-cpus").Str(); v != "" {
		out["xps-cpus"] = canonMask(v)
	}
	if v := r.Get("irq-affinity"); !v.IsZero() && !v.IsWord("kernel") {
		out["irq-affinity"] = canonMask(v.Str())
	}
	for k, v := range privItems(strList(r.Get("priv-flags"))) {
		out[k] = v
	}
	for _, e := range strList(r.Get("rx-flow-hash")) {
		typ, fields, _ := strings.Cut(e, "=")
		out[flowKnob+typ] = canonFlow(fields)
	}
	return out
}

func canonModes(list []string) string {
	s := slices.Clone(list)
	slices.Sort(s)
	return strings.Join(s, ",")
}

// canonWake writes Wake-on-LAN letters in ethtool's order, or d for none.
func canonWake(list []string) string {
	var b strings.Builder
	for _, w := range wakeBits {
		if slices.Contains(list, string(w.letter)) {
			b.WriteByte(w.letter)
		}
	}
	if b.Len() == 0 {
		return "d"
	}
	return b.String()
}

func wakeLetters(opts uint32) string {
	var b strings.Builder
	for _, w := range wakeBits {
		if opts&w.bit != 0 {
			b.WriteByte(w.letter)
		}
	}
	if b.Len() == 0 {
		return "d"
	}
	return b.String()
}

// wakeLacking is the letters wanted that the driver doesn't support. d is always taken.
func wakeLacking(want, supported string) string {
	lack := wakeOpts(want) &^ wakeOpts(supported)
	if lack == 0 {
		return ""
	}
	return wakeLetters(lack)
}

func wakeOpts(s string) uint32 {
	var o uint32
	for _, w := range wakeBits {
		if strings.IndexByte(s, w.letter) >= 0 {
			o |= w.bit
		}
	}
	return o
}

func canonFlow(fields string) string {
	var b strings.Builder
	for _, f := range flowFields {
		if strings.IndexByte(fields, f.letter) >= 0 {
			b.WriteByte(f.letter)
		}
	}
	return b.String()
}

func flowLetters(data uint64) string {
	var b strings.Builder
	for _, f := range flowFields {
		if data&f.bit != 0 {
			b.WriteByte(f.letter)
		}
	}
	return b.String()
}

func flowData(letters string) uint64 {
	var d uint64
	for _, f := range flowFields {
		if strings.IndexByte(letters, f.letter) >= 0 {
			d |= f.bit
		}
	}
	return d
}

// canonMask writes a CPU mask as the kernel's sysfs and procfs do, without the commas between
// 32-bit words and without leading zeroes, so 0000000f, f and 0,0000000f are one value.
func canonMask(s string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(s)), ",")
	for i := 1; i < len(parts); i++ {
		if len(parts[i]) < 8 {
			parts[i] = strings.Repeat("0", 8-len(parts[i])) + parts[i]
		}
	}
	out := strings.TrimLeft(strings.Join(parts, ""), "0")
	if out == "" {
		return "0"
	}
	return out
}

// sysMask writes a canonical mask in the form the kernel reads: 32-bit words, most significant
// first, separated by commas.
func sysMask(canon string) string {
	var words []string
	for len(canon) > 8 {
		words = append([]string{canon[len(canon)-8:]}, words...)
		canon = canon[:len(canon)-8]
	}
	return strings.Join(append([]string{canon}, words...), ",")
}

// rssDefault is the rss-table that hands the indirection table back to the driver (A-2722).
const rssDefault = "default"

// rssExpand gives the indirection table rss-table asks for, the way ethtool works it out: equal N
// takes queues 0 to N-1 in turn, and weights give each queue a share of the table in order.
func rssExpand(spec string, size int) ([]uint32, bool) {
	if size <= 0 {
		return nil, false
	}
	out := make([]uint32, size)
	if n, ok := strings.CutPrefix(spec, "equal "); ok {
		k, err := strconv.Atoi(n)
		if err != nil || k <= 0 {
			return nil, false
		}
		for i := range out {
			out[i] = uint32(i % k)
		}
		return out, true
	}
	var w []int
	sum := 0
	for _, f := range strings.Fields(spec) {
		k, err := strconv.Atoi(f)
		if err != nil {
			return nil, false
		}
		w = append(w, k)
		sum += k
	}
	if sum == 0 {
		return nil, false
	}
	partial, j := 0, -1
	for i := range out {
		for i >= size*partial/sum {
			j++
			partial += w[j]
		}
		out[i] = uint32(j)
	}
	return out, true
}

func joinTable(t []uint32) string {
	parts := make([]string, len(t))
	for i, v := range t {
		parts[i] = strconv.FormatUint(uint64(v), 10)
	}
	return strings.Join(parts, " ")
}

// knobField is the schema field a knob key belongs to.
func knobField(key string) string {
	if strings.HasPrefix(key, flowKnob) {
		return "rx-flow-hash"
	}
	if strings.HasPrefix(key, privKnob) {
		return "priv-flags"
	}
	return key
}

// diffKnobs compares each knob the row sets with what the driver reports. One the driver
// couldn't read is planned anyway, with its error, so the check refuses it with the kernel's
// own words rather than leaving it out without a word.
func diffKnobs(want map[string]string, e EthInfo) []change {
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var out []change
	for _, k := range keys {
		w := want[k]
		got, have := e.Knobs[k]
		if k == "rss-table" && w == rssDefault {
			// The driver's own table is whatever the driver makes of its queues, so there is nothing
			// to compare but whose it is. A driver with no table has nothing to give back.
			if _, bad := e.KnobErr[k]; bad || !e.RSSWritten {
				continue
			}
			out = append(out, change{What: "eth", Field: k, Knob: k, From: "written: " + got, To: w})
			continue
		} else if k == "rss-table" && have {
			if t, ok := rssExpand(w, e.RSSSize); ok && joinTable(t) == got {
				continue
			}
		} else if k == "fec-mode" && have && fecHas(w, got) {
			continue
		} else if k != "fec-mode" && have && got == w {
			continue
		}
		c := change{What: "eth", Field: knobField(k), Knob: k, From: got, To: w}
		if err, bad := e.KnobErr[k]; bad {
			c.Refused = err
		} else if name, ok := strings.CutPrefix(k, privKnob); ok && !have {
			c.Refused = privLack(name, e)
		} else if k == "wol" && e.WakeSupported != "" {
			if lack := wakeLacking(w, e.WakeSupported); lack != "" {
				c.Refused = "it can't wake on " + lack + ", only on " + e.WakeSupported
			}
		} else if k == "eee-advertise" && e.EEESupported != nil {
			var lack []string
			for _, m := range strings.Split(w, ",") {
				if m != "" && !slices.Contains(e.EEESupported, m) {
					lack = append(lack, m)
				}
			}
			if len(lack) > 0 {
				c.Refused = "it can't advertise EEE on " + strings.Join(lack, ", ") + ", only on " + strings.Join(e.EEESupported, ", ")
			}
		}
		out = append(out, c)
	}
	return out
}

// fecWords are the forward error correction modes, with the bits of linux/ethtool.h's
// ETHTOOL_FEC_*. Bit 0, ETHTOOL_FEC_NONE, means the driver has no FEC configuration and is no mode.
var fecWords = []struct {
	word string
	bit  uint32
}{{"auto", 1 << 1}, {"off", 1 << 2}, {"rs", 1 << 3}, {"baser", 1 << 4}, {"llrs", 1 << 5}}

// fecKnob turns the mask a driver reports into the knob's value: the modes in it, comma-joined in
// the table's order. ETHTOOL_FEC_NONE means "FEC mode configuration is not supported", so a mask
// with nothing else in it gives a reason instead of a value, and a row asking for a mode is refused
// with it. A driver may report several bits.
func fecKnob(mask uint32) (val, why string) {
	var modes []string
	for _, w := range fecWords {
		if mask&w.bit != 0 {
			modes = append(modes, w.word)
		}
	}
	if len(modes) == 0 {
		return "", "the driver doesn't report a forward error correction mode, so it can't be set"
	}
	return strings.Join(modes, ","), ""
}

// fecHas says whether the mode a row asks for is what the port has. auto is the AUTO bit and
// nothing else. Any other mode is that bit with AUTO not set: a driver may report more than one
// mode, and writing the port again (which renegotiates the link) to drop an extra one would
// reset it on every pass if the driver keeps reporting it.
func fecHas(want, have string) bool {
	modes := strings.Split(have, ",")
	if want == "auto" {
		return slices.Contains(modes, "auto")
	}
	return slices.Contains(modes, want) && !slices.Contains(modes, "auto")
}

// fecBit is the bit to write for a mode.
func fecBit(word string) uint32 {
	for _, w := range fecWords {
		if w.word == word {
			return w.bit
		}
	}
	return 0
}

// rssBeforeChannels says whether the indirection table is written before the channel count. The
// kernel refuses to lower the count below the highest queue a table the user set names, and
// refuses a table naming queues the port doesn't have yet, so a shrink writes the table first and
// a grow writes it second.
func rssBeforeChannels(current, want int) bool { return want < current }

// kernelWord is a switch setting as the kernel and the ethtool layer say it: the config's yes and no
// are the kernel's on and off. Any other word (driver, auto, a mode) is the same in both.
func kernelWord(s string) string {
	switch s {
	case "yes":
		return "on"
	case "no":
		return "off"
	}
	return s
}
