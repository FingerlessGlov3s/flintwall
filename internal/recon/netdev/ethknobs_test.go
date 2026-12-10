package netdev

import (
	"slices"
	"strings"
	"testing"
)

func TestMasksHaveOneForm(t *testing.T) {
	for in, want := range map[string]string{
		"0": "0", "00000000": "0", "f": "f", "0000000F": "f", "0,0000000f": "f", "ff,ffffffff": "ffffffffff", "1,f": "10000000f",
	} {
		if got := canonMask(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	for in, want := range map[string]string{"f": "f", "ffffffffff": "ff,ffffffff", "10000000f": "1,0000000f"} {
		if got := sysMask(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// The tables ethtool itself builds for equal N and for weights, worked out by hand.
func TestRSSTables(t *testing.T) {
	for _, c := range []struct {
		spec string
		size int
		want string
	}{
		{"equal 2", 8, "0 1 0 1 0 1 0 1"},
		{"equal 3", 6, "0 1 2 0 1 2"},
		{"1 1", 4, "0 0 1 1"},
		{"2 1 1", 8, "0 0 0 0 1 1 2 2"},
		{"0 1", 4, "1 1 1 1"},
	} {
		got, ok := rssExpand(c.spec, c.size)
		if !ok || joinTable(got) != c.want {
			t.Errorf("%s over %d: %v %v, want %s", c.spec, c.size, joinTable(got), ok, c.want)
		}
	}
	if _, ok := rssExpand("equal 2", 0); ok {
		t.Error("a driver with no table can't take one")
	}
}

func TestWakeAndFlowLetters(t *testing.T) {
	if got := canonWake([]string{"g", "u", "p"}); got != "pug" {
		t.Errorf("%s", got)
	}
	if got := wakeLetters(wakeOpts("pug")); got != "pug" {
		t.Errorf("%s", got)
	}
	if wakeLetters(0) != "d" || canonWake(nil) != "d" {
		t.Error("no wake-up at all is d")
	}
	if got := flowLetters(flowData("nfds")); got != "sdfn" {
		t.Errorf("%s", got)
	}
}

// A knob the driver can't read is planned with its reason, so the check refuses it, and one
// that's already right isn't planned at all.
func TestKnobDiff(t *testing.T) {
	e := EthInfo{Knobs: map[string]string{"rx-ring": "256", "wol": "d", "rss-table": "0 1 0 1"}, KnobErr: map[string]string{"channels": "operation not supported"}, RSSSize: 4}
	want := map[string]string{"rx-ring": "256", "wol": "g", "channels": "2", "rss-table": "equal 2"}
	cs := diffKnobs(want, e)
	var fields []string
	for _, c := range cs {
		fields = append(fields, c.Field)
		if c.Field == "channels" && !strings.Contains(c.Refused, "not supported") {
			t.Errorf("channels should carry the driver's reason: %+v", c)
		}
		if c.Field == "wol" && c.Refused != "" {
			t.Errorf("wol reads fine, so it isn't refused: %+v", c)
		}
	}
	if !slices.Equal(fields, []string{"channels", "wol"}) {
		t.Errorf("planned %v, want channels and wol only", fields)
	}
	// A letter the driver can't wake on is refused at commit, naming it, and the control,
	// letters it has, isn't. e1000 reports umbg.
	e.WakeSupported = "umbg"
	for w, lack := range map[string]string{"gs": "s", "ps": "ps", "ug": "", "d": ""} {
		cs := diffKnobs(map[string]string{"wol": w}, e)
		refused := len(cs) == 1 && cs[0].Refused != ""
		if refused != (lack != "") || (lack != "" && !strings.Contains(cs[0].Refused, "wake on "+lack+",")) {
			t.Errorf("wol %s with umbg supported: %+v, want refused for %q", w, cs, lack)
		}
	}
	// A fixed offload asked to change is refused, where it used to be skipped.
	d := &EthSpec{Features: map[string]string{"ntuple": "on", "sg": "on"}}
	got := diffEth(d, EthInfo{Features: map[string]string{"ntuple": "off", "sg": "on"}, FeatureFixed: map[string]bool{"ntuple": true}})
	if len(got) != 1 || got[0].Field != "ntuple" || got[0].Refused == "" {
		t.Errorf("%+v", got)
	}
}

// A write the driver takes and doesn't do, as e1000e keeps tx-vlan with rx-vlan on, is
// refused naming the field and what it kept. What took, what wasn't asked, and what the
// kernel doesn't have aren't.
func TestFeaturesKept(t *testing.T) {
	err := featuresKept(map[string]string{"tx-vlan": "off", "sg": "off", "gro-list": "on"},
		map[string]string{"tx-vlan": "on", "sg": "off", "rx-vlan": "on"})
	if err == nil || err.Error() != "the driver refuses tx-vlan off: it keeps it on, tied to another setting" {
		t.Errorf("tx-vlan kept on: %v", err)
	}
	// The control: everything took.
	if err := featuresKept(map[string]string{"tx-vlan": "off", "rx-vlan": "off"}, map[string]string{"tx-vlan": "off", "rx-vlan": "off"}); err != nil {
		t.Errorf("all taken, but: %v", err)
	}
	// Two kept are both named, in a stable order.
	err = featuresKept(map[string]string{"tx-vlan": "off", "tso": "on"}, map[string]string{"tx-vlan": "on", "tso": "off"})
	if err == nil || !strings.HasPrefix(err.Error(), "the driver refuses tso on:") || !strings.Contains(err.Error(), "; the driver refuses tx-vlan off:") {
		t.Errorf("two kept: %v", err)
	}
}

// The RXH_* values from linux/ethtool.h, written out here so a wrong bit in the table can't
// agree with itself.
const (
	rxhL2DA    = 1 << 1
	rxhVLAN    = 1 << 2
	rxhL3Proto = 1 << 3
	rxhIPSrc   = 1 << 4
	rxhIPDst   = 1 << 5
	rxhL4B01   = 1 << 6
	rxhL4B23   = 1 << 7
	rxhGTPTEID = 1 << 8
	rxhIP6FL   = 1 << 9
	rxhDiscard = 1 << 31
)

func TestFlowFieldBitsMatchTheHeader(t *testing.T) {
	for letters, want := range map[string]uint64{
		"m": rxhL2DA, "v": rxhVLAN, "t": rxhL3Proto, "s": rxhIPSrc, "d": rxhIPDst,
		"f": rxhL4B01, "n": rxhL4B23, "e": rxhGTPTEID, "l": rxhIP6FL,
		"sdfn": rxhIPSrc | rxhIPDst | rxhL4B01 | rxhL4B23,
	} {
		if got := flowData(letters); got != want {
			t.Errorf("flowData(%q) = %#x, want %#x", letters, got, want)
		}
		// The way back, for a single letter or a set: what the kernel reports shows as the letters.
		if got := flowLetters(want); len(got) != len(letters) || canonFlow(got) != canonFlow(letters) {
			t.Errorf("flowLetters(%#x) = %q, want %q", want, got, letters)
		}
	}
	// The control: the flow label and the GTP tunnel id are different fields, and the discard
	// bit is nobody's letter (dropping traffic belongs in the firewall).
	if flowData("l") == flowData("e") {
		t.Error("l and e are one bit")
	}
	if flowLetters(rxhDiscard) != "" {
		t.Errorf("the discard bit read as %q", flowLetters(rxhDiscard))
	}
	if flowLetters(rxhIP6FL) != "l" || flowLetters(rxhGTPTEID) != "e" {
		t.Errorf("l is %q, e is %q", flowLetters(rxhIP6FL), flowLetters(rxhGTPTEID))
	}
}

// ETHTOOL_FEC_* from linux/ethtool.h, written out here.
const (
	fecNone  = 1 << 0
	fecAuto  = 1 << 1
	fecOff   = 1 << 2
	fecRS    = 1 << 3
	fecBaseR = 1 << 4
	fecLLRS  = 1 << 5
)

// A driver may report several FEC bits, or NONE. The mode asked for is compared as a set, so a
// port that already has it isn't written (which renegotiates the link) on every pass.
func TestFECReadAndCompare(t *testing.T) {
	for _, c := range []struct {
		name string
		mask uint32
		want map[string]bool // the modes asked for that the port already has
		err  bool
	}{
		{"a single bit, the control", fecRS, map[string]bool{"rs": true}, false},
		{"auto with the modes it may choose", fecAuto | fecRS | fecBaseR, map[string]bool{"auto": true}, false},
		{"auto and rs", fecAuto | fecRS, map[string]bool{"auto": true}, false},
		{"rs and baser, both configured", fecRS | fecBaseR, map[string]bool{"rs": true, "baser": true}, false},
		{"off", fecOff, map[string]bool{"off": true}, false},
		{"llrs", fecLLRS, map[string]bool{"llrs": true}, false},
		{"none, no FEC configuration", fecNone, nil, true},
		{"nothing at all", 0, nil, true},
	} {
		val, why := fecKnob(c.mask)
		if (why != "") != c.err {
			t.Errorf("%s: reason %q, want error %v", c.name, why, c.err)
			continue
		}
		if c.err {
			continue
		}
		for _, w := range []string{"auto", "off", "rs", "baser", "llrs"} {
			e := EthInfo{Knobs: map[string]string{"fec-mode": val}}
			planned := len(diffKnobs(map[string]string{"fec-mode": w}, e)) > 0
			if planned == c.want[w] {
				t.Errorf("%s (reads %q): asking for %s is planned=%v, want %v", c.name, val, w, planned, !c.want[w])
			}
		}
	}
}

// The kernel refuses to lower the channel count below the highest queue a table the user set
// names, and a table naming queues the port doesn't have yet. So the table goes first when the
// channels shrink, and after when they grow or stay.
func TestRSSTableOrder(t *testing.T) {
	for _, c := range []struct {
		cur, want int
		first     bool
	}{
		{8, 4, true},  // shrinking: the table drops the high queues before the channels go
		{4, 8, false}, // growing: the queues exist before the table names them
		{4, 4, false}, // no change
		{1, 2, false},
		{2, 1, true},
	} {
		if got := rssBeforeChannels(c.cur, c.want); got != c.first {
			t.Errorf("channels %d to %d: table first is %v, want %v", c.cur, c.want, got, c.first)
		}
	}
}

// A mode the port can't advertise EEE on is refused at commit, naming it, and the control, modes
// it can, isn't. 2500baseT and 5000baseT are above bit 31, where the legacy ioctl could
// not carry them.
func TestEEEAdvertiseRefusesWhatThePortLacks(t *testing.T) {
	e := EthInfo{
		Knobs:        map[string]string{"eee-advertise": "1G-baseT-full"},
		EEESupported: []string{"100M-baseT-full", "1G-baseT-full", "2.5G-baseT-full"},
	}
	for want, lack := range map[string]string{
		"1G-baseT-full":                 "",
		"1G-baseT-full,2.5G-baseT-full": "", // above bit 31, and asked for
		"2.5G-baseT-full":               "",
		"5G-baseT-full":                 "5G-baseT-full",
		"2.5G-baseT-full,5G-baseT-full": "5G-baseT-full",
	} {
		cs := diffKnobs(map[string]string{"eee-advertise": canonModes(strings.Split(want, ","))}, e)
		if want == "1G-baseT-full" {
			if len(cs) != 0 {
				t.Errorf("already right, but planned: %+v", cs)
			}
			continue
		}
		if len(cs) != 1 || (cs[0].Refused != "") != (lack != "") || (lack != "" && !strings.Contains(cs[0].Refused, lack)) {
			t.Errorf("%s: %+v, want refused for %q", want, cs, lack)
		}
	}
}

// Wake-on-LAN and flow type values from linux/ethtool.h (WAKE_* and the flow type enum), written
// out here for the same reason.
func TestWakeAndFlowTypesMatchTheHeader(t *testing.T) {
	for letter, want := range map[byte]uint32{
		'p': 1 << 0, 'u': 1 << 1, 'm': 1 << 2, 'b': 1 << 3, 'a': 1 << 4, 'g': 1 << 5, 's': 1 << 6, 'f': 1 << 7,
	} {
		if got := wakeOpts(string(letter)); got != want {
			t.Errorf("wake %c = %#x, want %#x", letter, got, want)
		}
	}
	// The way back and the refusal use the same bits: a driver that supports only magic packet
	// (WAKE_MAGIC, 1<<5) can't take unicast (1<<1).
	if got := wakeLetters(1<<5 | 1<<1); got != "ug" {
		t.Errorf("wakeLetters = %q, want ug", got)
	}
	if got := wakeLacking("ug", "g"); got != "u" {
		t.Errorf("a magic-only port lacks %q, want u", got)
	}
	if got := wakeLacking("g", "g"); got != "" {
		t.Errorf("control: magic on a magic port lacks %q", got)
	}
	for name, want := range map[string]uint32{
		"tcp4": 0x01, "udp4": 0x02, "sctp4": 0x03, "tcp6": 0x05, "udp6": 0x06, "sctp6": 0x07,
		"ah4": 0x09, "esp4": 0x0a, "ah6": 0x0b, "esp6": 0x0c,
	} {
		if flowTypes[name] != want {
			t.Errorf("flow type %s = %#x, want %#x", name, flowTypes[name], want)
		}
	}
	if len(flowTypes) != 10 {
		t.Errorf("%d flow types, want the ten the catalogue lists", len(flowTypes))
	}
}
