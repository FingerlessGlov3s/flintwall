package netdev

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
)

// PortBase is what a port had before Flintwall first touched it: the settings a row can
// change that the kernel keeps until they are changed back. Releasing the port puts them
// back, so a row that set speed=100M, autoneg=off or tso=off does not leave the
// port forced after the row is gone. It is kept on the port's ownership record.
type PortBase struct {
	Up     bool     `json:"up,omitempty"`
	NoARP  bool     `json:"noarp,omitempty"`
	MTU    int      `json:"mtu,omitempty"`
	Queues [3]int   `json:"queues"` // tx-queue-len, gso-max-size, gro-max-size
	Eth    *EthSpec `json:"eth,omitempty"`
}

// baselineOf records a port as it is now. An EthInfo of nil is a port with no ethtool.
func baselineOf(cur LinkInfo, e *EthInfo) *PortBase {
	b := &PortBase{Up: cur.Up, NoARP: cur.NoARP, MTU: cur.MTU, Queues: [3]int{cur.TxQLen, cur.GSOMax, cur.GROMax}}
	if e != nil {
		b.Eth = ethSpecOf(*e)
	}
	return b
}

// speedWord is the catalogue's word for a speed, or "" for one it has none for.
func speedWord(mbps int) string {
	if mbps == 0 {
		return ""
	}
	for _, w := range []string{"10M", "100M", "1G", "2.5G", "5G", "10G", "20G", "25G", "40G", "50G", "56G", "100G", "200G", "400G", "800G"} {
		if speedMbps(w) == mbps {
			return w
		}
	}
	return ""
}

// ethSpecOf is an EthSpec that, written, gives a port the settings it reports now. A setting
// the driver can't report is left as "driver", which writes nothing.
func ethSpecOf(e EthInfo) *EthSpec {
	s := &EthSpec{Autoneg: e.Autoneg, Advertise: slices.Clone(e.Advertising), RxPause: "driver", TxPause: "driver"}
	if !e.Autoneg {
		s.Speed, s.Duplex = speedWord(e.SpeedMbps), e.Duplex
	}
	if e.PauseSupported {
		s.RxPause, s.TxPause = pauseWord(e.RxPause, e.PauseAuto), pauseWord(e.TxPause, e.PauseAuto)
	}
	s.Features = map[string]string{}
	for f, v := range e.Features {
		s.Features[f] = v
	}
	s.Knobs = map[string]string{}
	for k, v := range e.Knobs {
		if _, bad := e.KnobErr[k]; !bad && v != "" {
			s.Knobs[k] = v
		}
	}
	// The table as read is a list of queues, which rss-table would take as weights. The driver's own
	// table is given back as default, and one Flintwall wrote is left as it is (A-2722).
	if _, ok := s.Knobs["rss-table"]; ok {
		if e.RSSWritten {
			delete(s.Knobs, "rss-table")
		} else {
			s.Knobs["rss-table"] = rssDefault
		}
	}
	return s
}

// releaseChanges is what puts a released port's own settings back: its admin state, the
// ARP flag, queue lengths, and every ethtool setting, as the baseline had them. A port with
// no baseline (recorded before baselines existed) gets nothing, as it did.
func releaseChanges(b *PortBase, cur LinkInfo, e *EthInfo) []change {
	if b == nil {
		return nil
	}
	var out []change
	if b.NoARP != cur.NoARP {
		out = append(out, change{What: "noarp", Field: "arp", From: strconv.FormatBool(cur.NoARP), To: strconv.FormatBool(b.NoARP)})
	}
	for i, f := range []string{"tx-queue-len", "gso-max-size", "gro-max-size"} {
		got := [3]int{cur.TxQLen, cur.GSOMax, cur.GROMax}[i]
		if want := b.Queues[i]; want > 0 && want != got {
			out = append(out, change{What: "linkattr", Field: f, From: strconv.Itoa(got), To: strconv.Itoa(want)})
		}
	}
	if b.Eth != nil && e != nil {
		out = append(out, diffEth(b.Eth, *e)...)
	}
	if b.Up != cur.Up {
		out = append(out, change{What: "up", Field: "disabled", From: strconv.FormatBool(cur.Up), To: strconv.FormatBool(b.Up)})
	}
	return out
}

// ownedBy says whether the interface now under a recorded name is the one Flintwall made or
// adopted. It compares the kind, and the index when the record was written in this boot, as
// an index is only stable until the next one. An empty reason means it is ours.
func ownedBy(o OwnedLink, cur LinkInfo, boot string) string {
	if o.Kind != "" && cur.Kind != "" && o.Kind != cur.Kind {
		return fmt.Sprintf("%s is a %s interface now, and Flintwall made a %s", o.Name, cur.Kind, o.Kind)
	}
	if o.Index != 0 && o.Boot != "" && o.Boot == boot && o.Index != cur.Index {
		return fmt.Sprintf("%s is not the interface Flintwall made (index %d, it made %d)", o.Name, cur.Index, o.Index)
	}
	return ""
}

// writtenKey is what a recorded Ethernet change is known by: a driver setting by its key, the rest by the
// row's field.
func writtenKey(c change) string {
	if c.Knob != "" {
		return c.Knob
	}
	return c.Field
}

// withWriteBack gives a row's Ethernet settings, for each setting the row has written and now leaves to
// the driver, the value the port had before the row first changed it, so the port is put back (A-3984).
// A setting with no captured original is left, and writtenUncaptured says which.
func withWriteBack(spec *EthSpec, o OwnedLink) *EthSpec {
	if spec == nil || len(o.Written) == 0 || o.Base == nil || o.Base.Eth == nil {
		return spec
	}
	base := o.Base.Eth
	out := *spec
	out.Features = maps.Clone(spec.Features)
	out.Knobs = maps.Clone(spec.Knobs)
	if out.Features == nil {
		out.Features = map[string]string{}
	}
	if out.Knobs == nil {
		out.Knobs = map[string]string{}
	}
	out.WriteBack = nil
	for _, k := range o.Written {
		switch {
		case k == "rx-flow-control":
			if spec.RxPause == "driver" && base.RxPause != "driver" && base.RxPause != "" {
				out.RxPause = base.RxPause
				out.WriteBack = append(out.WriteBack, k)
			}
		case k == "tx-flow-control":
			if spec.TxPause == "driver" && base.TxPause != "driver" && base.TxPause != "" {
				out.TxPause = base.TxPause
				out.WriteBack = append(out.WriteBack, k)
			}
		case k == "advertise":
			if spec.Autoneg && len(spec.Advertise) == 0 && base.Autoneg && len(base.Advertise) > 0 {
				out.Advertise = slices.Clone(base.Advertise)
				out.WriteBack = append(out.WriteBack, k)
			}
		case slices.Contains(allOffloads, k):
			if _, set := spec.Features[k]; !set {
				if v, ok := base.Features[k]; ok && v != "" {
					out.Features[k] = v
					out.WriteBack = append(out.WriteBack, k)
				}
			}
		default:
			if _, set := spec.Knobs[k]; !set {
				if v, ok := base.Knobs[k]; ok && v != "" {
					out.Knobs[k] = v
					out.WriteBack = append(out.WriteBack, k)
				}
			}
		}
	}
	return &out
}

// writtenUncaptured is the settings a row has written, now leaves to the driver, and that have no
// captured original to be put back from.
func writtenUncaptured(spec *EthSpec, o OwnedLink) []string {
	if spec == nil {
		return nil
	}
	put := withWriteBack(spec, o)
	var out []string
	for _, k := range o.Written {
		if slices.Contains(put.WriteBack, k) {
			continue
		}
		left := false
		switch {
		case k == "rx-flow-control":
			left = spec.RxPause == "driver"
		case k == "tx-flow-control":
			left = spec.TxPause == "driver"
		case k == "advertise":
			left = spec.Autoneg && len(spec.Advertise) == 0
		case slices.Contains(allOffloads, k):
			_, set := spec.Features[k]
			left = !set
		default:
			_, set := spec.Knobs[k]
			left = !set
		}
		if left {
			out = append(out, k)
		}
	}
	return out
}

// recordWritten updates what a port's record says its row has written, after the changes of one apply
// went through: a setting put back is no longer written, and any other is.
func recordWritten(o *OwnedLink, cs []change, spec *EthSpec) {
	for _, c := range cs {
		k := writtenKey(c)
		if spec != nil && slices.Contains(spec.WriteBack, k) {
			o.Written = slices.DeleteFunc(o.Written, func(x string) bool { return x == k })
			continue
		}
		if !slices.Contains(o.Written, k) {
			o.Written = append(o.Written, k)
		}
	}
	slices.Sort(o.Written)
}

// capturedOriginal says whether the baseline holds a value for a recorded setting.
func capturedOriginal(base *EthSpec, k string) bool {
	switch {
	case k == "rx-flow-control":
		return base.RxPause != "driver" && base.RxPause != ""
	case k == "tx-flow-control":
		return base.TxPause != "driver" && base.TxPause != ""
	case k == "advertise":
		return base.Autoneg && len(base.Advertise) > 0
	case slices.Contains(allOffloads, k):
		return base.Features[k] != ""
	}
	return base.Knobs[k] != ""
}

// stillChanged is the recorded settings that are not back at their original: one the port has back is no
// longer something the row has written, and is dropped from the record. One with no captured original
// stays, so it can be said.
func stillChanged(o OwnedLink, cur EthInfo, li LinkInfo) []string {
	if o.Base == nil || o.Base.Eth == nil {
		return o.Written
	}
	differs := map[string]bool{}
	for _, c := range diffEth(o.Base.Eth, cur) {
		differs[writtenKey(c)] = true
	}
	now := [3]int{li.TxQLen, li.GSOMax, li.GROMax}
	var out []string
	for _, k := range o.Written {
		if i := slices.Index(queueFields, k); i >= 0 {
			if o.Base.Queues[i] <= 0 || o.Base.Queues[i] != now[i] {
				out = append(out, k)
			}
			continue
		}
		if differs[k] || !capturedOriginal(o.Base.Eth, k) {
			out = append(out, k)
		}
	}
	return out
}

// queueFields are the port's queue settings the record keeps in PortBase.Queues, in that order.
var queueFields = []string{"tx-queue-len", "gso-max-size", "gro-max-size"}

// withQueueWriteBack gives a port's spec the original of each queue setting the row has written and now
// leaves to the kernel (a negative value): the copy's Eth lists them in WriteBack.
func withQueueWriteBack(l LinkSpec, o OwnedLink) LinkSpec {
	if o.Base == nil || l.Eth == nil {
		return l
	}
	vals := [3]*int{&l.TxQLen, &l.GSOMax, &l.GROMax}
	var put []string
	for i, f := range queueFields {
		if slices.Contains(o.Written, f) && *vals[i] < 0 && o.Base.Queues[i] > 0 {
			*vals[i] = o.Base.Queues[i]
			put = append(put, f)
		}
	}
	if len(put) > 0 {
		e := *l.Eth
		e.WriteBack = append(slices.Clone(e.WriteBack), put...)
		l.Eth = &e
	}
	return l
}

// queueUncaptured lists the queue settings a row has written and now leaves to the kernel with no original
// on record.
func queueUncaptured(l LinkSpec, o OwnedLink) []string {
	vals := [3]int{l.TxQLen, l.GSOMax, l.GROMax}
	var out []string
	for i, f := range queueFields {
		if slices.Contains(o.Written, f) && vals[i] < 0 && (o.Base == nil || o.Base.Queues[i] <= 0) {
			out = append(out, f)
		}
	}
	return out
}
