package qos

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Handles. Every root qdisc Flintwall puts on a device is f1:, so it's known as ours by its handle
// alone, after a restart too, and a mangle row's set-priority can name a CAKE tin or an HTB class
// by it. An HTB class's leaf qdisc is 0x1000 plus the class's minor.
const (
	RootMajor  = 0xf1
	RootHandle = RootMajor << 16
	leafBase   = 0x1000

	// The priorities of the filters this subsystem puts on a device: the ingress redirect, and the
	// fw filters that classify for HTB. PPP's vlan-priority uses 0xc8e3 and 0xc8e4 on egress.
	RedirectPrio = 0xc8f0
	FwPrio       = 0xc8f1

	// The mark's packet field, which mark-packet sets and an HTB class's packet-mark matches.
	PacketMask = 0x00000fff
)

// Opts are a qdisc's options, in the kernel's terms: each netlink attribute by a name of its own.
// Every value is a number, as every attribute this subsystem writes is one.
type Opts map[string]int64

// Qdisc is a queueing discipline as Flintwall writes it.
type Qdisc struct {
	Kind string `json:"kind"`
	Opts Opts   `json:"opts,omitempty"`
}

func (q Qdisc) String() string {
	if q.Kind == "" {
		return "none"
	}
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(q.Opts)) {
		parts = append(parts, fmt.Sprintf("%s %d", k, q.Opts[k]))
	}
	if len(parts) == 0 {
		return q.Kind
	}
	return q.Kind + " " + strings.Join(parts, " ")
}

func sortedNames(m Opts) []string { return slices.Sorted(maps.Keys(m)) }

// Equal compares two qdiscs as written.
func (q Qdisc) Equal(o Qdisc) bool { return q.Kind == o.Kind && maps.Equal(q.Opts, o.Opts) }

// Class is one HTB class as Flintwall writes it. Rates are bytes a second, as the kernel keeps them.
type Class struct {
	Minor, Parent uint16 // Parent 0 is the qdisc itself
	Rate, Ceil    uint64
	// Burst and CBurst are bytes. The kernel keeps them as time at the rate.
	Burst, CBurst uint32
	Prio, Quantum uint32
	Overhead, MPU uint16
	Linklayer     uint8
	// Leaf is the qdisc under a class with no children.
	Leaf  *Qdisc
	Row   string
	Name  string
	Marks []uint32
}

// Stats are a qdisc's or class's counters, from TCA_STATS2.
type Stats struct {
	Bytes, Packets                             uint64
	Qlen, Backlog, Drops, Requeues, Overlimits uint32
	RateBps, RatePps                           uint64
}

// QdiscState is one qdisc as the kernel reports it.
type QdiscState struct {
	Kind          string
	Handle        uint32
	Parent        uint32
	Opts          Opts
	Offloaded     bool
	Stats         Stats
	Cake          *CakeStats
	XStats        map[string]int64
	Unrecognised  bool // options this code doesn't read
	OptionsLength int
}

// ClassState is one class as the kernel reports it.
type ClassState struct {
	Kind   string
	Handle uint32
	Parent uint32
	Opts   Opts
	Stats  Stats
	XStats map[string]int64
}

// CakeStats is CAKE's own report, TCA_CAKE_STATS_*.
type CakeStats struct {
	CapacityEstimate, MemoryLimit, MemoryUsed, AvgNetoff int64
	MinNetlen, MaxNetlen, MinAdjlen, MaxAdjlen           int64
	Tins                                                 []map[string]int64
}

// FilterState is one filter the subsystem put on a device.
type FilterState struct {
	Kind    string
	Prio    uint16
	Handle  uint32
	Mask    uint32
	ClassID uint32
	// Redirect is the device a matchall's mirred action sends to.
	Redirect int
}

// DevState is one device as the kernel has it, as far as queueing goes.
type DevState struct {
	Name     string
	Index    int
	Kind     string // the link's kind: ifb, vlan, ppp and so on; empty for a plain device
	Alias    string
	TxQueues int
	RxQueues int
	TxQLen   uint32
	Up       bool
	Qdiscs   []QdiscState
	Classes  []ClassState
	// Filters are ours: the ingress redirect and the fw filters on the root.
	Filters []FilterState
	Clsact  bool
	// Others counts filters on the clsact hooks that aren't ours, such as PPP's vlan-priority.
	Others int
	BQL    []BQL
	// Fresh is a device a link op in the same pass is about to make, so nothing of it is read
	// yet: everything wanted on it is planned (recon.Cascader).
	Fresh bool
	// ReadErr is why a dump of the device's qdiscs, classes or filters failed, if one did. What the
	// lists hold is then not known, and status says so, not that the qdisc isn't there.
	ReadErr string
}

// BQL is one transmit queue's byte queue limits, from sysfs.
type BQL struct {
	LimitMax, LimitMin, HoldTime, Limit, Inflight int64
}

// Root is the device's root qdisc, or nil.
func (d *DevState) Root() *QdiscState {
	for i := range d.Qdiscs {
		if d.Qdiscs[i].Parent == handleRoot {
			return &d.Qdiscs[i]
		}
	}
	return nil
}

// Child is the qdisc whose parent is p.
func (d *DevState) Child(p uint32) *QdiscState {
	for i := range d.Qdiscs {
		if d.Qdiscs[i].Parent == p {
			return &d.Qdiscs[i]
		}
	}
	return nil
}

// Class finds a class by handle.
func (d *DevState) Class(h uint32) *ClassState {
	for i := range d.Classes {
		if d.Classes[i].Handle == h {
			return &d.Classes[i]
		}
	}
	return nil
}

const (
	handleRoot    = 0xffffffff
	handleClsact  = 0xfffffff1
	handleIngress = 0xfffffff2
)

// Ours says the root is a qdisc Flintwall put there.
func (d *DevState) Ours() bool {
	r := d.Root()
	return r != nil && r.Handle == RootHandle
}

// HandleString writes a handle as tc does.
func HandleString(h uint32) string {
	switch h {
	case handleRoot:
		return "root"
	case 0:
		return "0:"
	}
	if h&0xffff == 0 {
		return fmt.Sprintf("%x:", h>>16)
	}
	return fmt.Sprintf("%x:%x", h>>16, h&0xffff)
}
