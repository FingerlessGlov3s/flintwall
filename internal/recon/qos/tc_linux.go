//go:build linux

package qos

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sort"
	"strings"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// One attribute of a qdisc's options: its number and its size in bytes, negative for signed.
type attr struct {
	t    uint16
	size int
}

// The attributes of each kind whose options are plain nested attributes, from
// include/uapi/linux/pkt_sched.h. The names are Flintwall's.
var kinds = map[string]map[string]attr{
	"cake": {
		"base_rate": {2, 8}, "diffserv": {3, 4}, "atm": {4, 4}, "flow_mode": {5, 4}, "overhead": {6, -4}, "rtt": {7, 4},
		"target": {8, 4}, "autorate": {9, 4}, "memory": {10, 4}, "nat": {11, 4}, "raw": {12, 4}, "wash": {13, 4}, "mpu": {14, 4},
		"ingress": {15, 4}, "ack_filter": {16, 4}, "split_gso": {17, 4}, "fwmark": {18, 4},
	},
	"fq_codel": {
		"target": {1, 4}, "limit": {2, 4}, "interval": {3, 4}, "ecn": {4, 4}, "flows": {5, 4}, "quantum": {6, 4},
		"ce_threshold": {7, 4}, "drop_batch": {8, 4}, "memory_limit": {9, 4}, "ce_threshold_selector": {10, 1}, "ce_threshold_mask": {11, 1},
	},
	"codel": {"target": {1, 4}, "limit": {2, 4}, "interval": {3, 4}, "ecn": {4, 4}, "ce_threshold": {5, 4}},
	"pie": {
		"target": {1, 4}, "limit": {2, 4}, "tupdate": {3, 4}, "alpha": {4, 4}, "beta": {5, 4}, "ecn": {6, 4}, "bytemode": {7, 4},
		"dq_rate_estimator": {8, 4},
	},
	"fq_pie": {
		"limit": {1, 4}, "flows": {2, 4}, "target": {3, 4}, "tupdate": {4, 4}, "alpha": {5, 4}, "beta": {6, 4}, "quantum": {7, 4},
		"memory_limit": {8, 4}, "ecn_prob": {9, 4}, "ecn": {10, 4}, "bytemode": {11, 4}, "dq_rate_estimator": {12, 4},
	},
	"fq": {
		"limit": {1, 4}, "flow_limit": {2, 4}, "quantum": {3, 4}, "initial_quantum": {4, 4}, "pacing": {5, 4}, "maxrate": {7, 4},
		"buckets_log": {8, 4}, "refill_delay": {9, 4}, "orphan_mask": {10, 4}, "low_rate_threshold": {11, 4}, "ce_threshold": {12, 4},
		"timer_slack": {13, 4}, "horizon": {14, 4}, "horizon_drop": {15, 1},
	},
}

const (
	fqPrioMap = 16
	fqWeights = 17
	cakeRaw   = 12
)

func putAttr(parent *nl.RtAttr, a attr, v int64) {
	b := make([]byte, abs(a.size))
	switch abs(a.size) {
	case 1:
		b[0] = byte(v)
	case 2:
		binary.NativeEndian.PutUint16(b, uint16(v))
	case 4:
		binary.NativeEndian.PutUint32(b, uint32(v))
	case 8:
		binary.NativeEndian.PutUint64(b, uint64(v))
	}
	parent.AddRtAttr(int(a.t), b)
}

func readAttr(a attr, b []byte) int64 {
	switch {
	case a.size == 1 && len(b) >= 1:
		return int64(b[0])
	case a.size == 4 && len(b) >= 4:
		return int64(binary.NativeEndian.Uint32(b))
	case a.size == -4 && len(b) >= 4:
		return int64(int32(binary.NativeEndian.Uint32(b)))
	case a.size == 8 && len(b) >= 8:
		return int64(binary.NativeEndian.Uint64(b))
	}
	return 0
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// encode writes a qdisc's TCA_OPTIONS, or nil for a kind that takes none.
func encode(q Qdisc) (*nl.RtAttr, error) {
	if table, ok := kinds[q.Kind]; ok {
		opts := nl.NewRtAttr(unix.TCA_OPTIONS|unix.NLA_F_NESTED, nil)
		for _, name := range sortedNames(q.Opts) {
			v := q.Opts[name]
			if q.Kind == "cake" && name == "raw" {
				if v != 0 {
					putAttr(opts, attr{cakeRaw, 4}, 0)
				}
				continue
			}
			a, ok := table[name]
			if !ok {
				continue
			}
			putAttr(opts, a, v)
		}
		if q.Kind == "fq" {
			if _, ok := q.Opts["priomap0"]; ok {
				b := make([]byte, 20)
				binary.NativeEndian.PutUint32(b, 3)
				for i := 0; i < 16; i++ {
					b[4+i] = byte(q.Opts["priomap"+strconv.Itoa(i)])
				}
				opts.AddRtAttr(fqPrioMap, b)
			}
			if _, ok := q.Opts["weight0"]; ok {
				b := make([]byte, 12)
				for i := 0; i < 3; i++ {
					binary.NativeEndian.PutUint32(b[4*i:], uint32(q.Opts["weight"+strconv.Itoa(i)]))
				}
				opts.AddRtAttr(fqWeights, b)
			}
		}
		return opts, nil
	}
	switch q.Kind {
	case "sfq":
		// tc_sfq_qopt_v1: the v0 struct, then depth and headdrop, and RED's fields, left at 0.
		b := make([]byte, 72)
		le := binary.NativeEndian
		le.PutUint32(b[0:], uint32(q.Opts["quantum"]))
		le.PutUint32(b[4:], uint32(q.Opts["perturb"]))
		le.PutUint32(b[8:], uint32(q.Opts["limit"]))
		le.PutUint32(b[12:], uint32(q.Opts["divisor"]))
		le.PutUint32(b[16:], 0)
		le.PutUint32(b[20:], uint32(q.Opts["depth"]))
		le.PutUint32(b[24:], uint32(q.Opts["headdrop"]))
		return nl.NewRtAttr(unix.TCA_OPTIONS, b), nil
	case "pfifo", "bfifo":
		if l, ok := q.Opts["limit"]; ok {
			b := make([]byte, 4)
			binary.NativeEndian.PutUint32(b, uint32(l))
			return nl.NewRtAttr(unix.TCA_OPTIONS, b), nil
		}
		return nil, nil
	case "htb":
		opts := nl.NewRtAttr(unix.TCA_OPTIONS|unix.NLA_F_NESTED, nil)
		b := make([]byte, 20)
		binary.NativeEndian.PutUint32(b[0:], 3)
		binary.NativeEndian.PutUint32(b[4:], uint32(q.Opts["r2q"]))
		binary.NativeEndian.PutUint32(b[8:], uint32(q.Opts["default"]))
		opts.AddRtAttr(nl.TCA_HTB_INIT, b)
		if v, ok := q.Opts["direct_qlen"]; ok {
			opts.AddRtAttr(nl.TCA_HTB_DIRECT_QLEN, nl.Uint32Attr(uint32(v)))
		}
		if q.Opts["offload"] != 0 {
			opts.AddRtAttr(tcaHTBOffload, nil)
		}
		return opts, nil
	case "mq", "noqueue", "pfifo_fast", "clsact":
		return nil, nil
	}
	return nil, fmt.Errorf("no encoding for qdisc %s", q.Kind)
}

const tcaHTBOffload = 9

// decode reads a qdisc's TCA_OPTIONS into the same names encode takes.
func decode(kind string, b []byte) (Opts, bool) {
	out := Opts{}
	if table, ok := kinds[kind]; ok {
		attrs, err := nl.ParseRouteAttr(b)
		if err != nil {
			return out, false
		}
		byType := map[uint16]string{}
		for n, a := range table {
			byType[a.t] = n
		}
		if kind == "cake" {
			out["raw"] = 0
		}
		for _, a := range attrs {
			t := a.Attr.Type &^ unix.NLA_F_NESTED
			if kind == "cake" && t == cakeRaw {
				out["raw"] = 1
				continue
			}
			if kind == "fq" && t == fqPrioMap && len(a.Value) >= 20 {
				for i := 0; i < 16; i++ {
					out["priomap"+strconv.Itoa(i)] = int64(a.Value[4+i])
				}
				continue
			}
			if kind == "fq" && t == fqWeights && len(a.Value) >= 12 {
				for i := 0; i < 3; i++ {
					out["weight"+strconv.Itoa(i)] = int64(int32(binary.NativeEndian.Uint32(a.Value[4*i:])))
				}
				continue
			}
			if n, ok := byType[t]; ok {
				out[n] = readAttr(table[n], a.Value)
			}
		}
		return out, true
	}
	le := binary.NativeEndian
	switch kind {
	case "sfq":
		if len(b) >= 20 {
			out["quantum"] = int64(le.Uint32(b[0:]))
			out["perturb"] = int64(int32(le.Uint32(b[4:])))
			out["limit"] = int64(le.Uint32(b[8:]))
			out["divisor"] = int64(le.Uint32(b[12:]))
			out["flows"] = int64(le.Uint32(b[16:]))
		}
		if len(b) >= 28 {
			out["depth"] = int64(le.Uint32(b[20:]))
			out["headdrop"] = int64(le.Uint32(b[24:]))
		}
		return out, true
	case "pfifo", "bfifo":
		if len(b) >= 4 {
			out["limit"] = int64(le.Uint32(b))
		}
		return out, true
	case "htb":
		attrs, err := nl.ParseRouteAttr(b)
		if err != nil {
			return out, false
		}
		for _, a := range attrs {
			switch a.Attr.Type &^ unix.NLA_F_NESTED {
			case nl.TCA_HTB_INIT:
				if len(a.Value) >= 12 {
					out["r2q"] = int64(le.Uint32(a.Value[4:]))
					out["default"] = int64(le.Uint32(a.Value[8:]))
				}
			case nl.TCA_HTB_DIRECT_QLEN:
				out["direct_qlen"] = int64(le.Uint32(a.Value))
			case tcaHTBOffload:
				out["offload"] = 1
			}
		}
		return out, true
	case "mq", "noqueue", "pfifo_fast", "clsact", "ingress":
		return out, true
	}
	return out, false
}

// The class options HTB takes: tc_htb_opt, with 64-bit rates beside it.
func encodeClass(c Class, ticks func(rate uint64, bytes uint32) uint32) *nl.RtAttr {
	opts := nl.NewRtAttr(unix.TCA_OPTIONS|unix.NLA_F_NESTED, nil)
	b := make([]byte, 44)
	le := binary.NativeEndian
	spec := func(off int, rate uint64) {
		b[off+1] = c.Linklayer
		le.PutUint16(b[off+2:], c.Overhead)
		le.PutUint16(b[off+6:], c.MPU)
		r := rate
		if r >= 1<<32 {
			r = 1<<32 - 1
		}
		le.PutUint32(b[off+8:], uint32(r))
	}
	spec(0, c.Rate)
	spec(12, c.Ceil)
	le.PutUint32(b[24:], ticks(c.Rate, c.Burst))
	le.PutUint32(b[28:], ticks(c.Ceil, c.CBurst))
	le.PutUint32(b[32:], c.Quantum)
	le.PutUint32(b[40:], c.Prio)
	opts.AddRtAttr(nl.TCA_HTB_PARMS, b)
	if c.Rate >= 1<<32 {
		opts.AddRtAttr(nl.TCA_HTB_RATE64, nl.Uint64Attr(c.Rate))
	}
	if c.Ceil >= 1<<32 {
		opts.AddRtAttr(nl.TCA_HTB_CEIL64, nl.Uint64Attr(c.Ceil))
	}
	return opts
}

func decodeClass(b []byte, bytes func(rate uint64, ticks uint32) uint32) Opts {
	out := Opts{}
	attrs, err := nl.ParseRouteAttr(b)
	if err != nil {
		return out
	}
	le := binary.NativeEndian
	for _, a := range attrs {
		switch a.Attr.Type &^ unix.NLA_F_NESTED {
		case nl.TCA_HTB_PARMS:
			if len(a.Value) < 44 {
				continue
			}
			v := a.Value
			out["linklayer"] = int64(v[1])
			out["overhead"] = int64(le.Uint16(v[2:]))
			out["mpu"] = int64(le.Uint16(v[6:]))
			if _, ok := out["rate"]; !ok {
				out["rate"] = int64(le.Uint32(v[8:]))
			}
			if _, ok := out["ceil"]; !ok {
				out["ceil"] = int64(le.Uint32(v[20:]))
			}
			out["buffer"] = int64(le.Uint32(v[24:]))
			out["cbuffer"] = int64(le.Uint32(v[28:]))
			out["quantum"] = int64(le.Uint32(v[32:]))
			out["level"] = int64(le.Uint32(v[36:]))
			out["prio"] = int64(le.Uint32(v[40:]))
		case nl.TCA_HTB_RATE64:
			out["rate"] = int64(le.Uint64(a.Value))
		case nl.TCA_HTB_CEIL64:
			out["ceil"] = int64(le.Uint64(a.Value))
		}
	}
	out["burst"] = int64(bytes(uint64(out["rate"]), uint32(out["buffer"])))
	out["cburst"] = int64(bytes(uint64(out["ceil"]), uint32(out["cbuffer"])))
	return out
}

// A psched tick is 64 ns (PSCHED_SHIFT), which /proc/net/psched says as 1000 to 64. HTB keeps a
// burst as the time it takes at the rate.
func ticksFor(rate uint64, bytes uint32) uint32 {
	if rate == 0 {
		return 0
	}
	ns := float64(bytes) * 1e9 / float64(rate)
	// The field is 32 bits: a longer burst saturates, and doesn't wrap to a short one.
	return uint32(min(ns/64, float64(math.MaxUint32)))
}

func bytesFor(rate uint64, ticks uint32) uint32 {
	return uint32(float64(rate) * float64(ticks) * 64 / 1e9)
}

// stats reads TCA_STATS2.
func stats(b []byte) (Stats, []byte) {
	var s Stats
	var app []byte
	attrs, err := nl.ParseRouteAttr(b)
	if err != nil {
		return s, nil
	}
	le := binary.NativeEndian
	for _, a := range attrs {
		v := a.Value
		switch a.Attr.Type &^ unix.NLA_F_NESTED {
		case nl.TCA_STATS_BASIC:
			if len(v) >= 12 {
				s.Bytes = le.Uint64(v)
				s.Packets = uint64(le.Uint32(v[8:]))
			}
		case tcaStatsPkt64:
			if len(v) >= 8 {
				s.Packets = le.Uint64(v)
			}
		case nl.TCA_STATS_QUEUE:
			if len(v) >= 20 {
				s.Qlen, s.Backlog, s.Drops = le.Uint32(v), le.Uint32(v[4:]), le.Uint32(v[8:])
				s.Requeues, s.Overlimits = le.Uint32(v[12:]), le.Uint32(v[16:])
			}
		case nl.TCA_STATS_RATE_EST64:
			if len(v) >= 16 {
				s.RateBps, s.RatePps = le.Uint64(v), le.Uint64(v[8:])
			}
		case nl.TCA_STATS_RATE_EST:
			if len(v) >= 8 && s.RateBps == 0 {
				s.RateBps, s.RatePps = uint64(le.Uint32(v)), uint64(le.Uint32(v[4:]))
			}
		case nl.TCA_STATS_APP:
			app = v
		}
	}
	return s, app
}

const tcaStatsPkt64 = 8

// The names of CAKE's per-tin stats, by TCA_CAKE_TIN_STATS_* number.
var tinStats = map[uint16]string{
	2: "sent_packets", 3: "sent_bytes", 4: "dropped_packets", 5: "dropped_bytes", 6: "acks_dropped_packets", 7: "acks_dropped_bytes",
	8: "ecn_marked_packets", 9: "ecn_marked_bytes", 10: "backlog_packets", 11: "backlog_bytes", 12: "threshold_rate", 13: "target_us",
	14: "interval_us", 15: "way_indirect_hits", 16: "way_misses", 17: "way_collisions", 18: "peak_delay_us", 19: "avg_delay_us",
	20: "base_delay_us", 21: "sparse_flows", 22: "bulk_flows", 23: "unresponsive_flows", 24: "max_skblen", 25: "flow_quantum",
}

func cakeStats(b []byte) *CakeStats {
	attrs, err := nl.ParseRouteAttr(b)
	if err != nil {
		return nil
	}
	c := &CakeStats{}
	num := func(v []byte) int64 {
		switch len(v) {
		case 8:
			return int64(binary.NativeEndian.Uint64(v))
		case 4:
			return int64(int32(binary.NativeEndian.Uint32(v)))
		}
		return 0
	}
	for _, a := range attrs {
		switch a.Attr.Type &^ unix.NLA_F_NESTED {
		case 2:
			c.CapacityEstimate = num(a.Value)
		case 3:
			c.MemoryLimit = num(a.Value)
		case 4:
			c.MemoryUsed = num(a.Value)
		case 5:
			c.AvgNetoff = num(a.Value)
		case 6:
			c.MinNetlen = num(a.Value)
		case 7:
			c.MaxNetlen = num(a.Value)
		case 8:
			c.MinAdjlen = num(a.Value)
		case 9:
			c.MaxAdjlen = num(a.Value)
		case 10:
			tins, err := nl.ParseRouteAttr(a.Value)
			if err != nil {
				continue
			}
			for _, tin := range tins {
				fields, err := nl.ParseRouteAttr(tin.Value)
				if err != nil {
					continue
				}
				m := map[string]int64{}
				for _, f := range fields {
					if n, ok := tinStats[f.Attr.Type&^unix.NLA_F_NESTED]; ok {
						v := num(f.Value)
						if len(f.Value) == 4 {
							v = int64(binary.NativeEndian.Uint32(f.Value))
						}
						m[n] = v
					}
				}
				c.Tins = append(c.Tins, m)
			}
		}
	}
	return c
}

// xstats reads the counters a few kinds report in TCA_STATS_APP.
func xstats(kind string, b []byte, class bool) map[string]int64 {
	le := binary.NativeEndian
	u := func(off int) int64 {
		if len(b) < off+4 {
			return 0
		}
		return int64(le.Uint32(b[off:]))
	}
	switch {
	case kind == "htb" && class:
		if len(b) < 20 {
			return nil
		}
		return map[string]int64{"lends": u(0), "borrows": u(4), "giants": u(8), "tokens": int64(int32(le.Uint32(b[12:]))), "ctokens": int64(int32(le.Uint32(b[16:])))}
	case kind == "fq_codel" && !class:
		if len(b) < 40 || le.Uint32(b) != 0 {
			return nil
		}
		return map[string]int64{"maxpacket": u(4), "drop_overlimit": u(8), "ecn_mark": u(12), "new_flow_count": u(16), "new_flows_len": u(20),
			"old_flows_len": u(24), "ce_mark": u(28), "memory_usage": u(32), "drop_overmemory": u(36)}
	case kind == "codel":
		if len(b) < 36 {
			return nil
		}
		return map[string]int64{"drop_overlimit": u(20), "ecn_mark": u(24), "ce_mark": u(32)}
	case kind == "fq_pie":
		if len(b) < 36 {
			return nil
		}
		return map[string]int64{"drop_overlimit": u(8), "ecn_mark": u(16), "new_flow_count": u(20), "new_flows_len": u(24), "old_flows_len": u(28), "memory_usage": u(32)}
	case kind == "pie":
		if len(b) < 32 {
			return nil
		}
		return map[string]int64{"drop_overlimit": u(20), "ecn_mark": u(28)}
	}
	return nil
}

// dump reads every qdisc or class of one device.
func dump(cmd int, ifindex int) ([][]byte, error) {
	req := nl.NewNetlinkRequest(cmd, unix.NLM_F_DUMP)
	req.AddData(&nl.TcMsg{Family: nl.FAMILY_ALL, Ifindex: int32(ifindex)})
	resType := uint16(unix.RTM_NEWQDISC)
	if cmd == unix.RTM_GETTCLASS {
		resType = unix.RTM_NEWTCLASS
	}
	return req.Execute(unix.NETLINK_ROUTE, resType)
}

type parsed struct {
	msg   *nl.TcMsg
	kind  string
	opts  []byte
	stats []byte
	off   bool
}

func parse(m []byte) (parsed, bool) {
	if len(m) < nl.SizeofTcMsg {
		return parsed{}, false
	}
	p := parsed{msg: nl.DeserializeTcMsg(m)}
	attrs, err := nl.ParseRouteAttr(m[nl.SizeofTcMsg:])
	if err != nil {
		return p, false
	}
	for _, a := range attrs {
		switch a.Attr.Type &^ unix.NLA_F_NESTED {
		case nl.TCA_KIND:
			p.kind = strings.TrimRight(string(a.Value), "\x00")
		case nl.TCA_OPTIONS:
			p.opts = a.Value
		case nl.TCA_STATS2:
			p.stats = a.Value
		case nl.TCA_HW_OFFLOAD:
			p.off = len(a.Value) > 0 && a.Value[0] != 0
		}
	}
	return p, true
}

// ReadQdiscs reads one device's qdiscs. The kernel's dump has no filter by device and answers for
// all of them, so a caller that wants several devices uses ReadAllQdiscs, once.
func ReadQdiscs(ifindex int) ([]QdiscState, error) {
	all, err := ReadAllQdiscs()
	return all[ifindex], err
}

// ReadAllQdiscs reads every device's qdiscs with one dump, grouped by interface index.
func ReadAllQdiscs() (map[int][]QdiscState, error) {
	msgs, err := dump(unix.RTM_GETQDISC, 0)
	if err != nil {
		return nil, err
	}
	out := map[int][]QdiscState{}
	for _, m := range msgs {
		p, ok := parse(m)
		if !ok {
			continue
		}
		ifindex := int(p.msg.Ifindex)
		q := QdiscState{Kind: p.kind, Handle: p.msg.Handle, Parent: p.msg.Parent, Offloaded: p.off, OptionsLength: len(p.opts)}
		var known bool
		q.Opts, known = decode(p.kind, p.opts)
		q.Unrecognised = !known
		var app []byte
		q.Stats, app = stats(p.stats)
		if p.kind == "cake" && app != nil {
			q.Cake = cakeStats(app)
		} else if app != nil {
			q.XStats = xstats(p.kind, app, false)
		}
		out[ifindex] = append(out[ifindex], q)
	}
	return out, nil
}

// ReadClasses reads one device's classes.
func ReadClasses(ifindex int) ([]ClassState, error) {
	msgs, err := dump(unix.RTM_GETTCLASS, ifindex)
	if err != nil {
		return nil, err
	}
	var out []ClassState
	for _, m := range msgs {
		p, ok := parse(m)
		if !ok || int(p.msg.Ifindex) != ifindex {
			continue
		}
		c := ClassState{Kind: p.kind, Handle: p.msg.Handle, Parent: p.msg.Parent}
		if p.kind == "htb" {
			c.Opts = decodeClass(p.opts, bytesFor)
		}
		var app []byte
		c.Stats, app = stats(p.stats)
		if app != nil {
			c.XStats = xstats(p.kind, app, true)
		}
		out = append(out, c)
	}
	return out, nil
}

func tcRequest(cmd, flags int, ifindex int, handle, parent uint32) *nl.NetlinkRequest {
	req := nl.NewNetlinkRequest(cmd, flags|unix.NLM_F_ACK)
	req.AddData(&nl.TcMsg{Family: nl.FAMILY_ALL, Ifindex: int32(ifindex), Handle: handle, Parent: parent})
	return req
}

// SetQdisc puts a qdisc on a device: replace makes or replaces it, otherwise it's changed in place.
func SetQdisc(ifindex int, handle, parent uint32, q Qdisc, replace bool) error {
	flags := 0
	if replace {
		flags = unix.NLM_F_CREATE | unix.NLM_F_REPLACE
	}
	req := tcRequest(unix.RTM_NEWQDISC, flags, ifindex, handle, parent)
	req.AddData(nl.NewRtAttr(nl.TCA_KIND, nl.ZeroTerminated(q.Kind)))
	if !replace && len(fixed[q.Kind]) > 0 {
		// A change that names an option the kernel only takes at creation is refused, even with
		// the value it already has. Plan replaces the qdisc when one of those differs.
		o := Opts{}
		for k, v := range q.Opts {
			if !slices.Contains(fixed[q.Kind], k) {
				o[k] = v
			}
		}
		q.Opts = o
	}
	opts, err := encode(q)
	if err != nil {
		return err
	}
	if opts != nil {
		req.AddData(opts)
	}
	_, err = req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// DelQdisc removes a qdisc. A root goes back to the kernel's default.
func DelQdisc(ifindex int, handle, parent uint32) error {
	_, err := tcRequest(unix.RTM_DELQDISC, 0, ifindex, handle, parent).Execute(unix.NETLINK_ROUTE, 0)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EINVAL) && handle == 0 {
		return nil
	}
	return err
}

// SetClass makes an HTB class, or changes it in place.
func SetClass(ifindex int, c Class) error {
	req := tcRequest(unix.RTM_NEWTCLASS, unix.NLM_F_CREATE, ifindex, RootHandle|uint32(c.Minor), RootHandle|uint32(c.Parent))
	req.AddData(nl.NewRtAttr(nl.TCA_KIND, nl.ZeroTerminated("htb")))
	req.AddData(encodeClass(c, ticksFor))
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// DelClass removes an HTB class.
func DelClass(ifindex int, minor, parent uint16) error {
	_, err := tcRequest(unix.RTM_DELTCLASS, 0, ifindex, RootHandle|uint32(minor), RootHandle|uint32(parent)).Execute(unix.NETLINK_ROUTE, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

// ReadFilters reads the filters this subsystem owns on a device: its matchall on clsact ingress,
// its fw filters on the root, and how many others share clsact. A list that could not be read is an
// error, not an empty list: a count of others that is 0 for want of an answer once had clsact removed
// with every filter on it.
func ReadFilters(link netlink.Link, clsact bool) (mine []FilterState, others int, err error) {
	if clsact {
		for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
			fs, lerr := netlink.FilterList(link, parent)
			err = errors.Join(err, lerr)
			for _, f := range fs {
				m, ok := f.(*netlink.MatchAll)
				if parent == netlink.HANDLE_MIN_INGRESS && ok && f.Attrs().Priority == RedirectPrio {
					st := FilterState{Kind: "matchall", Prio: RedirectPrio, Handle: f.Attrs().Handle}
					for _, a := range m.Actions {
						if mr, ok := a.(*netlink.MirredAction); ok && mr.MirredAction == netlink.TCA_EGRESS_REDIR {
							st.Redirect = mr.Ifindex
						}
					}
					mine = append(mine, st)
					continue
				}
				others++
			}
		}
	}
	fs, lerr := netlink.FilterList(link, RootHandle)
	err = errors.Join(err, lerr)
	for _, f := range fs {
		if fw, ok := f.(*netlink.FwFilter); ok && f.Attrs().Priority == FwPrio {
			mine = append(mine, FilterState{Kind: "fw", Prio: FwPrio, Handle: fw.Handle, Mask: fw.Mask, ClassID: fw.ClassId})
		}
	}
	return mine, others, err
}

// SetRedirect sends everything arriving on a device to an IFB: clsact, then a matchall with mirred.
func SetRedirect(link netlink.Link, ifbIndex int, clsact bool) error {
	idx := link.Attrs().Index
	if !clsact {
		q := &netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: idx, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT}}
		if err := netlink.QdiscAdd(q); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("clsact: %w", err)
		}
	}
	f := &netlink.MatchAll{FilterAttrs: netlink.FilterAttrs{LinkIndex: idx, Parent: netlink.HANDLE_MIN_INGRESS, Priority: RedirectPrio,
		Protocol: unix.ETH_P_ALL, Handle: 1}, Actions: []netlink.Action{netlink.NewMirredAction(ifbIndex)}}
	if err := netlink.FilterReplace(f); err != nil {
		return fmt.Errorf("the redirect to the IFB: %w", err)
	}
	return nil
}

// readFilters is ReadFilters; tests replace it.
var readFilters = ReadFilters

// DelRedirect removes the redirect, and clsact if nothing else uses it.
func DelRedirect(link netlink.Link) error {
	idx := link.Attrs().Index
	f := &netlink.MatchAll{FilterAttrs: netlink.FilterAttrs{LinkIndex: idx, Parent: netlink.HANDLE_MIN_INGRESS, Priority: RedirectPrio,
		Protocol: unix.ETH_P_ALL, Handle: 1}}
	if err := netlink.FilterDel(f); err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.EINVAL) {
		return err
	}
	return dropClsactIfAlone(link)
}

// dropClsactIfAlone removes clsact when no filter of another owner is on it. When the filters could not
// be listed it is kept, and the error returned: removing it removes every filter on it.
func dropClsactIfAlone(link netlink.Link) error {
	idx := link.Attrs().Index
	_, others, err := readFilters(link, true)
	if err != nil {
		return fmt.Errorf("the filters on clsact could not be read, so it is kept: %w", err)
	}
	if others == 0 {
		q := &netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: idx, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT}}
		if err := netlink.QdiscDel(q); err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.EINVAL) {
			return err
		}
	}
	return nil
}

// SetFw classifies a mark into a class.
func SetFw(link netlink.Link, mark, mask uint32, minor uint16) error {
	f := &netlink.FwFilter{FilterAttrs: netlink.FilterAttrs{LinkIndex: link.Attrs().Index, Parent: RootHandle, Priority: FwPrio,
		Protocol: unix.ETH_P_ALL, Handle: mark}, Mask: mask, ClassId: RootHandle | uint32(minor)}
	return netlink.FilterReplace(f)
}

// DelFw removes one mark's filter.
func DelFw(link netlink.Link, mark uint32) error {
	f := &netlink.FwFilter{FilterAttrs: netlink.FilterAttrs{LinkIndex: link.Attrs().Index, Parent: RootHandle, Priority: FwPrio,
		Protocol: unix.ETH_P_ALL, Handle: mark}}
	err := netlink.FilterDel(f)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

// readBQL reads each transmit queue's byte queue limits.
func readBQL(name string, n int) []BQL {
	var out []BQL
	for i := 0; i < n; i++ {
		dir := filepath.Join("/sys/class/net", name, "queues", "tx-"+strconv.Itoa(i), "byte_queue_limits")
		r := func(f string) int64 {
			b, err := os.ReadFile(filepath.Join(dir, f))
			if err != nil {
				return -1
			}
			v, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
			return v
		}
		out = append(out, BQL{LimitMax: r("limit_max"), LimitMin: r("limit_min"), HoldTime: r("hold_time"), Limit: r("limit"), Inflight: r("inflight")})
	}
	return out
}

// WriteBQL writes one setting to every transmit queue that doesn't have it already. A device with
// no byte queue limits, such as a veth, has nothing to write when the value is the kernel's
// default, def, and fails for any other.
func WriteBQL(name string, n int, file string, v, def int64) error {
	for i := 0; i < n; i++ {
		p := filepath.Join("/sys/class/net", name, "queues", "tx-"+strconv.Itoa(i), "byte_queue_limits", file)
		b, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) && v == def {
			continue
		}
		if err == nil && strings.TrimSpace(string(b)) == strconv.FormatInt(v, 10) {
			continue
		}
		if err := os.WriteFile(p, []byte(strconv.FormatInt(v, 10)), 0); err != nil {
			return err
		}
	}
	return nil
}

func countQueues(name, prefix string) int {
	es, err := os.ReadDir(filepath.Join("/sys/class/net", name, "queues"))
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range es {
		if strings.HasPrefix(e.Name(), prefix) {
			n++
		}
	}
	return n
}

// ReadDevices reads every device's queueing state in this network namespace.
func ReadDevices() (map[string]*DevState, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	out := map[string]*DevState{}
	qdiscs, err := ReadAllQdiscs()
	if err != nil {
		return nil, fmt.Errorf("qdiscs: %w", err)
	}
	for _, l := range links {
		a := l.Attrs()
		d := &DevState{Name: a.Name, Index: a.Index, Alias: a.Alias, TxQLen: uint32(a.TxQLen), Up: a.Flags&unix.IFF_UP != 0,
			TxQueues: a.NumTxQueues, RxQueues: a.NumRxQueues}
		if d.TxQueues == 0 {
			d.TxQueues = countQueues(a.Name, "tx-")
		}
		if d.RxQueues == 0 {
			d.RxQueues = countQueues(a.Name, "rx-")
		}
		if l.Type() != "device" {
			d.Kind = l.Type()
		}
		d.Qdiscs = qdiscs[a.Index]
		for _, q := range d.Qdiscs {
			if q.Kind == "clsact" {
				d.Clsact = true
			}
		}
		var cerr error
		if d.Ours() && d.Root().Kind == "htb" {
			d.Classes, cerr = ReadClasses(a.Index)
		}
		var ferr error
		d.Filters, d.Others, ferr = ReadFilters(l, d.Clsact)
		if cerr != nil {
			d.ReadErr = "the classes: " + cerr.Error()
		}
		if ferr != nil {
			d.ReadErr = strings.TrimPrefix(d.ReadErr+"; the filters: "+ferr.Error(), "; ")
		}
		d.BQL = readBQL(a.Name, d.TxQueues)
		out[a.Name] = d
	}
	return out, nil
}

// MakeIFB makes an IFB, up, with an alias that says it's ours and whose it is.
func MakeIFB(name, alias string) (int, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		if err := netlink.LinkAdd(&netlink.Ifb{LinkAttrs: netlink.LinkAttrs{Name: name, TxQLen: 1000}}); err != nil && !errors.Is(err, unix.EEXIST) {
			return 0, fmt.Errorf("making %s: %w", name, err)
		}
		if l, err = netlink.LinkByName(name); err != nil {
			return 0, err
		}
	}
	// A device of that name that isn't an IFB, or is an IFB with an alias that isn't ours, is someone
	// else's: it is not shaped, renamed or later deleted. No alias is ours, as an IFB made here has none
	// for a moment, between its making and its alias.
	if l.Type() != "ifb" {
		return 0, fmt.Errorf("%s exists and is a %s device, not an IFB, so it isn't taken over", name, l.Type())
	}
	if a := l.Attrs().Alias; a != "" && !strings.HasPrefix(a, IFBAlias) {
		return 0, fmt.Errorf("%s exists and is an IFB with the alias %q, not ours, so it isn't taken over", name, a)
	}
	if l.Attrs().Alias != alias {
		if err := netlink.LinkSetAlias(l, alias); err != nil {
			return 0, err
		}
	}
	if l.Attrs().Flags&unix.IFF_UP == 0 {
		if err := netlink.LinkSetUp(l); err != nil {
			return 0, err
		}
	}
	return l.Attrs().Index, nil
}

// DelLink removes an IFB of ours, and nothing else: a device of that name which is not an IFB with
// our alias is someone else's now. A device that is already gone is not an error.
func DelLink(name string) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		var gone netlink.LinkNotFoundError
		if errors.As(err, &gone) {
			return nil
		}
		return err
	}
	if l.Type() != "ifb" || !strings.HasPrefix(l.Attrs().Alias, IFBAlias) {
		return fmt.Errorf("%s is not ours (%s, alias %q), so it isn't deleted", name, l.Type(), l.Attrs().Alias)
	}
	return netlink.LinkDel(l)
}

// SetTxQLen writes IFLA_TXQLEN.
func SetTxQLen(name string, n uint32) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	return netlink.LinkSetTxQLen(l, int(n))
}

// LinkByName finds a device.
func LinkByName(name string) (netlink.Link, error) { return netlink.LinkByName(name) }

const defaultQdiscFile = "/proc/sys/net/core/default_qdisc"

// ReadDefaultQdisc reads net.core.default_qdisc. Only the first network namespace has it.
func ReadDefaultQdisc() (string, bool) {
	b, err := os.ReadFile(defaultQdiscFile)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// WriteDefaultQdisc writes it.
func WriteDefaultQdisc(kind string) error {
	return os.WriteFile(defaultQdiscFile, []byte(kind), 0)
}

// ReadDevice reads one device, or nil when it isn't there.
func ReadDevice(name string) *DevState {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return nil
	}
	a := l.Attrs()
	d := &DevState{Name: a.Name, Index: a.Index, Alias: a.Alias, TxQLen: uint32(a.TxQLen), Up: a.Flags&unix.IFF_UP != 0,
		TxQueues: a.NumTxQueues, RxQueues: a.NumRxQueues}
	if d.TxQueues == 0 {
		d.TxQueues = countQueues(a.Name, "tx-")
	}
	if d.RxQueues == 0 {
		d.RxQueues = countQueues(a.Name, "rx-")
	}
	var errs []string
	var qerr, cerr, ferr error
	d.Qdiscs, qerr = ReadQdiscs(a.Index)
	for _, q := range d.Qdiscs {
		if q.Kind == "clsact" {
			d.Clsact = true
		}
	}
	d.Classes, cerr = ReadClasses(a.Index)
	d.Filters, d.Others, ferr = ReadFilters(l, d.Clsact)
	for what, e := range map[string]error{"the qdiscs": qerr, "the classes": cerr, "the filters": ferr} {
		if e != nil {
			errs = append(errs, what+": "+e.Error())
		}
	}
	sort.Strings(errs)
	d.ReadErr = strings.Join(errs, "; ")
	d.BQL = readBQL(a.Name, d.TxQueues)
	return d
}
