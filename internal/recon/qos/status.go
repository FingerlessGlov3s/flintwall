package qos

import (
	"context"
	"fmt"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	q "flintwall.org/flintwall/internal/schema/qos"
)

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string {
	return []string{q.ShaperPath, q.HTBPath, q.InterfacePath, q.SettingsPath}
}

// treeOf finds the tree that carries a row out, in what the running config wants.
func (s *Subsystem) treeOf(e *schema.Effective, id string) (*Tree, Desired) {
	s.mu.Lock()
	in := s.in
	s.mu.Unlock()
	d := s.desiredFor(e, in)
	for _, t := range d.Trees {
		for _, r := range t.Rows {
			if r == id {
				return t, d
			}
		}
	}
	return nil, d
}

func (s *Subsystem) state(row schema.EffRow, t *Tree, dev *DevState, wantKind string) string {
	switch {
	case !row.Enabled():
		return "disabled"
	case t == nil:
		return "error: not carried out, see the commit's problems"
	}
	s.mu.Lock()
	err := s.errs[t.Dev]
	s.mu.Unlock()
	switch {
	case err != "":
		return "error: " + err
	case s.device(t.Iface) == nil:
		return "waiting"
	}
	if p := deviceProblem(dev, wantKind); p != "" {
		return p
	}
	return "active"
}

// deviceProblem says what is wrong with a device's read, or "" when the qdisc is there. A dump that
// failed is said as that, not as a qdisc that isn't there.
func deviceProblem(dev *DevState, wantKind string) string {
	switch {
	case dev != nil && dev.ReadErr != "":
		return "error: the device's queueing state could not be read: " + dev.ReadErr
	case dev == nil || !dev.Ours() || (wantKind != "" && dev.Root().Kind != wantKind):
		return "error: the qdisc isn't there yet"
	}
	return ""
}

// Status implements recon.StatusSource. It's read from the kernel each time.
func (s *Subsystem) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	e := row.Effective()
	switch row.Path() {
	case q.SettingsPath:
		v, ok := ReadDefaultQdisc()
		if !ok {
			v = "none: only the first network namespace has net.core.default_qdisc"
		}
		return map[string]any{"kernel-default-qdisc": v}, nil
	case q.ShaperPath:
		return s.shaperStatus(row, e), nil
	case q.InterfacePath:
		return s.interfaceStatus(row, e), nil
	case q.HTBPath:
		return s.htbStatus(row, e), nil
	}
	return map[string]any{}, nil
}

func (s *Subsystem) shaperStatus(row schema.EffRow, e *schema.Effective) map[string]any {
	t, _ := s.treeOf(e, row.ID)
	out := map[string]any{"attached-to": "", "ifb": "", "offload-state": "not-offloaded"}
	var dev *DevState
	if t != nil {
		dev = s.device(t.Dev)
		out["attached-to"] = t.Dev
		if t.IFB {
			out["ifb"] = t.Dev
		}
	}
	out["state"] = s.state(row, t, dev, "cake")
	s.mu.Lock()
	out["reattach-count"] = s.reattach[row.ID]
	out["last-reattach"] = ""
	if l, ok := s.last[row.ID]; ok {
		out["last-reattach"] = l.Format(time.RFC3339)
	}
	s.mu.Unlock()
	if bypass(e.Config, row.Get("interface").Str()) {
		out["offload-state"] = "offload-bypass"
	}
	var root *QdiscState
	if dev != nil && dev.Ours() {
		root = dev.Root()
	}
	// Counters and sizes of a qdisc that was not read are left out, never 0 beside an error state.
	fillCounters(out, root)
	emptyTins(out)
	out["drop-rate"] = ""
	if root == nil || root.Cake == nil {
		return out
	}
	c := root.Cake
	out["memory-used"], out["memory-limit"], out["capacity-estimate"] = c.MemoryUsed, c.MemoryLimit, c.CapacityEstimate*8
	out["min-network-size"], out["max-network-size"] = c.MinNetlen, c.MaxNetlen
	out["min-adjusted-size"], out["max-adjusted-size"], out["average-network-offset"] = c.MinAdjlen, c.MaxAdjlen, c.AvgNetoff
	fillTins(out, root)
	// The drop rate since this status was last read.
	s.mu.Lock()
	prev := s.drops[row.ID]
	now := [2]uint64{uint64(root.Stats.Drops), root.Stats.Packets}
	s.drops[row.ID] = now
	s.mu.Unlock()
	if dp, sp := now[0]-prev[0], now[1]-prev[1]; now[0] >= prev[0] && now[1] > prev[1] {
		out["drop-rate"] = fmt.Sprintf("%.3f%%", 100*float64(dp)/float64(dp+sp))
	}
	return out
}

// tinFields are a CAKE qdisc's per-tin status fields, each a list in tin order.
var tinFields = []string{"tin", "tin-threshold", "tin-target", "tin-interval", "tin-peak-delay", "tin-average-delay", "tin-sparse-delay",
	"tin-backlog-bytes", "tin-backlog-packets", "tin-packets", "tin-bytes", "tin-drops", "tin-marks", "tin-ack-drops", "tin-sparse-flows",
	"tin-bulk-flows", "tin-unresponsive-flows", "tin-way-indirect", "tin-way-miss", "tin-way-collision", "tin-max-length", "tin-quantum"}

// tinSource is the kernel's name for each of them.
var tinSource = map[string]string{"tin-threshold": "threshold_rate", "tin-target": "target_us", "tin-interval": "interval_us",
	"tin-peak-delay": "peak_delay_us", "tin-average-delay": "avg_delay_us", "tin-sparse-delay": "base_delay_us",
	"tin-backlog-bytes": "backlog_bytes", "tin-backlog-packets": "backlog_packets", "tin-packets": "sent_packets", "tin-bytes": "sent_bytes",
	"tin-drops": "dropped_packets", "tin-marks": "ecn_marked_packets", "tin-ack-drops": "acks_dropped_packets", "tin-sparse-flows": "sparse_flows",
	"tin-bulk-flows": "bulk_flows", "tin-unresponsive-flows": "unresponsive_flows", "tin-way-indirect": "way_indirect_hits",
	"tin-way-miss": "way_misses", "tin-way-collision": "way_collisions", "tin-max-length": "max_skblen", "tin-quantum": "flow_quantum"}

func emptyTins(out map[string]any) {
	for _, f := range tinFields {
		out[f] = []any{}
	}
}

// fillTins writes a CAKE qdisc's tins into a status: the root of a shaper, or the leaf under an HTB
// class. A qdisc that isn't CAKE leaves the lists empty.
func fillTins(out map[string]any, qd *QdiscState) {
	emptyTins(out)
	if qd == nil || qd.Cake == nil {
		return
	}
	c := qd.Cake
	names := TinNames[qd.Opts["diffserv"]]
	lists := map[string][]any{}
	missing := map[string]bool{}
	for i, tin := range c.Tins {
		name := fmt.Sprintf("tin %d", i)
		if i < len(names) {
			name = names[i]
		}
		lists["tin"] = append(lists["tin"], name)
		for f, k := range tinSource {
			v, ok := tin[k]
			switch {
			case !ok:
				// A figure the kernel does not report for a tin (the packets waiting, on 6.18) is not a null in
				// the list: the whole list stays empty, as its help says (A-3594).
				missing[f] = true
			case f == "tin-threshold":
				lists[f] = append(lists[f], v*8)
			default:
				lists[f] = append(lists[f], v)
			}
		}
	}
	for f, l := range lists {
		if !missing[f] {
			out[f] = l
		}
	}
}

// bypass says the firewall's flowtable holds a device beneath a shaped interface, which its own
// rule (E-FW-13) refuses at commit, so this is only ever seen if something else put it there.
func bypass(c *schema.Config, ifn string) bool {
	low := q.ShapedUppers(c)[ifn]
	if len(low) == 0 {
		return false
	}
	s, ok := c.Row("/firewall/settings", schema.SingletonID)
	if !ok {
		return false
	}
	for _, it := range s.Get("flow-offload-devices").Items() {
		for _, l := range low {
			if it.Str() == l {
				return true
			}
		}
	}
	return false
}

func fillCounters(out map[string]any, root *QdiscState) {
	if root == nil {
		return
	}
	st := root.Stats
	out["sent-bytes"], out["sent-packets"], out["dropped"] = st.Bytes, st.Packets, st.Drops
	out["overlimits"], out["requeues"] = st.Overlimits, st.Requeues
	out["backlog-bytes"], out["backlog-packets"] = st.Backlog, st.Qlen
}

func (s *Subsystem) interfaceStatus(row schema.EffRow, e *schema.Effective) map[string]any {
	ifn := row.Get("interface").Str()
	dev := s.device(ifn)
	out := map[string]any{"applied": []any{}, "hardware-queues": "", "queues": []any{}, "bql-limit": []any{}, "bql-inflight": []any{}}
	var root *QdiscState
	if dev != nil {
		out["hardware-queues"] = fmt.Sprintf("%d transmit, %d receive", dev.TxQueues, dev.RxQueues)
		var applied, queues, lim, inf []any
		for _, x := range dev.Qdiscs {
			if x.Kind == "clsact" {
				continue
			}
			applied = append(applied, fmt.Sprintf("%s %s parent %s", x.Kind, HandleString(x.Handle), HandleString(x.Parent)))
			if x.Parent != handleRoot && x.Parent>>16 == RootMajor && dev.Ours() && dev.Root().Kind == "mq" {
				queues = append(queues, map[string]any{"queue": x.Parent & 0xffff, "kind": x.Kind, "sent-bytes": x.Stats.Bytes,
					"sent-packets": x.Stats.Packets, "dropped": x.Stats.Drops, "backlog": x.Stats.Backlog})
			}
		}
		for _, b := range dev.BQL {
			lim, inf = append(lim, b.Limit), append(inf, b.Inflight)
		}
		out["applied"], out["queues"], out["bql-limit"], out["bql-inflight"] = nz(applied), nz(queues), nz(lim), nz(inf)
		if dev.Ours() {
			root = dev.Root()
		}
	}
	fillCounters(out, root)
	out["backlog"] = out["backlog-bytes"]
	delete(out, "backlog-bytes")
	delete(out, "backlog-packets")
	if root != nil {
		// Under mq, the children's own counters add up.
		x := map[string]int64{}
		add := func(m map[string]int64) {
			for k, v := range m {
				x[k] += v
			}
		}
		add(root.XStats)
		if root.Kind == "mq" {
			for _, c := range dev.Qdiscs {
				if c.Parent>>16 == RootMajor && c.Parent != handleRoot {
					add(c.XStats)
				}
			}
		}
		out["ecn-marks"], out["new-flows"], out["drop-overlimit"] = x["ecn_mark"], x["new_flow_count"], x["drop_overlimit"]
	}
	return out
}

func nz(l []any) []any {
	if l == nil {
		return []any{}
	}
	return l
}

func (s *Subsystem) htbStatus(row schema.EffRow, e *schema.Effective) map[string]any {
	t, _ := s.treeOf(e, row.ID)
	out := map[string]any{"handle": ""}
	var dev *DevState
	if t != nil {
		dev = s.device(t.Dev)
	}
	emptyTins(out)
	out["state"] = s.state(row, t, dev, "htb")
	fillCounters(out, nil)
	if row.Get("kind").Str() == "root" {
		out["handle"] = HandleString(RootHandle)
		if dev != nil && dev.Ours() {
			fillCounters(out, dev.Root())
			out["rate-now"], out["packet-rate-now"] = dev.Root().Stats.RateBps*8, dev.Root().Stats.RatePps
		}
		return out
	}
	minor, ok := e.ID(schema.PoolHTBClass, row.ID)
	if !ok {
		return out
	}
	h := RootHandle | minor
	out["handle"] = HandleString(h)
	if dev == nil {
		return out
	}
	if c := dev.Class(h); c != nil {
		r := &QdiscState{Stats: c.Stats}
		fillCounters(out, r)
		out["rate-now"], out["packet-rate-now"] = c.Stats.RateBps*8, c.Stats.RatePps
		out["lended"], out["borrowed"], out["giants"] = c.XStats["lends"], c.XStats["borrows"], c.XStats["giants"]
		out["tokens"], out["ctokens"] = c.XStats["tokens"], c.XStats["ctokens"]
	}
	// A CAKE leaf's tins, read from its own qdisc as a shaper's are (A-865).
	if lf := dev.Child(h); lf != nil && lf.Cake != nil {
		fillTins(out, lf)
	}
	if lf := dev.Child(h); lf != nil && lf.XStats != nil {
		out["fq-codel-new-flows"], out["fq-codel-old-flows"] = lf.XStats["new_flow_count"], lf.XStats["old_flows_len"]
		out["fq-codel-drop-overlimit"], out["fq-codel-ecn-mark"] = lf.XStats["drop_overlimit"], lf.XStats["ecn_mark"]
	}
	return out
}

// Commands writes a tree as the tc commands that would make it, for compile.
func Commands(t *Tree, redirect string, queues int) []string {
	var out []string
	if t.IFB {
		out = append(out, "ip link add "+t.Dev+" type ifb", "ip link set "+t.Dev+" up")
	}
	root, child := t.effective(queues)
	out = append(out, fmt.Sprintf("tc qdisc replace dev %s root handle f1: %s", t.Dev, tcWords(root)))
	if child != nil {
		for i := 0; i < queues; i++ {
			out = append(out, fmt.Sprintf("tc qdisc replace dev %s parent f1:%x %s", t.Dev, i+1, tcWords(*child)))
		}
	}
	for _, c := range parentsFirst(t.Classes) {
		ll := map[uint8]string{1: "ethernet", 2: "atm"}[c.Linklayer]
		line := fmt.Sprintf("tc class replace dev %s parent f1:%x classid f1:%x htb rate %dbit ceil %dbit burst %db cburst %db prio %d overhead %d mpu %d linklayer %s",
			t.Dev, c.Parent, c.Minor, c.Rate*8, c.Ceil*8, c.Burst, c.CBurst, c.Prio, c.Overhead, c.MPU, ll)
		if c.Quantum > 0 {
			line += fmt.Sprintf(" quantum %d", c.Quantum)
		}
		out = append(out, line)
		if c.Leaf != nil {
			out = append(out, fmt.Sprintf("tc qdisc replace dev %s parent f1:%x handle %x: %s", t.Dev, c.Minor, leafBase+uint32(c.Minor), tcWords(*c.Leaf)))
		}
		for _, m := range c.Marks {
			out = append(out, fmt.Sprintf("tc filter replace dev %s parent f1: pref %d protocol all handle %#x/%#x fw classid f1:%x", t.Dev, FwPrio, m, PacketMask, c.Minor))
		}
	}
	if redirect != "" {
		out = append(out, "tc qdisc add dev "+redirect+" clsact",
			fmt.Sprintf("tc filter replace dev %s ingress pref %d protocol all matchall action mirred egress redirect dev %s", redirect, RedirectPrio, t.Dev))
	}
	return out
}

// tcWords writes a qdisc's options as tc's words, as near as tc has them.
func tcWords(qd Qdisc) string {
	o := qd.Opts
	w := []string{qd.Kind}
	if qd.Kind == "cake" && len(o) > 0 {
		if o["base_rate"] == 0 {
			w = append(w, "unlimited")
		} else {
			w = append(w, fmt.Sprintf("bandwidth %dbit", o["base_rate"]*8))
		}
		w = append(w, fmt.Sprintf("rtt %dus", o["rtt"]))
		for name, n := range diffserv {
			if n == o["diffserv"] {
				w = append(w, name)
			}
		}
		for name, n := range flowModes {
			if n == o["flow_mode"] {
				w = append(w, name)
			}
		}
		w = append(w, pick(o["nat"], "nat", "nonat"), pick(o["wash"], "wash", "nowash"), pick(o["split_gso"], "split-gso", "no-split-gso"),
			pick(o["ingress"], "ingress", "egress"), map[int64]string{0: "no-ack-filter", 1: "ack-filter", 2: "ack-filter-aggressive"}[o["ack_filter"]])
		if o["raw"] == 1 {
			w = append(w, "raw")
		} else {
			w = append(w, fmt.Sprintf("overhead %d", o["overhead"]))
		}
		w = append(w, map[int64]string{0: "noatm", 1: "atm", 2: "ptm"}[o["atm"]], fmt.Sprintf("mpu %d", o["mpu"]))
		if o["autorate"] == 1 {
			w = append(w, "autorate-ingress")
		}
		if o["memory"] > 0 {
			w = append(w, fmt.Sprintf("memlimit %d", o["memory"]))
		}
		w = append(w, fmt.Sprintf("fwmark %#x", o["fwmark"]))
		w = append(w, fmt.Sprintf("(netlink TCA_CAKE_TARGET %dus)", o["target"]))
		return strings.Join(w, " ")
	}
	if qd.Kind == "htb" {
		w = append(w, fmt.Sprintf("r2q %d default %x", o["r2q"], o["default"]))
		if v, ok := o["direct_qlen"]; ok {
			w = append(w, fmt.Sprintf("direct_qlen %d", v))
		}
		if o["offload"] == 1 {
			w = append(w, "offload")
		}
		return strings.Join(w, " ")
	}
	for _, k := range sortedNames(o) {
		w = append(w, fmt.Sprintf("%s %d", k, o[k]))
	}
	return strings.Join(w, " ")
}

func pick(v int64, yes, no string) string {
	if v != 0 {
		return yes
	}
	return no
}
