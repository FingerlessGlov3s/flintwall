package bird

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/bird/conf"
	"flintwall.org/flintwall/internal/bird/ctl"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/routing"
)

// newRouterID is a random 32-bit value that isn't 0 or all ones, written as a dotted quad.
func newRouterID() string {
	var b [4]byte
	for {
		rand.Read(b[:])
		n := binary.BigEndian.Uint32(b[:])
		if n != 0 && n != 0xffffffff {
			return fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3])
		}
	}
}

// parse runs bird -p on a file.
func (s *Subsystem) parse(ctx context.Context, path string) error {
	out, err := exec.CommandContext(ctx, s.o.Bird, "-p", "-c", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Run watches BIRD between commits: a BIRD that died is restarted at once, by asking for a
// reconcile, and after a restart its sessions get graceful-restart-wait to come back before its
// routes leave the kernel (A-360). It also enables peers a limit stopped once limit-restart-after
// has passed (A-356), and records each session's established periods.
func (s *Subsystem) Run(ctx context.Context, trigger func(cause string)) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.Tick(ctx, trigger)
	}
}

// Tick is one round of Run.
func (s *Subsystem) Tick(ctx context.Context, trigger func(cause string)) {
	s.mu.Lock()
	wanted, crashAt, grWait := s.wanted, s.crashAt, s.grWait
	wasUp, wasKnown := s.wasUp, s.wasKnown
	s.mu.Unlock()
	if !wanted {
		return
	}
	if s.o.Proc.PID() == 0 {
		if _, err := os.Stat(s.stopPath()); err != nil && trigger != nil {
			trigger("BIRD exited")
		}
		return
	}
	s.watchAutoSource(s.o.Now(), trigger)
	rep, err := s.o.Ctl.Do(ctx, "show protocols all")
	if err != nil {
		return
	}
	ps := ctl.ParseProtocols(rep)
	now := s.o.Now()
	if !crashAt.IsZero() && now.Sub(crashAt) >= grWait {
		var down []string
		for _, p := range ps {
			// A session that wasn't Established before the crash, such as a peer that is switched off
			// or a backup, is never going to be back, and its absence says nothing about the routes of
			// the ones that are. With no record of the states before, any session not up counts.
			if p.Proto == "BGP" && p.State != "up" && !strings.Contains(p.Info, "disabled") && p.State != "down" && (wasUp[p.Name] || !wasKnown) {
				down = append(down, p.Name)
			}
		}
		s.mu.Lock()
		s.crashAt = time.Time{}
		s.mu.Unlock()
		if len(down) > 0 && s.o.Flush != nil {
			n, err := s.o.Flush()
			s.mu.Lock()
			s.flushed = fmt.Sprintf("after BIRD restarted, %s weren't back within graceful-restart-wait, and its %d routes were removed (error: %v)", strings.Join(down, ", "), n, err)
			s.mu.Unlock()
		}
	}
	s.limitsAndHistory(ctx, ps, now)
}

var limitHit = []string{"Route limit exceeded", "limit exceeded", "Maximum number of prefixes reached"}

func (s *Subsystem) limitsAndHistory(ctx context.Context, ps []ctl.Protocol, now time.Time) {
	defer s.hist.flush()
	s.mu.Lock()
	e := s.lastE
	s.mu.Unlock()
	for _, p := range ps {
		if p.Proto != "BGP" {
			continue
		}
		state := p.State + " " + p.Info
		s.mu.Lock()
		prev, seen := s.last[p.Name]
		s.last[p.Name] = state
		s.mu.Unlock()
		established := p.State == "up" && strings.HasPrefix(p.Info, "Established")
		wasUp := strings.HasPrefix(prev, "up Established")
		if seen && established != wasUp {
			reason := p.Info
			if p.Detail != nil {
				if le := p.Detail.Get("Last error"); le != ctl.Unknown {
					reason = le
				}
			}
			s.hist.record(p.Name, established, reason, now)
		}
		hit := false
		for _, h := range limitHit {
			if strings.Contains(p.Info, h) || p.Detail != nil && strings.Contains(p.Detail.Get("Last error"), h) {
				hit = true
			}
		}
		// A Cease the neighbour sent because its limit on what this box sent was hit is the
		// neighbour's limit, shown in the session's last-notification-received. It isn't this box's: it
		// has no receive limit to clear, and an enable would do nothing.
		if hit && p.Detail != nil && ctl.ErrorClass(p.Detail.Get("Last error")) == "Received:" && !strings.Contains(p.Info, "limit exceeded") {
			hit = false
		}
		if !hit || p.State == "up" {
			s.mu.Lock()
			delete(s.limits, p.Name)
			s.mu.Unlock()
			continue
		}
		s.mu.Lock()
		at, ok := s.limits[p.Name]
		if !ok {
			s.limits[p.Name] = now
			at = now
		}
		s.mu.Unlock()
		if e == nil {
			continue
		}
		after := s.restartAfter(e, p.Name)
		if after > 0 && now.Sub(at) >= after {
			if _, err := s.o.Ctl.Do(ctx, fmt.Sprintf("enable %q", p.Name)); err == nil {
				s.mu.Lock()
				delete(s.limits, p.Name)
				s.mu.Unlock()
			}
		}
	}
}

// restartAfter is a peer's limit-restart-after, by its BIRD name.
func (s *Subsystem) restartAfter(e *schema.Effective, name string) time.Duration {
	for _, r := range e.Rows(routing.BGPPeerPath) {
		if strings.EqualFold("bgp_"+r.ID, name) {
			row, _ := e.Config.Row(routing.BGPPeerPath, r.ID)
			v, _ := routing.PeerValue(e.Registry, e.Config, row, "limit-restart-after")
			d, _ := schema.ParseDuration(v.Str())
			return d
		}
	}
	return 0
}

// limitWarnings is bgp-limit-warning for each channel of an established peer whose route count has
// reached the peer's limit-warning percent of an import, receive or export limit (BGP-LIMITWARN-1).
// The count is the one BIRD's limit compares: imported for an import limit, imported plus filtered
// for a receive limit (imported alone when filtered routes aren't kept, which can only under-report),
// exported for an export limit. A limit with no number is skipped.
func (s *Subsystem) limitWarnings(e *schema.Effective, rows map[string]schema.EffRow, p ctl.Protocol, name string) []recon.Alert {
	pct := 0
	if r, ok := rows[strings.ToLower(p.Name)]; ok {
		row, _ := e.Config.Row(routing.BGPPeerPath, r.ID)
		v, _ := routing.PeerValue(e.Registry, e.Config, row, "limit-warning")
		pct = int(v.Int())
	}
	if pct <= 0 {
		return nil
	}
	num := func(v string) (int64, bool) {
		n, err := strconv.ParseInt(v, 10, 64)
		return n, err == nil
	}
	var lines []string
	for _, c := range p.Channels() {
		imported, okI := num(c.Imported)
		filtered, _ := num(c.Filtered)
		exported, okE := num(c.Exported)
		counts := map[string]struct {
			n  int64
			ok bool
		}{"Import limit": {imported, okI}, "Receive limit": {imported + filtered, okI}, "Export limit": {exported, okE}}
		for _, l := range []string{"Import limit", "Receive limit", "Export limit"} {
			v, ok := c.Limits[l]
			if !ok || !counts[l].ok {
				continue
			}
			f, _, _ := strings.Cut(v, ",")
			max, err := strconv.ParseInt(strings.TrimSpace(f), 10, 64)
			if err != nil || max <= 0 {
				continue
			}
			if n := counts[l].n; n*100 >= max*int64(pct) {
				lines = append(lines, fmt.Sprintf("peer %s, %s %s: %d routes of %d, at or over %d%%", name, c.Name, strings.ToLower(l), n, max, pct))
			}
		}
	}
	if len(lines) == 0 {
		return nil
	}
	// One alarm for the peer, with every channel's line in it.
	return []recon.Alert{{Kind: "bgp-limit-warning:" + name, Detail: strings.Join(lines, "; ")}}
}

// birdHeld are the kinds of alarm read from the routing daemon's answers, which stay as they are while it
// is not running or does not answer.
var birdHeld = []string{"bgp-session-down:", "bgp-limit-warning:", "bgp-tx-queue:", "bird-automatic-shutdown:", "ospf-stuck:", "ospf-lsa-count:"}

// txQueueWarning is bgp-tx-queue for an established peer whose data waiting to be sent has reached the peer's
// tx-size-warning (TXSIZE-1). BIRD 3.x takes the setting and raises nothing itself. What waits is BIRD's "TX pending"
// (the packet it holds back, never more than one packet: the lab showed 2.6 KB with 270,000 routes queued behind a
// neighbour that stopped reading) and the kernel's send queue of the session's connection, where a stalled neighbour's
// data piles up, so a stalled neighbour is seen up to the box's TCP send buffer (tcp_wmem, 4 MiB by default).
func (s *Subsystem) txQueueWarning(e *schema.Effective, rows map[string]schema.EffRow, queue func(netip.Addr) int64, p ctl.Protocol, name string) []recon.Alert {
	if p.Detail == nil {
		return nil
	}
	r, ok := rows[strings.ToLower(p.Name)]
	if !ok {
		return nil
	}
	row, _ := e.Config.Row(routing.BGPPeerPath, r.ID)
	v, _ := routing.PeerValue(e.Registry, e.Config, row, "tx-size-warning")
	limit := v.Int()
	if limit <= 0 {
		return nil
	}
	var pending int64
	if f := strings.Fields(p.Detail.Get("TX pending")); len(f) > 0 {
		pending, _ = strconv.ParseInt(f[0], 10, 64)
	}
	if nb, err := netip.ParseAddr(strings.TrimSpace(strings.SplitN(p.Detail.Get("Neighbor address"), "%", 2)[0])); err == nil {
		pending += queue(nb.Unmap())
	}
	if pending > 0 && pending >= limit {
		return []recon.Alert{{Kind: "bgp-tx-queue:" + name, Detail: fmt.Sprintf("peer %s: %d bytes are waiting to be sent, at or over the warning at %d", name, pending, limit)}}
	}
	return nil
}

// Alerts implements recon.Alerter.
func (s *Subsystem) Alerts(ctx context.Context, desired recon.State) []recon.Alert {
	d, ok := desired.(State)
	if !ok || !d.Model.Needed {
		return nil
	}
	var out []recon.Alert
	s.mu.Lock()
	if s.flushed != "" {
		out = append(out, recon.Alert{Kind: "bird-routes-removed", Detail: s.flushed})
	}
	// One alert for every list: the engine keeps one alarm for a kind, so one for each list would show only one.
	if len(s.skipped) > 0 {
		out = append(out, recon.Alert{Kind: "bird-alias-entries-skipped", Detail: strings.Join(s.skipped, "; ")})
	}
	// One alarm for each peer, so two peers stopped by their limits are two alarms, in no order that moves
	// from pass to pass.
	for name := range s.limits {
		out = append(out, recon.Alert{Kind: "bgp-limit-hit:" + label(d.Model, name), Detail: label(d.Model, name) + " was stopped by a prefix limit"})
	}
	s.mu.Unlock()
	// The daemon's own alarms are kept as they are while it is not read: a daemon that is not running or
	// not answering is not a daemon with no session down.
	hold := recon.HoldOnly(birdHeld...)
	if s.o.Proc.PID() == 0 {
		return append(out, recon.Alert{Kind: "bird-not-running", Detail: "BIRD should be running, and isn't"}, hold)
	}
	rep, err := s.o.Ctl.Do(ctx, "show protocols all")
	if err != nil {
		return append(out, recon.Alert{Kind: "bird-not-answering", Detail: err.Error()}, hold)
	}
	s.mu.Lock()
	e := s.lastE
	s.mu.Unlock()
	// The peer rows are indexed once, and the socket table is read once and only if a peer needs it, not once for
	// each peer.
	var peerRows map[string]schema.EffRow
	var queue func(netip.Addr) int64
	if e != nil {
		peerRows = map[string]schema.EffRow{}
		for _, r := range e.Rows(routing.BGPPeerPath) {
			peerRows[strings.ToLower("bgp_"+r.ID)] = r
		}
		if queue = s.o.SendQueue; queue == nil {
			var snap map[netip.Addr]int64
			queue = func(a netip.Addr) int64 {
				if snap == nil {
					snap = sendQueuesIn(s.socketTables()...)
				}
				return snap[a]
			}
		}
	}
	for _, p := range ctl.ParseProtocols(rep) {
		o, known := d.Model.Names[p.Name]
		if !known {
			continue
		}
		if p.Proto == "BGP" && p.State == "up" && e != nil {
			out = append(out, s.limitWarnings(e, peerRows, p, o.Name)...)
			out = append(out, s.txQueueWarning(e, peerRows, queue, p, o.Name)...)
		}
		switch {
		case p.Proto == "BGP" && p.State != "up" && !strings.Contains(p.Info, "disabled"):
			out = append(out, recon.Alert{Kind: "bgp-session-down:" + o.Name, Detail: "peer " + o.Name + ": " + p.Info})
		case p.Detail != nil && strings.HasPrefix(p.Detail.Get("Last error"), "Automatic shutdown:"):
			out = append(out, recon.Alert{Kind: "bird-automatic-shutdown:" + o.Name, Detail: o.Name + ": " + p.Detail.Get("Last error")})
		}
	}
	if rep, err := s.o.Ctl.Do(ctx, "show ospf neighbors"); err != nil {
		out = append(out, recon.HoldOnly("ospf-stuck:"))
	} else {
		for _, n := range ctl.ParseOSPFNeighbors(rep) {
			if n.State == "exstart" || n.State == "exchange" {
				out = append(out, recon.Alert{Kind: "ospf-stuck:" + n.RouterID + "@" + n.Interface, Detail: fmt.Sprintf("neighbour %s on %s is in %s, most often an MTU mismatch", n.RouterID, n.Interface, n.State)})
			}
		}
	}
	if e != nil {
		out = append(out, s.lsaAlarms(ctx, e, d.Model)...)
	}
	return out
}

// lsaAlarms is ospf-lsa-count for each OSPF instance with an lsa-alarm whose database holds more LSAs than that
// (the number BIRD prints as "Number of LSAs in DB"). An instance with no lsa-alarm, or that BIRD does not print a
// count for, raises nothing, and a database at exactly the number is not over it.
func (s *Subsystem) lsaAlarms(ctx context.Context, e *schema.Effective, m Model) []recon.Alert {
	var limits []schema.EffRow
	for _, r := range e.Rows(routing.OSPFInstancePath) {
		if !r.Get("lsa-alarm").IsZero() {
			limits = append(limits, r)
		}
	}
	if len(limits) == 0 {
		return nil
	}
	rep, err := s.o.Ctl.Do(ctx, "show ospf")
	if err != nil {
		return []recon.Alert{recon.HoldOnly("ospf-lsa-count:")}
	}
	counts := ctl.ParseOSPFLSACounts(rep)
	var out []recon.Alert
	for _, r := range limits {
		name := conf.Name("ospf", r.ID)
		max := r.Get("lsa-alarm").Int()
		if n, ok := counts[name]; ok && int64(n) > max {
			out = append(out, recon.Alert{Kind: "ospf-lsa-count:" + m.Names[name].Name, Detail: fmt.Sprintf("instance %s: %d LSAs in the database, over the alarm at %d", m.Names[name].Name, n, max)})
		}
	}
	return out
}

// history keeps each session's established periods on the state dataset.
type history struct {
	mu   sync.Mutex
	path string
	// writes counts the times the file was written, for the test that a flap storm is one write a pass.
	writes int
	// ps is the periods, read from the file at first use; dirty is that it has changes to write.
	ps     []Period
	loaded bool
	dirty  bool
}

// Period is one established period.
type Period struct {
	Protocol  string    `json:"protocol"`
	Start     time.Time `json:"start"`
	End       time.Time `json:"end,omitzero"`
	EndReason string    `json:"end-reason,omitempty"`
	DownSince time.Time `json:"down-since,omitzero"`
}

func (h *history) load() []Period {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]Period(nil), h.read()...)
}

// read is the periods, from the file once and from memory after. Under h.mu.
func (h *history) read() []Period {
	if !h.loaded {
		if data, err := os.ReadFile(h.path); err == nil {
			json.Unmarshal(data, &h.ps)
		}
		h.loaded = true
	}
	return h.ps
}

// record notes a change in memory. flush writes it: once a pass, however many sessions changed.
func (h *history) record(proto string, up bool, reason string, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ps := h.read()
	if up {
		down := time.Time{}
		for i := len(ps) - 1; i >= 0; i-- {
			if ps[i].Protocol == proto {
				down = ps[i].End
				break
			}
		}
		ps = append(ps, Period{Protocol: proto, Start: now, DownSince: down})
		h.dirty = true
	} else {
		for i := len(ps) - 1; i >= 0; i-- {
			if ps[i].Protocol == proto && ps[i].End.IsZero() {
				ps[i].End, ps[i].EndReason = now, reason
				h.dirty = true
				break
			}
		}
	}
	// Bounded, like PPP's session history.
	if len(ps) > 10000 {
		ps = ps[len(ps)-10000:]
	}
	h.ps = ps
}

// flush writes the history if it changed.
func (h *history) flush() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.dirty {
		return
	}
	data, _ := json.Marshal(h.ps)
	writeFile(h.path, data, 0o600)
	h.dirty = false
	h.writes++
}

// watchAutoSource asks for a reconcile when the source address the kernel gives for an auto peer's neighbour is not the
// one applied: an address or route changed (BGP-AUTOSRC-1). A neighbour the kernel has no route to is left as it is,
// and a request is repeated at most every ten seconds while the change is not applied.
func (s *Subsystem) watchAutoSource(now time.Time, trigger func(cause string)) {
	if s.o.AutoSource == nil || trigger == nil {
		return
	}
	s.mu.Lock()
	applied, asked := s.autoApplied, s.autoAsked
	s.mu.Unlock()
	if len(applied) == 0 || now.Sub(asked) < 10*time.Second {
		return
	}
	for n, was := range applied {
		a, err := netip.ParseAddr(n)
		if err != nil {
			continue
		}
		if cur := s.o.AutoSource(a); cur.IsValid() && cur.String() != was {
			s.mu.Lock()
			s.autoAsked = now
			s.mu.Unlock()
			trigger("the source address for BGP neighbour " + n + " changed")
			return
		}
	}
}

// socketTables are the files the kernel lists TCP connections in.
func (s *Subsystem) socketTables() []string {
	if s.tcpFiles != nil {
		return s.tcpFiles
	}
	return []string{"/proc/net/tcp", "/proc/net/tcp6"}
}
