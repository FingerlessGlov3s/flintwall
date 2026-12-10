package mdns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"
)

// conn is one family's socket on port 5353, joined to the group on each interface the rules name.
type conn interface {
	join(ifindex int) error
	leave(ifindex int) error
	// recv returns a packet, or ok=false when the read timed out with nothing.
	// ttl is the IP TTL or hop limit it arrived with, or -1 when the kernel did not say.
	recv() (data []byte, ifindex, ttl int, src netip.AddrPort, ok bool, err error)
	send(ifindex int, data []byte) error
	close() error
}

// Engine runs the core on real sockets. Its sockets are open only while a rule wants them, so an
// unused relay holds no port.
type Engine struct {
	core *Core
	log  *slog.Logger

	mu      sync.Mutex
	conns   [2]conn
	joined  [2]map[int]bool
	present map[string]int // interface name to index, at the last look
	own     map[netip.Addr]bool
	nets    map[string][]netip.Prefix // each interface's prefixes, at the last look
	netsAt  time.Time                 // when onLink last read them itself
	sockErr string
	stop    chan struct{}
	done    sync.WaitGroup

	// open makes a family's socket. Tests replace it.
	open func(fam int) (conn, error)
	// interfaces lists the box's interfaces and addresses. Tests replace it.
	interfaces func() (map[string]int, map[netip.Addr]bool)
	// prefixes lists each interface's prefixes. Tests replace it.
	prefixes func() map[string][]netip.Prefix
}

// NewEngine returns a stopped engine.
func NewEngine(log *slog.Logger) *Engine {
	e := &Engine{log: log, present: map[string]int{}, own: map[netip.Addr]bool{}, open: openConn, interfaces: hostInterfaces, prefixes: hostPrefixes}
	e.core = NewCore(e.isOwn)
	e.core.OnLink = e.onLink
	return e
}

func (e *Engine) isOwn(a netip.Addr) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.own[a.Unmap().WithZone("")]
}

// onLink says whether a source address is on the link the packet came in on (RFC 6762 section 11):
// an IPv6 link-local one always is; any other must be inside a prefix the interface has.
func (e *Engine) onLink(ifname string, a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if a.IsLinkLocalUnicast() {
		return true
	}
	e.mu.Lock()
	for _, p := range e.nets[ifname] {
		if p.Contains(a) {
			e.mu.Unlock()
			return true
		}
	}
	// Not in what was read at the last look. An address can have been added since (the first packet
	// after a commit), so read again, at most four times a second so an off-link flood cannot make
	// the box list its interfaces for every packet.
	stale := time.Since(e.netsAt) >= onLinkRecheck
	if stale {
		e.netsAt = time.Now()
	}
	e.mu.Unlock()
	if !stale {
		return false
	}
	nets := e.prefixes()
	e.mu.Lock()
	e.nets = nets
	e.mu.Unlock()
	for _, p := range nets[ifname] {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// onLinkRecheck is the least time between the on-link test's own reads of the interfaces' prefixes.
const onLinkRecheck = 250 * time.Millisecond

// Core is the engine's core, for status.
func (e *Engine) Core() *Core { return e.core }

// Rules returns what's running.
func (e *Engine) Rules() []Rule { return e.core.Rules() }

// SocketError is why a family's socket couldn't be opened, or empty.
func (e *Engine) SocketError() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.sockErr
}

// Present reports which interfaces exist, at the last look.
func (e *Engine) Present(name string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.present[name]
	return ok
}

// Apply runs these rules: sockets open for the families they want and close for the rest, and
// each interface they name is joined as soon as it exists.
func (e *Engine) Apply(rules []Rule) error {
	e.core.SetRules(rules)
	v4, v6 := e.core.Families()
	want := [2]bool{v4, v6}
	e.mu.Lock()
	var errs []error
	var gone []conn
	e.sockErr = ""
	for i, fam := range []int{4, 6} {
		switch {
		case want[i] && e.conns[i] == nil:
			c, err := e.open(fam)
			if err != nil {
				errs = append(errs, err)
				e.sockErr = err.Error()
				continue
			}
			e.conns[i], e.joined[i] = c, map[int]bool{}
			e.done.Add(1)
			go e.read(fam, c)
		case !want[i] && e.conns[i] != nil:
			gone = append(gone, e.conns[i])
			e.conns[i], e.joined[i] = nil, nil
		}
	}
	running := e.conns[0] != nil || e.conns[1] != nil
	if running && e.stop == nil {
		e.stop = make(chan struct{})
		e.done.Add(1)
		go e.ticker(e.stop)
	} else if !running && e.stop != nil {
		close(e.stop)
		e.stop = nil
	}
	e.mu.Unlock()
	for _, c := range gone {
		c.close()
	}
	e.refresh()
	return errors.Join(errs...)
}

// refresh looks at the interfaces again: joins the group on each the rules name that's there now,
// with its current index, and leaves those that went.
func (e *Engine) refresh() {
	present, own := e.interfaces()
	nets := e.prefixes()
	names := e.core.Interfaces()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.present, e.own, e.nets = present, own, nets
	for i := range e.conns {
		c := e.conns[i]
		if c == nil {
			continue
		}
		want := map[int]bool{}
		for _, n := range names {
			if idx, ok := present[n]; ok {
				want[idx] = true
			}
		}
		for idx := range want {
			if !e.joined[i][idx] {
				if err := c.join(idx); err != nil {
					e.log.Warn("mdns relay: joining the group", "ifindex", idx, "error", err)
					continue
				}
				e.joined[i][idx] = true
			}
		}
		for idx := range e.joined[i] {
			if !want[idx] {
				c.leave(idx)
				delete(e.joined[i], idx)
			}
		}
	}
}

func (e *Engine) nameOf(idx int) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	for n, i := range e.present {
		if i == idx {
			return n
		}
	}
	return ""
}

func (e *Engine) read(fam int, c conn) {
	defer e.done.Done()
	for {
		data, idx, ttl, src, ok, err := c.recv()
		if err != nil {
			return // closed
		}
		if !ok {
			continue
		}
		name := e.nameOf(idx)
		if name == "" {
			// An interface that came since the last look: look again, once.
			e.refresh()
			if name = e.nameOf(idx); name == "" {
				continue
			}
		}
		e.handle(Packet{Fam: fam, If: name, TTL: ttl, Src: src, Data: data})
	}
}

// handle relays one packet. A packet is the network's to write, so a panic on it must end that packet
// and not the relay.
func (e *Engine) handle(p Packet) {
	defer func() {
		if r := recover(); r != nil {
			e.log.Error("mdns relay: a packet panicked the relay and was dropped", "interface", p.If, "panic", fmt.Sprint(r))
		}
	}()
	e.emit(e.core.Handle(time.Now(), p))
}

// tick runs the core's timers under the same containment.
func (e *Engine) tick(now time.Time) {
	defer func() {
		if r := recover(); r != nil {
			e.log.Error("mdns relay: the timer pass panicked and was skipped", "panic", fmt.Sprint(r))
		}
	}()
	e.emit(e.core.Tick(now))
}

func (e *Engine) ticker(stop chan struct{}) {
	defer e.done.Done()
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	last := time.Now()
	for {
		select {
		case <-stop:
			return
		case now := <-t.C:
			e.tick(now)
			if now.Sub(last) >= time.Second {
				e.refresh()
				last = now
			}
		}
	}
}

func (e *Engine) emit(outs []Out) {
	for _, o := range outs {
		e.mu.Lock()
		c := e.conns[famIndex(o.Fam)]
		idx, ok := e.present[o.If]
		e.mu.Unlock()
		if c == nil || !ok {
			continue
		}
		if err := c.send(idx, o.Data); err != nil {
			e.log.Debug("mdns relay: sending", "interface", o.If, "error", err)
		}
	}
}

func hostInterfaces() (map[string]int, map[netip.Addr]bool) {
	present, own := map[string]int{}, map[netip.Addr]bool{}
	ifs, err := net.Interfaces()
	if err != nil {
		return present, own
	}
	for _, i := range ifs {
		present[i.Name] = i.Index
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				own[p.Addr().Unmap().WithZone("")] = true
			}
		}
	}
	return present, own
}

// hostPrefixes lists each interface's prefixes.
func hostPrefixes() map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	ifs, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				out[i.Name] = append(out[i.Name], p.Masked())
			}
		}
	}
	return out
}

// Instance is what browse found.
type Instance struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Host      string   `json:"host,omitempty"`
	Port      int      `json:"port,omitempty"`
	Addresses []string `json:"addresses"`
	TXT       []string `json:"txt"`
	Interface string   `json:"interface"`
	Source    string   `json:"source"`
}

// Browse asks each of the rule's from interfaces for its types, from a port of its own, so the
// answers come back to it alone and nothing is relayed.
func (e *Engine) Browse(ctx context.Context, r Rule, wait time.Duration) ([]Instance, error) {
	e.refresh()
	var qs []Question
	if r.any() {
		qs = append(qs, Question{Name: enumName, Type: TypePTR, Class: classIN})
	}
	for _, t := range r.Services {
		if t != "any" {
			qs = append(qs, Question{Name: append(ParseName(t), "local"), Type: TypePTR, Class: classIN})
		}
	}
	data, err := (&Msg{ID: 0x4657, Questions: qs}).Pack()
	if err != nil {
		return nil, err
	}
	found := map[string]*Instance{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var errs []error
	for _, fam := range []int{4, 6} {
		if (fam == 4 && !r.V4) || (fam == 6 && !r.V6) {
			continue
		}
		for _, ifname := range r.From {
			e.mu.Lock()
			idx, ok := e.present[ifname]
			e.mu.Unlock()
			if !ok {
				continue
			}
			wg.Add(1)
			go func(fam, idx int, ifname string) {
				defer wg.Done()
				answers, err := oneShot(ctx, fam, idx, data, wait)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					errs = append(errs, err)
				}
				for _, a := range answers {
					collect(found, r, ifname, a)
				}
			}(fam, idx, ifname)
		}
	}
	wg.Wait()
	out := []Instance{}
	for _, in := range found {
		sort.Strings(in.Addresses)
		in.Addresses = slices.Compact(in.Addresses)
		out = append(out, *in)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Type+out[i].Name < out[j].Type+out[j].Name })
	if len(out) == 0 && len(errs) > 0 {
		return out, errors.Join(errs...)
	}
	return out, nil
}

type answer struct {
	src netip.Addr
	msg *Msg
}

func collect(found map[string]*Instance, r Rule, ifname string, a answer) {
	all := append(slices.Clone(a.msg.Answers), a.msg.Additional...)
	addrs := map[string][]string{}
	for _, rr := range all {
		if rr.Type == TypeA || rr.Type == TypeAAAA {
			addrs[rr.Name.Key()] = append(addrs[rr.Name.Key()], rr.Addr.String())
		}
	}
	get := func(inst Name) *Instance {
		t, before, ok := typeOf(inst)
		if !ok || before != 1 || !r.lists(t) || !r.instanceOK(inst[0]) {
			return nil
		}
		key := ifname + "|" + inst.Key()
		if found[key] == nil {
			found[key] = &Instance{Name: inst[0], Type: t, Interface: ifname, Source: a.src.String(), Addresses: []string{}, TXT: []string{}}
		}
		return found[key]
	}
	for _, rr := range all {
		switch rr.Type {
		case TypePTR:
			get(rr.Target)
		case TypeSRV:
			if in := get(rr.Name); in != nil {
				in.Host, in.Port = rr.Target.String(), int(rr.Port)
				in.Addresses = append(in.Addresses, addrs[rr.Target.Key()]...)
			}
		case TypeTXT:
			if in := get(rr.Name); in != nil {
				in.TXT = txtStrings(rr.Data)
			}
		}
	}
}

func txtStrings(b []byte) []string {
	out := []string{}
	for len(b) > 0 {
		l := int(b[0])
		if 1+l > len(b) {
			break
		}
		if l > 0 {
			out = append(out, string(b[1:1+l]))
		}
		b = b[1+l:]
	}
	return out
}
