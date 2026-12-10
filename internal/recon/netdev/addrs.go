package netdev

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// AddrSpec is one address as the config wants it.
type AddrSpec struct {
	ID            string
	Addr          string // canonical prefix
	Iface         string
	Peer          string
	Broadcast     string // auto, or an address
	Label         string
	Scope         int
	Preferred     int64 // seconds, -1 is forever
	Valid         int64
	NoPrefixRoute bool
	NoDAD         bool
	// What A-118 added. Metric is the prefix route's, 0 unset, and Proto IFA_PROTO. EUI64 says the
	// host part comes from the interface's MAC, filled in by withEUI64 once the plan knows it.
	Metric                           uint32
	Proto                            uint8
	EUI64                            bool
	Optimistic, Home, MngTmp, AutoJn bool
	// PeerLen is the kernel's prefix length with a peer, which is the peer's. Addr keeps the
	// host's, as the address reads back so.
	PeerLen int
	// Refresh marks an address a runtime owner gives, such as a DHCP lease: its lifetimes are
	// what's left, so they're compared by when they end, and a renewal writes them again.
	Refresh bool
	// Boot marks the management port's address as the boot set it from the installer's record, which the
	// core keeps in place with management-from=boot (A-5133): put back if it's missing, never replaced,
	// and never the cause of a failed commit.
	Boot bool `json:",omitempty"`
}

// Key names the address.
func (a *AddrSpec) Key() string {
	// With a peer the kernel holds the local address at full length, whatever prefix the row's text
	// has, and so reads it back.
	if a.Peer != "" {
		if p, err := netip.ParsePrefix(a.Addr); err == nil {
			return netip.PrefixFrom(p.Addr(), p.Addr().BitLen()).String() + " on " + a.Iface
		}
	}
	return a.Addr + " on " + a.Iface
}

// extraPrefixLen is the prefix length an address message's extras are keyed by: the same as the
// address's own key. A message with a local and a different peer address carries the peer's prefix
// length, and the address read through the library is at full length.
func extraPrefixLen(local, addr netip.Addr, plen int) int {
	if local.IsValid() && addr.IsValid() && local != addr {
		return local.BitLen()
	}
	return plen
}

// V6 reports the family.
func (a *AddrSpec) V6() bool {
	p, err := netip.ParsePrefix(a.Addr)
	return err == nil && p.Addr().Is6()
}

// AddrInfo is one address as the kernel has it.
type AddrInfo struct {
	Addr      string
	Iface     string
	Peer      string
	Broadcast string
	Label     string
	Scope     int
	Flags     int
	Valid     int64 // seconds, -1 is forever
	Preferred int64
	Metric    uint32
	Proto     uint8
	PeerLen   int
}

// IFA_F_ flags, from if_addr.h.
const (
	ifaOptimistic    = 0x04
	ifaHome          = 0x10
	ifaMngTmpAddr    = 0x100
	ifaMcAutoJoin    = 0x400
	ifaSecondary     = 0x01
	ifaNoDAD         = 0x02
	ifaDeprecated    = 0x20
	ifaTentative     = 0x40
	ifaPermanent     = 0x80
	ifaDadFailed     = 0x08
	ifaNoPrefixRoute = 0x200
)

// dadRetryAfter is how long an address the kernel marked dadfailed is left before it is taken
// out and put back. Each try is a few DAD probes on the network, so it is not made
// every pass.
const dadRetryAfter = time.Minute

// IfState is what addressing needs to know about one interface.
type IfState struct {
	MTU         int
	Up          bool
	V6Disabled  bool
	Recreated   bool // an earlier op will destroy it, so nothing on it counts
	Index       int
	Master      string
	Link        LinkInfo
	HasV4Static bool
	// KeepV6 is keep_addr_on_down as the kernel works it out for the interface: with it, a permanent IPv6
	// address that isn't link-local stays through a down and up, and without it every IPv6 address goes.
	KeepV6 bool
}

// OwnedAddr is an address on record as Flintwall's.
type OwnedAddr struct {
	Preferred int64     `json:"preferred"`
	Valid     int64     `json:"valid"`
	At        time.Time `json:"at"`
	Boot      string    `json:"boot,omitempty"`
	// BootClock is the kernel's boot clock, in seconds, when it was recorded: the clock a step of the wall clock
	// does not move, and which a restart of the core inside one boot can read again, as At has no monotonic
	// reading once it has been through a file (A-4084). Zero where it could not be read.
	BootClock float64 `json:"boot-clock,omitempty"`
	// Retried says the entry is written for a retry of an address that failed duplicate detection,
	// so its time moves even with no end to the lifetime. It is never stored.
	Retried bool `json:"-"`
}

// AddrsActual is what the kernel holds, and what's on record.
type AddrsActual struct {
	Addrs  map[string]AddrInfo // by key
	Ifaces map[string]IfState
	Owned  map[string]OwnedAddr
	Now    time.Time
	Boot   string
	// BootClock is the boot clock now, in seconds, or zero where it can't be read.
	BootClock float64
}

// since is how long ago the address was recorded: by the boot clock when both readings are from this boot (a
// restart of the core inside the boot, and a step of the wall clock, change nothing there), by the clock the
// readings carry otherwise.
func (o OwnedAddr) since(a *AddrsActual) time.Duration {
	if o.Boot != "" && o.Boot == a.Boot && o.BootClock > 0 && a.BootClock >= o.BootClock {
		return time.Duration((a.BootClock - o.BootClock) * float64(time.Second))
	}
	return a.Now.Sub(o.At)
}

// Addresses reconciles /ip/address.
type Addresses struct{ k *Kernel }

// Name implements recon.Subsystem.
func (s *Addresses) Name() string { return "addresses" }

// DependsOn implements recon.Subsystem.
func (s *Addresses) DependsOn() []string { return []string{"ipsettings"} }

// AddrsDesired is what the config wants. Drop is the boot record's addresses with management-from=config,
// taken away when no row wants them, whoever's they are (A-5133).
type AddrsDesired struct {
	Addrs []AddrSpec
	Drop  []string `json:",omitempty"`
}

func seconds(v schema.Value) int64 {
	if v.IsWord("unlimited") || v.IsZero() {
		return -1
	}
	return v.Int()
}

// Kernel scope numbers.
const (
	scopeGlobal = 0
	scopeSite   = 200
	scopeLink   = 253
	scopeHost   = 254
)

func scopeOf(v schema.Value, addr netip.Addr) int {
	switch {
	case v.IsZero():
		if addr.Is4() && addr.IsLoopback() {
			return scopeHost
		}
		if addr.Is6() && addr.IsLinkLocalUnicast() {
			return scopeLink
		}
		if addr.Is6() && addr.IsLoopback() {
			return scopeHost
		}
		return scopeGlobal
	case v.IsWord("global"):
		return scopeGlobal
	case v.IsWord("site"):
		return scopeSite
	case v.IsWord("link"):
		return scopeLink
	case v.IsWord("host"):
		return scopeHost
	}
	return int(v.Int())
}

// Desired implements recon.Subsystem. It's pure.
func (s *Addresses) Desired(e *schema.Effective) (recon.State, error) {
	var d AddrsDesired
	for _, r := range ipfam.EffAddresses(e) {
		if !r.Enabled() || WaitsForPool(r) {
			continue
		}
		spec, err := addrSpecOf(r)
		if err != nil {
			return nil, err
		}
		d.Addrs = append(d.Addrs, spec)
	}
	rec, have, config := s.k.bootRecord(e)
	if have {
		if config {
			for _, b := range bootAddrSpecs(rec) {
				d.Drop = append(d.Drop, b.Key())
			}
		} else {
			// A row for the same address on the port wins: it's the config's then, as it would be anyway.
			mine := map[string]bool{}
			for i := range d.Addrs {
				mine[d.Addrs[i].Key()] = true
			}
			for _, b := range bootAddrSpecs(rec) {
				if !mine[b.Key()] {
					d.Addrs = append(d.Addrs, b)
				}
			}
		}
	}
	return d, nil
}

// WaitsForPool reports an address taken from a pool that has no piece for it now. Its address
// is then only the host part the row was given, and the pool's piece comes from the dynamic
// layer, so a row whose address isn't from there isn't one to apply.
func WaitsForPool(r schema.EffRow) bool {
	if r.Get("from-pool").Str() == "" {
		return false
	}
	_, prov := r.Lookup("address")
	return !strings.HasPrefix(string(prov), "dynamic:")
}

// addrSpecOf reads one row, as Desired and the reapply action both need.
func addrSpecOf(r schema.EffRow) (AddrSpec, error) {
	addr := r.Get("address").Str()
	p, err := netip.ParsePrefix(addr)
	if err != nil {
		return AddrSpec{}, fmt.Errorf("address row %s: %w", r.ID, err)
	}
	bc := r.Get("broadcast")
	if p.Addr().Is6() {
		bc = schema.Value{}
	}
	// With a peer, the kernel's prefix length is the peer's: a host's, unless peer-prefix says.
	peerLen := 0
	if r.Get("network").Str() != "" {
		peerLen = p.Addr().BitLen()
		if v := r.Get("peer-prefix"); !v.IsZero() {
			peerLen = int(v.Int())
		}
	}
	return AddrSpec{ID: r.ID, Addr: addr, Iface: r.Get("interface").Str(), Peer: r.Get("network").Str(), PeerLen: peerLen,
		Broadcast: bc.Str(), Label: r.Get("label").Str(), Scope: scopeOf(r.Get("scope"), p.Addr()),
		Preferred: seconds(r.Get("preferred-lifetime")), Valid: seconds(r.Get("valid-lifetime")),
		NoPrefixRoute: r.Get("noprefixroute").Bool(), NoDAD: r.Get("no-dad").Bool(),
		Metric: uint32(r.Get("route-metric").Int()), Proto: uint8(r.Get("proto").Int()), EUI64: r.Get("eui-64").Bool(),
		Optimistic: r.Get("optimistic").Bool(), Home: r.Get("home").Bool(), MngTmp: r.Get("mngtmpaddr").Bool(), AutoJn: r.Get("autojoin").Bool(), Refresh: r.Owner != ""}, nil
}

// eui64 makes a /64's address from a MAC: the MAC split around ff:fe, with the universal bit
// flipped, as RFC 4291 has it.
func eui64(prefix, mac string) (string, bool) {
	p, err := netip.ParsePrefix(prefix)
	hw := macBytes(mac)
	if err != nil || !p.Addr().Is6() || p.Bits() != 64 || len(hw) != 6 {
		return "", false
	}
	b := p.Masked().Addr().As16()
	b[8], b[9], b[10], b[11] = hw[0]^0x02, hw[1], hw[2], 0xff
	b[12], b[13], b[14], b[15] = 0xfe, hw[3], hw[4], hw[5]
	return netip.PrefixFrom(netip.AddrFrom16(b), 64).String(), true
}

// withEUI64 fills in each eui-64 address from its interface's MAC, as the kernel has it. One on
// an interface that isn't there yet stays as written, and waits for it like any other.
func withEUI64(d AddrsDesired, a *AddrsActual) AddrsDesired {
	out := AddrsDesired{Addrs: make([]AddrSpec, len(d.Addrs)), Drop: d.Drop}
	copy(out.Addrs, d.Addrs)
	for i := range out.Addrs {
		x := &out.Addrs[i]
		if !x.EUI64 {
			continue
		}
		if addr, ok := eui64(x.Addr, a.Ifaces[x.Iface].Link.MAC); ok {
			x.Addr = addr
		}
	}
	return out
}

type addrAction struct {
	Do   string // ensure, add, replace, modify, remove, forget
	Spec AddrSpec
	Info AddrInfo
	Key  string
	// Retry marks a replace made to retry a failed duplicate detection.
	Retry bool
}

// Without implements recon.Cascader: addresses vanish with their interface.
func (s *Addresses) Without(actual recon.State, gone []string) recon.State {
	a := renamedAddrs(actual.(*AddrsActual), gone)
	out := *a
	out.Addrs = map[string]AddrInfo{}
	out.Ifaces = map[string]IfState{}
	for k, v := range a.Ifaces {
		out.Ifaces[k] = v
	}
	dead := map[string]bool{}
	flaps := map[string]bool{}
	for _, g := range gone {
		if _, _, ok := renameOf(g); ok {
			continue
		}
		if name, ok := strings.CutPrefix(g, downScope); ok {
			flaps[name] = true
			continue
		}
		if name, ok := strings.CutPrefix(g, newScope); ok {
			st := out.Ifaces[name]
			st.Recreated = true
			out.Ifaces[name] = st
			continue
		}
		dead[strings.TrimPrefix(g, "iface:")] = true
	}
	for k, v := range a.Addrs {
		if !dead[v.Iface] && !(flaps[v.Iface] && losesOnDown(v, a.Ifaces[v.Iface])) {
			out.Addrs[k] = v
		}
	}
	return &out
}

// losesOnDown says the kernel deletes an address when its interface goes down and up: an IPv4 address
// stays, and an IPv6 one stays only if it is permanent, not link-local, and keep_addr_on_down is on.
func losesOnDown(v AddrInfo, st IfState) bool {
	p, err := netip.ParsePrefix(v.Addr)
	if err != nil || !p.Addr().Is6() {
		return false
	}
	return !st.KeepV6 || v.Flags&ifaPermanent == 0 || p.Addr().IsLinkLocalUnicast()
}

// renamedAddrs is actual as it will be after the renames in gone: an interface keeps its index,
// its state and its addresses under its new name (A-4437). The kernel moves them with it, so an
// address already there is found, not added again, and one held by the interface's state stays
// held. Names are swapped all at once, so two ports that trade names each keep their own.
func renamedAddrs(a *AddrsActual, gone []string) *AddrsActual {
	moved := map[string]string{}
	for _, g := range gone {
		if from, to, ok := renameOf(g); ok {
			moved[from] = to
		}
	}
	if len(moved) == 0 {
		return a
	}
	out := *a
	out.Ifaces = map[string]IfState{}
	for k, v := range a.Ifaces {
		if _, away := moved[k]; !away {
			out.Ifaces[k] = v
		}
	}
	for from, to := range moved {
		if st, ok := a.Ifaces[from]; ok {
			st.Link.Name = to
			out.Ifaces[to] = st
		} else {
			delete(out.Ifaces, to)
		}
	}
	out.Addrs = map[string]AddrInfo{}
	for k, v := range a.Addrs {
		if to, ok := moved[v.Iface]; ok {
			k = strings.TrimSuffix(k, " on "+v.Iface) + " on " + to
			v.Iface = to
		} else if inValues(moved, v.Iface) {
			continue // its interface is moved off the name another takes, and it goes with its interface
		}
		out.Addrs[k] = v
	}
	return &out
}

func inValues(m map[string]string, v string) bool {
	for _, x := range m {
		if x == v {
			return true
		}
	}
	return false
}

// heldReason says why an address can't be on its interface right now, with no fault in
// the config. It's reported, never treated as a failed commit.
func heldReason(d *AddrSpec, a *AddrsActual) string {
	st, ok := a.Ifaces[d.Iface]
	if !ok {
		return "interface-missing"
	}
	if st.Recreated {
		return ""
	}
	if d.V6() && st.MTU < 1280 {
		return "mtu-below-1280"
	}
	if d.V6() && st.V6Disabled {
		return "ipv6-disabled"
	}
	return ""
}

// expired reports an address that's outlived the lifetime it was given. The kernel
// removed it because that's what was asked, so it isn't drift, and putting it back would
// mean a lifetime never ends.
func expired(d *AddrSpec, a *AddrsActual) bool {
	o, ok := a.Owned[d.Key()]
	if !ok || o.Valid < 0 || o.At.IsZero() {
		return false
	}
	// Only the lifetime it was given, in this boot, on an interface that's still the same one.
	if o.Valid != d.Valid || o.Boot != a.Boot || a.Ifaces[d.Iface].Recreated {
		return false
	}
	// Both readings come off the clock a step of the wall clock doesn't move (the boot clock, or the monotonic part
	// inside one run of the core), so a step doesn't make an address live again that the kernel has ended.
	return o.since(a) > time.Duration(o.Valid)*time.Second
}

func differs(d *AddrSpec, got AddrInfo) []string {
	var out []string
	if d.Peer != got.Peer {
		out = append(out, "network")
	} else if d.Peer != "" && d.PeerLen != 0 && got.PeerLen != 0 && d.PeerLen != got.PeerLen {
		out = append(out, "peer-prefix")
	}
	if !d.V6() {
		if d.Label != "" && d.Label != d.Iface && d.Label != got.Label {
			out = append(out, "label")
		}
		if d.Broadcast != "auto" && d.Broadcast != "" && d.Broadcast != got.Broadcast {
			out = append(out, "broadcast")
		}
		if d.Broadcast == "auto" {
			if want := autoBroadcast(d); want != got.Broadcast {
				out = append(out, "broadcast")
			}
		}
	}
	if d.Scope != got.Scope {
		out = append(out, "scope")
	}
	if d.NoPrefixRoute != (got.Flags&ifaNoPrefixRoute != 0) {
		out = append(out, "noprefixroute")
	}
	if d.V6() && d.NoDAD != (got.Flags&ifaNoDAD != 0) {
		out = append(out, "no-dad")
	}
	if d.Metric != got.Metric {
		out = append(out, "route-metric")
	}
	if d.Proto != got.Proto {
		out = append(out, "proto")
	}
	// optimistic only shows while duplicate detection runs, so it's written, not compared.
	for _, f := range []struct {
		name string
		want bool
		bit  int
	}{{"home", d.Home, ifaHome}, {"mngtmpaddr", d.MngTmp, ifaMngTmpAddr}, {"autojoin", d.AutoJn, ifaMcAutoJoin}} {
		if f.want != (got.Flags&f.bit != 0) {
			out = append(out, f.name)
		}
	}
	return out
}

// autoBroadcast is ip's broadcast +: none on /31, /32 and the point-to-point form.
func autoBroadcast(d *AddrSpec) string {
	p, err := netip.ParsePrefix(d.Addr)
	if err != nil || !p.Addr().Is4() || d.Peer != "" || p.Bits() >= 31 {
		return ""
	}
	b := p.Addr().As4()
	mask := uint32(0xffffffff) >> p.Bits()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= mask
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}).String()
}

// Plan implements recon.Subsystem. It's pure.
func (s *Addresses) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(AddrsDesired)
	if actual == nil {
		var out []recon.Op
		for _, x := range d.Addrs {
			out = append(out, recon.Op{Kind: "ensure", Object: x.Key(), Scope: scope(x.Iface), Impact: schema.Live, Data: addrAction{Do: "ensure", Spec: x}})
		}
		return out
	}
	a := actual.(*AddrsActual)
	d = withEUI64(d, a)
	var out []recon.Op
	wanted := map[string]bool{}
	for i := range d.Addrs {
		x := &d.Addrs[i]
		key := x.Key()
		wanted[key] = true
		if heldReason(x, a) != "" || expired(x, a) {
			continue
		}
		got, there := a.Addrs[key]
		if !there {
			out = append(out, recon.Op{Kind: "create", Object: key, Scope: scope(x.Iface), Impact: schema.Live, Data: addrAction{Do: "add", Spec: *x}})
			continue
		}
		if x.Boot {
			// The boot's, as it set it: nothing here changes it (A-5133).
			continue
		}
		if why := differs(x, got); len(why) > 0 {
			out = append(out, recon.Op{Kind: "update", Object: key, Scope: scope(x.Iface), Detail: strings.Join(why, ", "), Impact: schema.Flap, Data: addrAction{Do: "replace", Spec: *x, Info: got}})
			continue
		}
		// A duplicate the kernel found stays `dadfailed` for good. It is taken out and put back after a
		// wait, in case the other host is gone, and said in the meantime. A runtime owner's
		// address is its owner's to retry.
		if o, on := a.Owned[key]; x.V6() && !x.Refresh && got.Flags&ifaDadFailed != 0 && (!on || o.At.IsZero() || o.since(a) >= dadRetryAfter) {
			out = append(out, recon.Op{Kind: "update", Object: key, Scope: scope(x.Iface), Detail: "duplicate address detection failed, trying again", Impact: schema.Flap, Data: addrAction{Do: "replace", Spec: *x, Info: got, Retry: true}})
			continue
		}
		if o, on := a.Owned[key]; !on || lifetimesDiffer(o, x, o.since(a)) {
			out = append(out, recon.Op{Kind: "update", Object: key, Scope: scope(x.Iface), Detail: "lifetimes", Impact: schema.Live, Data: addrAction{Do: "modify", Spec: *x, Info: got}})
		}
	}
	keys := make([]string, 0, len(a.Owned))
	for k := range a.Owned {
		if !wanted[k] {
			keys = append(keys, k)
		}
	}
	// The boot record's addresses no row wants, with management-from=config, whoever's (A-5133).
	for _, k := range d.Drop {
		if _, there := a.Addrs[k]; there && !wanted[k] && !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if got, there := a.Addrs[k]; there {
			out = append(out, recon.Op{Kind: "remove", Object: k, Scope: scope(got.Iface), Remove: true, Impact: schema.Flap, Data: addrAction{Do: "remove", Info: got, Key: k}})
		} else {
			out = append(out, recon.Op{Kind: "forget", Object: k, Remove: true, Impact: schema.Live, Data: addrAction{Do: "forget", Key: k}})
		}
	}
	return out
}

// Check implements recon.Subsystem. There's no daemon to ask.
func (s *Addresses) Check(context.Context, []recon.Op) error { return nil }

// Verify implements recon.Subsystem. A held address is reported as drift, and doesn't undo
// a commit, as an MTU under 1280 or a missing interface isn't this commit's failure.
func (s *Addresses) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	got, err := s.Actual(ctx)
	if err != nil {
		return []recon.Drift{{Object: "addresses", Field: "read", Want: "readable", Got: err.Error(), MustHold: true}}
	}
	return verifyAddrs(desired.(AddrsDesired), got.(*AddrsActual))
}

func verifyAddrs(d AddrsDesired, a *AddrsActual) []recon.Drift {
	d = withEUI64(d, a)
	var out []recon.Drift
	for i := range d.Addrs {
		x := &d.Addrs[i]
		key := x.Key()
		if why := heldReason(x, a); why != "" {
			out = append(out, recon.Drift{Object: key, Field: "present", Want: "present", Got: why})
			continue
		}
		if expired(x, a) {
			continue
		}
		got, there := a.Addrs[key]
		if x.Boot {
			// The boot's: said when it's gone, never a commit's failure, and not compared (A-5133).
			if !there {
				out = append(out, recon.Drift{Object: key, Field: "present", Want: "present", Got: "removed-externally"})
			}
			continue
		}
		if !there {
			// One a runtime owner gives, such as a lease, can go with its lease at any moment, as dhcpcd
			// removes an IA_NA address itself when it lets one go: the next pass puts it back if it's
			// still wanted, and its absence isn't a commit's failure.
			out = append(out, recon.Drift{Object: key, Field: "present", Want: "present", Got: "removed-externally", MustHold: !x.Refresh})
			continue
		}
		if got.Flags&ifaDadFailed != 0 {
			out = append(out, recon.Drift{Object: key, Field: "present", Want: "present", Got: "dad-failed"})
		}
		for _, f := range differs(x, got) {
			out = append(out, recon.Drift{Object: key, Field: f, Want: "as configured", Got: "differs", MustHold: true})
		}
	}
	return out
}

// Foreign implements recon.ForeignReporter. Link-locals are the kernel's own, and an address
// nobody configured is shown, and left alone.
func (s *Addresses) Foreign(ctx context.Context, desired recon.State) []recon.Drift {
	got, err := s.Actual(ctx)
	if err != nil {
		return nil
	}
	a := got.(*AddrsActual)
	d, _ := desired.(AddrsDesired)
	mine := map[string]bool{}
	for i := range d.Addrs {
		mine[d.Addrs[i].Key()] = true
	}
	var out []recon.Drift
	for k, v := range a.Addrs {
		if mine[k] || v.Iface == "lo" || s.k.elsewhere(v.Iface) {
			continue
		}
		if p, err := netip.ParsePrefix(v.Addr); err == nil && p.Addr().IsLinkLocalUnicast() {
			continue
		}
		out = append(out, recon.Drift{Object: k, Field: "present", Want: "not in the config", Got: "present"})
	}
	return out
}

// Alert is a condition an operator has to hear about, which the framework raises and
// clears as it comes and goes.
var _ recon.Alerter = (*Addresses)(nil)

// Alerts implements recon.Alerter. An interface under 1280 has silently lost its IPv6
// (D-73): nothing failed, so nothing else would say so.
func (s *Addresses) Alerts(ctx context.Context, desired recon.State) []recon.Alert {
	got, err := s.Actual(ctx)
	if err != nil {
		// A failed read is not a reading of no fault: the alarms that stand stay.
		return []recon.Alert{recon.HoldOnly("ipv6-mtu:", "dad-failed:")}
	}
	a := got.(*AddrsActual)
	d, _ := desired.(AddrsDesired)
	return s.alerts(d, a)
}

// alerts is Alerts on what was read: an interface under 1280, and an address that failed
// duplicate address detection, which the kernel keeps but does not use.
func (s *Addresses) alerts(d AddrsDesired, a *AddrsActual) []recon.Alert {
	byIface := map[string][]string{}
	for i := range d.Addrs {
		x := &d.Addrs[i]
		if heldReason(x, a) == "mtu-below-1280" {
			byIface[x.Iface] = append(byIface[x.Iface], x.Addr)
		}
	}
	var out []recon.Alert
	for name, addrs := range byIface {
		sort.Strings(addrs)
		out = append(out, recon.Alert{Kind: "ipv6-mtu:" + name,
			Detail: fmt.Sprintf("%s has an MTU of %d, under the 1280 IPv6 needs, so the kernel removed %s. They come back when the MTU recovers.",
				name, a.Ifaces[name].MTU, strings.Join(addrs, ", "))})
	}
	for i := range d.Addrs {
		x := &d.Addrs[i]
		if got, there := a.Addrs[x.Key()]; there && x.V6() && got.Flags&ifaDadFailed != 0 {
			out = append(out, recon.Alert{Kind: "dad-failed:" + x.Key(), Detail: fmt.Sprintf("%s failed duplicate address detection on %s: another host has it. It is tried again about once a minute while the config still wants it.", x.Addr, x.Iface)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

// NeighSpec is a static neighbour entry.
type NeighSpec struct {
	Addr, Iface, MAC string
	State            string
	Published        bool
	// Router, Managed and ExtLearned are NTF_ROUTER, NTF_EXT_MANAGED and NTF_EXT_LEARNED.
	Router, Managed, ExtLearned bool
}

// Key names the entry.
func (n *NeighSpec) Key() string { return n.Addr + " on " + n.Iface }

// NeighInfo is one entry as the kernel has it.
type NeighInfo struct {
	Addr, Iface, MAC string
	State            int
	Router, Proxy    bool
	Used, Confirmed  int64
	Updated          int64
	Managed          bool
	ExtLearned       bool
}

// Neighbours reconciles /ip/neighbor.
type Neighbours struct{ k *Kernel }

// Name implements recon.Subsystem.
func (s *Neighbours) Name() string { return "neighbors" }

// DependsOn implements recon.Subsystem.
func (s *Neighbours) DependsOn() []string { return []string{"addresses"} }

// NeighDesired is what the config wants.
type NeighDesired struct{ Entries []NeighSpec }

// NeighActual is what's in the kernel, and what's on record.
type NeighActual struct {
	Entries map[string]NeighInfo
	Ifaces  map[string]bool
	Owned   map[string]bool
}

// Desired implements recon.Subsystem. It's pure.
func (s *Neighbours) Desired(e *schema.Effective) (recon.State, error) {
	var d NeighDesired
	for _, r := range ipfam.EffNeighbors(e) {
		if !r.Enabled() {
			continue
		}
		mac := r.Get("mac-address").Str()
		if mac == "none" {
			mac = ""
		}
		d.Entries = append(d.Entries, NeighSpec{Addr: r.Get("address").Str(), Iface: r.Get("interface").Str(),
			MAC: mac, State: r.Get("state").Str(), Published: r.Get("published").Bool(),
			Router: r.Get("router").Bool(), Managed: r.Get("managed").Bool(), ExtLearned: r.Get("extern-learn").Bool()})
	}
	return d, nil
}

type neighAction struct {
	Do   string
	Spec NeighSpec
	Key  string
}

// Without implements recon.Cascader.
func (s *Neighbours) Without(actual recon.State, gone []string) recon.State {
	a := actual.(*NeighActual)
	out := *a
	out.Entries = map[string]NeighInfo{}
	out.Ifaces = map[string]bool{}
	for k, v := range a.Ifaces {
		out.Ifaces[k] = v
	}
	dead := map[string]bool{}
	for _, g := range gone {
		if name, ok := strings.CutPrefix(g, newScope); ok {
			out.Ifaces[name] = true
			continue
		}
		dead[strings.TrimPrefix(g, "iface:")] = true
	}
	for k, v := range a.Entries {
		if !dead[v.Iface] {
			out.Entries[k] = v
		}
	}
	return &out
}

// NUD states from neighbour.h.
const (
	nudIncomplete = 0x01
	nudReachable  = 0x02
	nudStale      = 0x04
	nudDelay      = 0x08
	nudProbe      = 0x10
	nudFailed     = 0x20
	nudNoARP      = 0x40
	nudPermanent  = 0x80

	// ntfExtManaged is NTF_EXT_MANAGED, in NDA_FLAGS_EXT.
	ntfExtManaged = 1
)

func nudWord(n int) string {
	switch n {
	case nudIncomplete:
		return "incomplete"
	case nudReachable:
		return "reachable"
	case nudStale:
		return "stale"
	case nudDelay:
		return "delay"
	case nudProbe:
		return "probe"
	case nudFailed:
		return "failed"
	case nudNoARP:
		return "noarp"
	case nudPermanent:
		return "permanent"
	}
	return "none"
}

func neighOK(d *NeighSpec, got NeighInfo) bool {
	if d.Published {
		return got.Proxy
	}
	if got.Proxy {
		return false // a proxy entry the row no longer publishes
	}
	if got.Router != d.Router || got.Managed != d.Managed || got.ExtLearned != d.ExtLearned {
		return false
	}
	if d.Managed {
		return true // the kernel resolves it, and its address and state are the kernel's
	}
	if got.MAC != d.MAC {
		return false
	}
	switch d.State {
	case "permanent":
		return got.State == nudPermanent
	case "noarp":
		return got.State == nudNoARP
	}
	return got.State&(nudFailed|nudIncomplete) == 0 // ages by the kernel's rules, and that's fine
}

// Plan implements recon.Subsystem. It's pure.
func (s *Neighbours) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(NeighDesired)
	if actual == nil {
		var out []recon.Op
		for _, x := range d.Entries {
			out = append(out, recon.Op{Kind: "ensure", Object: x.Key(), Scope: scope(x.Iface), Impact: schema.Live, Data: neighAction{Do: "set", Spec: x}})
		}
		return out
	}
	a := actual.(*NeighActual)
	var out []recon.Op
	wanted := map[string]bool{}
	for i := range d.Entries {
		x := &d.Entries[i]
		wanted[x.Key()] = true
		if !a.Ifaces[x.Iface] {
			continue // reinstalled when it returns
		}
		got, there := a.Entries[x.Key()]
		if !there || !neighOK(x, got) {
			out = append(out, recon.Op{Kind: "create", Object: x.Key(), Scope: scope(x.Iface), Impact: schema.Live, Data: neighAction{Do: "set", Spec: *x}})
		}
	}
	keys := make([]string, 0, len(a.Owned))
	for k := range a.Owned {
		if !wanted[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, recon.Op{Kind: "remove", Object: k, Remove: true, Impact: schema.Live, Data: neighAction{Do: "remove", Key: k}})
	}
	return out
}

// Check implements recon.Subsystem.
func (s *Neighbours) Check(context.Context, []recon.Op) error { return nil }

// Verify implements recon.Subsystem.
func (s *Neighbours) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	got, err := s.Actual(ctx)
	if err != nil {
		return []recon.Drift{{Object: "neighbors", Field: "read", Want: "readable", Got: err.Error()}}
	}
	d := desired.(NeighDesired)
	a := got.(*NeighActual)
	var out []recon.Drift
	for i := range d.Entries {
		x := &d.Entries[i]
		if !a.Ifaces[x.Iface] {
			out = append(out, recon.Drift{Object: x.Key(), Field: "present", Want: "present", Got: "interface-missing"})
			continue
		}
		g, there := a.Entries[x.Key()]
		if !there || !neighOK(x, g) {
			out = append(out, recon.Drift{Object: x.Key(), Field: "present", Want: x.MAC + " " + x.State, Got: g.MAC + " " + strconv.Itoa(g.State)})
		}
	}
	return out
}

// lifetimesDiffer says whether an address's lifetimes need writing again. A configured one is set
// once, and runs out. One a runtime owner refreshes, as a lease's, is what's left now, so it's
// compared by when it ends, within a few seconds, and a renewal that moves the end writes it.
func lifetimesDiffer(o OwnedAddr, x *AddrSpec, elapsed time.Duration) bool {
	if !x.Refresh {
		return o.Preferred != x.Preferred || o.Valid != x.Valid
	}
	// What is left of each lifetime now, and whether it has an end.
	left := func(secs int64, gone time.Duration) (time.Duration, bool) {
		if secs < 0 {
			return 0, false
		}
		return time.Duration(secs)*time.Second - gone, true
	}
	far := func(a time.Duration, aok bool, b time.Duration, bok bool) bool {
		if !aok || !bok {
			return aok != bok
		}
		d := a - b
		return d > 3*time.Second || d < -3*time.Second
	}
	ov, ovok := left(o.Valid, elapsed)
	xv, xvok := left(x.Valid, 0)
	op, opok := left(o.Preferred, elapsed)
	xp, xpok := left(x.Preferred, 0)
	return far(ov, ovok, xv, xvok) || far(op, opok, xp, xpok)
}

// addrToSend gives the address an op would send and the interface it goes on, and false for an op
// that sends nothing now: its interface is not there yet, or has no IPv6 (D-73).
func addrToSend(a addrAction, links map[string]LinkInfo) (AddrSpec, LinkInfo, bool) {
	d := a.Spec
	l, ok := links[d.Iface]
	if !ok {
		return d, l, false // it's applied when the interface appears
	}
	if d.V6() && l.MTU < 1280 {
		return d, l, false // the kernel has no IPv6 there now. Restored when the MTU recovers (D-73)
	}
	if d.EUI64 {
		// A full apply's ensure hasn't had it filled in. The same MAC gives the same address.
		if addr, ok := eui64(d.Addr, l.MAC); ok {
			d.Addr = addr
		}
	}
	return d, l, true
}

// addrsToOwn is the record's entry for each address the ops will send, less those it already
// holds. An address with no end to its lifetime that is on record as it would be is left alone: the
// time it was recorded at means nothing for it, and writing the same entry again is a sync for
// nothing. now is the clock's own reading, with its monotonic part: a lifetime is judged against the
// kernel's clock, which a step of the wall clock doesn't move.
func addrsToOwn(ops []recon.Op, links map[string]LinkInfo, now time.Time, boot string, bootClock float64) map[string]OwnedAddr {
	out := map[string]OwnedAddr{}
	for _, op := range ops {
		a, ok := op.Data.(addrAction)
		if !ok {
			continue
		}
		switch a.Do {
		case "ensure", "add", "replace", "modify":
		default:
			continue
		}
		if d, _, send := addrToSend(a, links); send {
			out[d.Key()] = OwnedAddr{Preferred: d.Preferred, Valid: d.Valid, At: now, Boot: boot, BootClock: bootClock, Retried: a.Retry}
		}
	}
	return out
}
