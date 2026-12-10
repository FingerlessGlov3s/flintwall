// Package table is the port-mapping addon's mappings for one instance, apart from the protocols
// and the box, so it runs on a fake clock: who may map what (a device only itself, within its
// quota and the total, by the operator's rules, never a wildcard or a port that's taken), for how
// long (min-lifetime to max-lifetime), and when a mapping ends (its lifetime, its device's lease, or
// its address gone from the neighbour table for stale-after). RFC 6886, RFC 6887 and the M9 audit's
// port-mapping rows.
package table

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Code is why a request was refused, named after PCP's result codes; NAT-PMP's are mapped from
// them.
type Code int

const (
	OK              Code = 0
	NotAuthorized   Code = 2  // a rule, a wildcard, a low port, or a device outside what's served
	NetworkFailure  Code = 7  // no usable external address, or a private one not allowed
	NoResources     Code = 8  // the instance's total is reached
	UnsuppProtocol  Code = 9  // not TCP or UDP
	UserExQuota     Code = 10 // the device's quota is reached
	CannotProvide   Code = 11 // the port asked for is taken and PREFER_FAILURE was set
	AddressMismatch Code = 12 // a request for another device's address
)

// Settings are an instance's, from its row.
type Settings struct {
	MinLifetime, MaxLifetime time.Duration
	StaleAfter               time.Duration
	MaxPerDevice, MaxTotal   int
	// ChangesPerMinute paces one device: each new mapping and each delete is a write to the box, so a
	// device that makes and deletes mappings fast would hold the addon's whole write rate and starve the
	// rest. It may make MaxPerDevice+4 changes at once, then this many a minute. 0 is no pacing.
	ChangesPerMinute int
	// TotalChangesPerMinute paces every device together: a device's own allowance is kept for its
	// source address, so one that sends from many addresses has a full one for each. 0 is no pacing. The
	// burst is a minute of it.
	TotalChangesPerMinute int
	AllowLowPorts    bool
	// IPv6Pinholes lets devices open IPv6 pinholes, by PCP or UPnP. Off until turned on (A-334).
	IPv6Pinholes bool
	// Served are the prefixes of the interfaces served: a device outside them maps nothing.
	Served []netip.Prefix
	// Rules are the operator's, in order: the first that matches decides.
	Rules []Rule
	// Taken are ports nothing may map, by "tcp/51820": the box's own listeners and the operator's
	// reserved ports.
	Taken map[string]bool
}

// Defaults are the audit's: lifetimes 120 s to 2 h, stale after 10 minutes.
func Defaults() Settings {
	return Settings{MinLifetime: 120 * time.Second, MaxLifetime: 2 * time.Hour, StaleAfter: 10 * time.Minute, MaxPerDevice: 16, MaxTotal: 256, ChangesPerMinute: 60, TotalChangesPerMinute: 600}
}

// Rule is one allow or deny line: devices in Addresses, external and internal port ranges.
type Rule struct {
	Allow     bool
	Addresses []netip.Prefix // none: any device
	External  PortRange
	Internal  PortRange
	Name      string
}

// PortRange is lo-hi, both included. The zero range is every port.
type PortRange struct{ Lo, Hi uint16 }

func (r PortRange) has(p uint16) bool { return r.Lo == 0 && r.Hi == 0 || p >= r.Lo && p <= r.Hi }

// ParseRange reads "1024-65535" or "80".
func ParseRange(s string) (PortRange, error) {
	if s == "" {
		return PortRange{}, nil
	}
	lo, hi, ok := strings.Cut(s, "-")
	if !ok {
		hi = lo
	}
	a, err1 := strconv.ParseUint(lo, 10, 16)
	b, err2 := strconv.ParseUint(hi, 10, 16)
	if err1 != nil || err2 != nil || a == 0 || a > b {
		return PortRange{}, fmt.Errorf("%q isn't a port range: lo-hi, 1 to 65535", s)
	}
	return PortRange{uint16(a), uint16(b)}, nil
}

// Mapping is one.
type Mapping struct {
	Proto        string     `json:"proto"` // tcp or udp
	Internal     netip.Addr `json:"internal"`
	InternalPort uint16     `json:"internal-port"`
	// ExternalPort is what's mapped from outside. On IPv6 a pinhole: the internal port itself.
	ExternalPort uint16    `json:"external-port"`
	Expires      time.Time `json:"expires"`
	Via          string    `json:"via"` // nat-pmp or pcp
	Description  string    `json:"description,omitempty"`
	Nonce        string    `json:"nonce,omitempty"` // PCP's, hex
	// Published is the port map entry's id once it's in the box.
	Published string `json:"published,omitempty"`
}

// Key is what makes a mapping the same one asked for again: protocol, device and internal port.
func (m Mapping) Key() string {
	return m.Proto + " " + netip.AddrPortFrom(m.Internal, m.InternalPort).String()
}

func (m Mapping) ext() string { return extKey(m.Proto, m.Internal.Is6(), m.Internal, m.ExternalPort) }

// extKey is what two mappings mustn't share: an IPv4 external port, or an IPv6 pinhole's address
// and port.
func extKey(proto string, v6 bool, a netip.Addr, port uint16) string {
	if v6 {
		return fmt.Sprintf("%s v6 %s", proto, netip.AddrPortFrom(a, port))
	}
	return fmt.Sprintf("%s v4 %d", proto, port)
}

// Request is a device asking.
type Request struct {
	Proto string
	// Source is the packet's source address; Internal the address the device asks for, which must
	// be the same (PCP's client address, or NAT-PMP's source).
	Source, Internal  netip.Addr
	InternalPort      uint16
	SuggestedExternal uint16
	Lifetime          time.Duration
	PreferFailure     bool
	Via, Description  string
	Nonce             string
}

// Table holds an instance's mappings.
type Table struct {
	S        Settings
	Mappings map[string]*Mapping // by Key
	// LastSeen is when each device's address was last in the neighbour table.
	LastSeen map[string]time.Time
	// Rand picks a free port; tests replace it.
	Rand func(n int) int
	// changes is each device's allowance of changes, refilled with time.
	changes map[netip.Addr]*allowance
	// all is the allowance of every device together.
	all *allowance
}

type allowance struct {
	tokens float64
	last   time.Time
}

// maxPaced bounds how many devices' allowances are kept; the full ones, which a device that has stopped
// asking has, are dropped first.
const maxPaced = 4096

// paceAll spends one change of the instance's allowance for every device together, and then one of the
// device's; a device refused its own gives the first back.
func (t *Table) paceAll(dev netip.Addr, now time.Time) bool {
	if n := t.S.TotalChangesPerMinute; n > 0 {
		burst, rate := float64(n), float64(n)/60
		if t.all == nil {
			t.all = &allowance{tokens: burst, last: now}
		}
		if d := now.Sub(t.all.last).Seconds(); d > 0 {
			t.all.tokens = min(burst, t.all.tokens+d*rate)
			t.all.last = now
		}
		if t.all.tokens < 1 {
			return false
		}
		t.all.tokens--
		if !t.pace(dev, now) {
			t.all.tokens++
			return false
		}
		return true
	}
	return t.pace(dev, now)
}

// pace spends one change of a device's, and says whether it had one.
func (t *Table) pace(dev netip.Addr, now time.Time) bool {
	if t.S.ChangesPerMinute <= 0 {
		return true
	}
	burst := float64(t.S.MaxPerDevice + 4)
	rate := float64(t.S.ChangesPerMinute) / 60
	a := t.changes[dev]
	if a == nil {
		if t.changes == nil {
			t.changes = map[netip.Addr]*allowance{}
		}
		if len(t.changes) >= maxPaced {
			for k, o := range t.changes {
				if o.tokens+now.Sub(o.last).Seconds()*rate >= burst {
					delete(t.changes, k)
				}
			}
			if len(t.changes) >= maxPaced {
				return false // every one of them is busy: nothing more is taken from a new device now
			}
		}
		a = &allowance{tokens: burst, last: now}
		t.changes[dev] = a
	}
	if d := now.Sub(a.last).Seconds(); d > 0 {
		a.tokens = min(burst, a.tokens+d*rate)
		a.last = now
	}
	if a.tokens < 1 {
		return false
	}
	a.tokens--
	return true
}

// New makes an empty table.
func New(s Settings) *Table {
	return &Table{S: s, Mappings: map[string]*Mapping{}, LastSeen: map[string]time.Time{}, Rand: rand.IntN}
}

func (t *Table) served(a netip.Addr) bool {
	for _, p := range t.S.Served {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// allowed runs the rules for a device and its ports.
func (t *Table) allowed(dev netip.Addr, ext, in uint16) bool {
	for _, r := range t.S.Rules {
		match := len(r.Addresses) == 0
		for _, p := range r.Addresses {
			if p.Contains(dev) {
				match = true
			}
		}
		if match && r.External.has(ext) && r.Internal.has(in) {
			return r.Allow
		}
	}
	return ext >= 1024 || t.S.AllowLowPorts
}

func (t *Table) count(dev netip.Addr) int {
	n := 0
	for _, m := range t.Mappings {
		if m.Internal == dev {
			n++
		}
	}
	return n
}

func (t *Table) used(proto string, v6 bool, a netip.Addr, port uint16, except string) bool {
	if t.S.Taken[proto+"/"+strconv.Itoa(int(port))] {
		return true
	}
	k := extKey(proto, v6, a, port)
	for key, m := range t.Mappings {
		if key != except && m.ext() == k {
			return true
		}
	}
	return false
}

// Map makes or refreshes a mapping, or with a zero lifetime deletes it. It returns the mapping as
// assigned and OK, or why not.
func (t *Table) Map(r Request, now time.Time) (Mapping, Code) {
	if r.Proto != "tcp" && r.Proto != "udp" {
		return Mapping{}, UnsuppProtocol
	}
	if r.Internal != r.Source {
		return Mapping{}, AddressMismatch
	}
	dev := r.Source
	if !t.served(dev) {
		return Mapping{}, NotAuthorized
	}
	if dev.Is6() && (!dev.IsGlobalUnicast() || dev.IsPrivate()) {
		// A pinhole to a ULA or link-local address opens nothing anyone outside reaches.
		return Mapping{}, NotAuthorized
	}
	if dev.Is6() && !t.S.IPv6Pinholes && r.Lifetime != 0 {
		return Mapping{}, NotAuthorized // pinholes are off (A-334)
	}
	key := Mapping{Proto: r.Proto, Internal: dev, InternalPort: r.InternalPort}.Key()
	if m, ok := t.Mappings[key]; ok && m.Nonce != "" && (r.Via != "pcp" || m.Nonce != r.Nonce) {
		// RFC 6887 11.2 and 15: a request for a mapping with another nonce changes nothing, so a host that
		// can forge the device's address but has not seen its nonce can neither extend nor delete it. A
		// request by another protocol has no nonce at all, and changes a PCP mapping no more than a wrong
		// one does.
		return Mapping{}, NotAuthorized
	}
	if r.Lifetime == 0 {
		if m, ok := t.Mappings[key]; ok {
			delete(t.Mappings, key)
			return *m, OK
		}
		return Mapping{Proto: r.Proto, Internal: dev, InternalPort: r.InternalPort}, OK
	}
	if r.InternalPort == 0 {
		return Mapping{}, NotAuthorized // a wildcard: every port
	}
	life := min(max(r.Lifetime, t.S.MinLifetime), t.S.MaxLifetime)
	if m, ok := t.Mappings[key]; ok {
		if t.S.Taken[m.Proto+"/"+strconv.Itoa(int(m.ExternalPort))] {
			// A refresh is not a way to keep a port the box's own listener has come to.
			delete(t.Mappings, key)
			return Mapping{}, CannotProvide
		}
		m.Expires = now.Add(life)
		if r.Description != "" {
			m.Description = r.Description
		}
		m.Nonce = r.Nonce
		return *m, OK
	}
	if t.S.MaxPerDevice > 0 && t.count(dev) >= t.S.MaxPerDevice {
		return Mapping{}, UserExQuota
	}
	if t.S.MaxTotal > 0 && len(t.Mappings) >= t.S.MaxTotal {
		return Mapping{}, NoResources
	}
	// A new mapping is a write to the box, and so is its delete later, which a device cannot make without
	// a mapping first: pacing the new ones paces both.
	if !t.paceAll(dev, now) {
		return Mapping{}, NoResources
	}
	m := Mapping{Proto: r.Proto, Internal: dev, InternalPort: r.InternalPort, Expires: now.Add(life), Via: r.Via, Description: r.Description, Nonce: r.Nonce}
	if dev.Is6() {
		// A pinhole is the device's own port: nothing translates IPv6.
		m.ExternalPort = r.InternalPort
		if !t.allowed(dev, m.ExternalPort, r.InternalPort) {
			return Mapping{}, NotAuthorized
		}
		if t.used(r.Proto, true, dev, m.ExternalPort, "") {
			return Mapping{}, CannotProvide
		}
	} else {
		want := r.SuggestedExternal
		if want == 0 {
			want = r.InternalPort
		}
		ok := !t.used(r.Proto, false, dev, want, "") && t.allowed(dev, want, r.InternalPort)
		if !ok && r.PreferFailure {
			if !t.allowed(dev, want, r.InternalPort) {
				return Mapping{}, NotAuthorized
			}
			return Mapping{}, CannotProvide
		}
		if !ok {
			// Another port, as RFC 6886 3.3 and RFC 6887 11.3 allow.
			want = 0
			for i := 0; i < 64; i++ {
				p := uint16(1024 + t.Rand(65536-1024))
				if !t.used(r.Proto, false, dev, p, "") && t.allowed(dev, p, r.InternalPort) {
					want = p
					break
				}
			}
			if want == 0 {
				return Mapping{}, NotAuthorized
			}
		}
		m.ExternalPort = want
	}
	t.Mappings[key] = &m
	return m, OK
}

// DeleteAll removes a device's mappings of a protocol, as NAT-PMP's delete with internal port 0
// asks. Only its own.
//
// A nonce (PCP's delete of every mapping of a protocol) leaves alone a mapping made with another
// nonce; "" is NAT-PMP's and UPnP's, which have none, and leaves alone every mapping PCP made.
func (t *Table) DeleteAll(dev netip.Addr, proto, nonce string) []Mapping {
	var out []Mapping
	for k, m := range t.Mappings {
		if m.Internal == dev && m.Proto == proto && (m.Nonce == "" || m.Nonce == nonce) {
			out = append(out, *m)
			delete(t.Mappings, k)
		}
	}
	return out
}

// Of lists a device's mappings, which is all a device may see.
func (t *Table) Of(dev netip.Addr) []Mapping {
	var out []Mapping
	for _, m := range t.Mappings {
		if m.Internal == dev {
			out = append(out, *m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}

// Seen records the devices in the neighbour table now, and the leases there are: a device with a
// lease is kept while the lease is, and one that's in the neighbour table is seen now.
//
// Only a device with a mapping is kept: the neighbour table is every address on every interface, and
// a device that makes entries come and go would otherwise fill the addon's memory.
func (t *Table) Seen(neighbours []netip.Addr, now time.Time) {
	has := map[netip.Addr]bool{}
	for _, m := range t.Mappings {
		has[m.Internal] = true
	}
	for _, a := range neighbours {
		if has[a.Unmap().WithZone("")] {
			t.LastSeen[a.String()] = now
		}
	}
}

// Touch counts every device with a mapping as seen now, for when the neighbour table isn't known:
// the event connection is down, so its absence says nothing, and lifetimes still end mappings.
func (t *Table) Touch(now time.Time) {
	for _, m := range t.Mappings {
		t.LastSeen[m.Internal.String()] = now
	}
}

// Expire removes what's ended at now: a lifetime run out, a device gone from the neighbour table
// for stale-after, or (with leases known) a device whose lease ended. It returns what it removed.
func (t *Table) Expire(now time.Time, leases map[string]bool) []Mapping {
	var out []Mapping
	defer func() {
		// A device with no mapping left has nothing to be stale for.
		held := map[string]bool{}
		for _, m := range t.Mappings {
			held[m.Internal.String()] = true
		}
		for k := range t.LastSeen {
			if !held[k] {
				delete(t.LastSeen, k)
			}
		}
	}()
	for k, m := range t.Mappings {
		dev := m.Internal.String()
		seen, ok := t.LastSeen[dev]
		gone := !now.Before(m.Expires)
		if t.S.StaleAfter > 0 {
			if !ok {
				t.LastSeen[dev] = now // first look: from now
			} else if now.Sub(seen) >= t.S.StaleAfter {
				gone = true
			}
		}
		if leases != nil && m.Internal.Is4() {
			if had, known := leases[dev]; known && !had {
				gone = true
			}
		}
		if gone {
			out = append(out, *m)
			delete(t.Mappings, k)
		}
	}
	return out
}

// EndTaken removes the mappings whose external port is now in Taken (the box's own listener has come to
// it, or the operator reserved it) and returns them, for the port is one the box's service answers on,
// not the device's, however long the device has kept the mapping up.
func (t *Table) EndTaken() []Mapping {
	var out []Mapping
	for k, m := range t.Mappings {
		if t.S.Taken[m.Proto+"/"+strconv.Itoa(int(m.ExternalPort))] {
			out = append(out, *m)
			delete(t.Mappings, k)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}
