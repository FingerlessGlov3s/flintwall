package lldp

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/liveaddr"
	"flintwall.org/flintwall/internal/schema/services"
)

// SubOptions say where the subsystem gets what the box has.
type SubOptions struct {
	Engine Options
	// Version is the image's version, for the System Description.
	Version string
	// Ports lists the physical Ethernet ports. Exists says whether an interface is there now.
	Ports  func() []string
	Exists func(name string) bool
}

// Subsystem applies /system/lldp.
type Subsystem struct {
	o    SubOptions
	e    *Engine
	// last is the config of the last Plan: written on the pass's goroutine and read by a request's, so it
	// is held by a pointer swapped atomically and never changed once stored.
	last atomic.Pointer[map[string]PortConfig]
}

// New makes the subsystem and its engine.
func New(o SubOptions) *Subsystem {
	if o.Engine.Open == nil {
		o.Engine.Open = Open
	}
	if o.Engine.Chassis == nil {
		o.Engine.Chassis = ChassisMAC
	}
	if o.Ports == nil {
		o.Ports = PhysicalPorts
	}
	if o.Exists == nil {
		o.Exists = func(n string) bool { _, err := net.InterfaceByName(n); return err == nil }
	}
	return &Subsystem{o: o, e: NewEngine(o.Engine)}
}

// Engine is the subsystem's engine.
func (s *Subsystem) Engine() *Engine { return s.e }

// Close ends every port, each with its shutdown frame.
func (s *Subsystem) Close() { s.e.Close() }

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "lldp" }

// DependsOn implements recon.Subsystem: after the interfaces exist, and the firewall's zones are known.
func (s *Subsystem) DependsOn() []string { return []string{"links"} }

func strs(v schema.Value) []string {
	var out []string
	for _, it := range v.Items() {
		out = append(out, it.Str())
	}
	return out
}

// Desired implements recon.Subsystem: each port with the mode and fields it is to run with.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	c := e.Config
	set := map[string]bool{}
	for _, n := range s.o.Ports() {
		set[n] = true
	}
	for _, r := range c.Rows("/interface/ethernet") {
		n := r.Get("name").Str()
		if n == "" {
			n = r.Get("default-name").Str()
		}
		set[n] = true
	}
	for _, b := range c.Rows("/interface/bond") {
		for _, m := range b.Get("slaves").Items() {
			set[m.Str()] = true
		}
	}
	// An interface a row names is a port too, whatever the box's sysfs says of it, unless it is a bond
	// (its members are) or something a row may not name (E-LLDP-2).
	bonds := map[string]bool{}
	for _, b := range c.Rows("/interface/bond") {
		bonds[b.Get("name").Str()] = true
	}
	for _, r := range c.Rows(services.LLDPPath) {
		if n := r.Get("interface").Str(); !bonds[n] {
			set[n] = true
		}
	}
	defInterval, defHold := 30, 4
	sysName := ""
	if r, ok := c.Row(services.LLDPSettingsPath, schema.SingletonID); ok {
		if v := r.Get("tx-interval"); !v.IsZero() {
			defInterval = int(v.Int())
		}
		if v := r.Get("tx-hold"); !v.IsZero() {
			defHold = int(v.Int())
		}
		sysName = r.Get("system-name").Str()
	}
	if sysName == "" {
		sysName = "flintwall"
		if r, ok := c.Row("/system/identity", schema.SingletonID); ok && r.Get("name").Str() != "" {
			sysName = r.Get("name").Str()
		}
	}
	bridgePorts := map[string]bool{}
	for _, r := range c.Rows("/interface/bridge/port") {
		bridgePorts[r.Get("interface").Str()] = true
	}
	out := map[string]PortConfig{}
	for name := range set {
		if !s.o.Exists(name) {
			continue
		}
		mode, why := services.PortMode(c, name)
		cfg := PortConfig{Name: name, Mode: mode, Why: why, Interval: defInterval, Hold: defHold, SysName: sysName,
			SysDesc: "Flintwall " + s.o.Version, PortIDSubtype: "interface-name", Bridge: bridgePorts[name]}
		if r, ok := services.Row(c, name); ok {
			if v := r.Get("tx-interval"); !v.IsZero() {
				cfg.Interval = int(v.Int())
			}
			if v := r.Get("tx-hold"); !v.IsZero() {
				cfg.Hold = int(v.Int())
			}
			if v := r.Get("system-description").Str(); v != "" {
				cfg.SysDesc = v
			}
			cfg.PortDesc = r.Get("port-description").Str()
			if v := r.Get("port-id-subtype").Str(); v != "" {
				cfg.PortIDSubtype = v
			}
			cfg.Mgmt = mgmtAddresses(e, strs(r.Get("advertise-mgmt-address")))
		}
		out[name] = cfg
	}
	return out, nil
}

// mgmtAddresses turns the row's entries into the box's addresses: an address as it is, an interface as
// the global addresses it has now: a pool's row once the pool has its piece, and no disabled row.
func mgmtAddresses(e *schema.Effective,entries []string) []netip.Addr {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	add := func(a netip.Addr) {
		a = a.Unmap()
		if a.IsValid() && !a.IsLinkLocalUnicast() && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	for _, v := range entries {
		if a, err := netip.ParseAddr(v); err == nil {
			add(a)
			continue
		}
		name, _, _ := strings.Cut(strings.Trim(v, "<>"), "@")
		for _, p := range liveaddr.Prefixes(e, name) {
			add(p.Addr())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

// running is the desired ports that should have a socket: those not disabled.
func running(want map[string]PortConfig) map[string]PortConfig {
	out := map[string]PortConfig{}
	for n, c := range want {
		if c.Mode != "no" && c.Mode != "" {
			out[n] = c
		}
	}
	return out
}

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(context.Context) (recon.State, error) { return s.e.Running(), nil }

func same(a, b map[string]PortConfig) bool {
	if len(a) != len(b) {
		return false
	}
	for n, c := range a {
		o, ok := b[n]
		if !ok || !sameConfig(c, o) {
			return false
		}
	}
	return true
}

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	want := desired.(map[string]PortConfig)
	s.last.Store(&want)
	if actual != nil && same(running(want), actual.(map[string]PortConfig)) {
		return nil
	}
	return []recon.Op{{Kind: "update", Object: "lldp", Detail: fmt.Sprintf("%d ports", len(running(want))), Impact: schema.Live, Data: want}}
}

// Check implements recon.Subsystem.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem. A port that can't be opened is shown in its view and retried by the
// next pass; the others go on.
func (s *Subsystem) Apply(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		s.e.Apply(op.Data.(map[string]PortConfig))
	}
	return nil
}

// Verify implements recon.Subsystem: a port that should run and does not is drift, so the next pass
// tries it again.
func (s *Subsystem) Verify(_ context.Context, desired recon.State) []recon.Drift {
	s.e.Table.Sweep(time.Now())
	want := running(desired.(map[string]PortConfig))
	got := s.e.Running()
	var out []recon.Drift
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		g, ok := got[n]
		switch {
		case !ok:
			why := s.e.Failed()[n]
			if why == "" {
				why = "not running"
			}
			out = append(out, recon.Drift{Object: "lldp " + n, Field: "socket", Want: want[n].Mode, Got: why})
		case !sameConfig(g, want[n]):
			out = append(out, recon.Drift{Object: "lldp " + n, Field: "config", Want: "as committed", Got: "different"})
		}
	}
	return out
}

// ViewPaths implements recon.ViewSource.
func (s *Subsystem) ViewPaths() []string {
	return []string{services.LLDPNeighborPath, services.LLDPPortPath}
}

func capNames(v uint16) []string {
	out := []string{}
	for _, c := range []struct {
		bit  uint16
		name string
	}{{1, "other"}, {2, "repeater"}, {4, "bridge"}, {8, "wlan-ap"}, {16, "router"}, {32, "telephone"}, {64, "docsis"}, {128, "station"}} {
		if v&c.bit != 0 {
			out = append(out, c.name)
		}
	}
	return out
}

// View implements recon.ViewSource.
func (s *Subsystem) View(_ context.Context, path string, q map[string]string) ([]map[string]any, error) {
	s.e.Table.Sweep(time.Now())
	switch path {
	case services.LLDPNeighborPath:
		out := []map[string]any{}
		for _, n := range s.e.Table.Neighbors() {
			if want := q["interface"]; want != "" && want != n.Port {
				continue
			}
			f := n.Frame
			mg := []string{}
			for _, a := range f.Mgmt {
				mg = append(mg, a.String())
			}
			out = append(out, map[string]any{
				"id": n.Port + "/" + f.Chassis.key() + "/" + f.Port.key(), "interface": n.Port, "chassis-id": f.Chassis.ChassisString(), "port-id": f.Port.PortString(),
				"system-name": Escape(string(f.SysName)), "system-description": Escape(string(f.SysDesc)), "port-description": Escape(string(f.PortDesc)),
				"capabilities": capNames(f.Caps), "enabled-capabilities": capNames(f.Enabled), "mgmt-address": mg, "ttl": int(f.TTL),
				"last-seen": n.LastSeen.UTC().Format(time.RFC3339), "expires": n.Expires.UTC().Format(time.RFC3339),
				"port-vlan-id": int(f.PVID), "mac-phy": f.MACPHY, "max-frame-size": int(f.MaxFrame), "unknown-tlvs": f.Unknown,
			})
		}
		return out, nil
	case services.LLDPPortPath:
		seen := map[string]bool{}
		out := []map[string]any{}
		row := func(v PortView) {
			seen[v.Name] = true
			out = append(out, map[string]any{"id": v.Name, "interface": v.Name, "mode": v.Mode, "why": v.Why, "state": v.State, "sending-as": v.Sending,
				"frames-sent": int(v.Counters.Sent), "frames-received": int(v.Counters.Received), "frames-discarded": int(v.Counters.Discarded),
				"tlvs-discarded": int(v.Counters.TLVsDiscarded), "neighbors-aged-out": int(v.Counters.AgedOut), "too-many-neighbors": int(v.Counters.TooMany),
				"rate-limited": int(v.Counters.RateLimited), "frames-not-sent": int(v.Counters.NotSent), "last-send-error": v.SendErr})
		}
		last := map[string]PortConfig{}
		if p := s.last.Load(); p != nil {
			last = *p
		}
		views := s.e.Ports()
		for _, v := range views {
			if v.Mode == "" {
				if c, ok := last[v.Name]; ok {
					v.Mode, v.Why = c.Mode, c.Why
				}
			}
			row(v)
		}
		names := make([]string, 0, len(last))
		for n := range last {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if !seen[n] {
				c := last[n]
				row(PortView{Name: n, Mode: c.Mode, Why: c.Why, State: "off", Counters: s.e.Table.Counters(n)})
			}
		}
		return out, nil
	}
	return nil, recon.ErrNoAction
}
