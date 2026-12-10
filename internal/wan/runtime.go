// Package wan is what the WAN clients share at runtime: the hook socket their daemons report
// through, the prefix pools, and the dynamic layer that turns a lease or a session into rows
// and values the reconciler applies like any other, so a DHCP address, a PPP session's
// default route and a /64 taken from a delegated prefix all go through the one path that
// owns addresses and routes, and show as dynamic, with their owner named.
//
// Each client registers a Contributor. The layer is rebuilt every time compile's input is,
// from what the contributors hold then, so it's always a pure function of their state, and a
// client's event only has to update that state and Kick.
package wan

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/wan/hook"
	"flintwall.org/flintwall/internal/wan/pool"
)

// PoolPath is the /ipv6/pool object's path.
const PoolPath = "/ipv6/pool"

// Contributor adds what it knows to the dynamic layer.
type Contributor interface {
	Contribute(b *Build)
}

// Feeder feeds pools: a DHCPv6 client with a delegation. It gives each pool it feeds, by name,
// with Name, Prefix and lifetimes filled in. Length comes from the pool's config.
type Feeder interface {
	// Feeds keeps nothing from c, and changes no lease, unless running is set: c is then the config the
	// box runs (A-4000).
	Feeds(c *schema.Config, now time.Time, running bool) []pool.Pool
}

// Runtime is shared by every WAN client.
type Runtime struct {
	reg   *schema.Registry
	log   *slog.Logger
	now   func() time.Time
	Hooks *hook.Server
	// HookSocket is where the hook sends to, for daemons' environments.
	HookSocket string
	// HookPath is the hook program.
	HookPath string

	mu       sync.Mutex
	contribs []Contributor
	feeders  []Feeder
	kick     chan string
	publish  func(kind, detail string)
	prefixOn func(iface string) string
}

// New returns a runtime.
func New(reg *schema.Registry, log *slog.Logger, now func() time.Time) *Runtime {
	if log == nil {
		log = slog.Default()
	}
	if now == nil {
		now = time.Now
	}
	return &Runtime{reg: reg, log: log, now: now, Hooks: hook.NewServer(log), kick: make(chan string, 64)}
}

// Now is the runtime's clock.
func (r *Runtime) Now() time.Time { return r.now() }

// Log is the runtime's logger.
func (r *Runtime) Log() *slog.Logger { return r.log }

// Registry is the schema.
func (r *Runtime) Registry() *schema.Registry { return r.reg }

// Add registers a contributor, and a feeder if it is one.
func (r *Runtime) Add(c Contributor) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.contribs = append(r.contribs, c)
	if f, ok := c.(Feeder); ok {
		r.feeders = append(r.feeders, f)
	}
}

// AddFeeder registers a feeder that adds nothing else.
func (r *Runtime) AddFeeder(f Feeder) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.feeders = append(r.feeders, f)
}

// SetPublish says where events for the bus go.
func (r *Runtime) SetPublish(f func(kind, detail string)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.publish = f
}

// Publish sends an event to the bus, once there is one.
func (r *Runtime) Publish(kind, detail string) {
	r.mu.Lock()
	p := r.publish
	r.mu.Unlock()
	if p != nil {
		p(kind, detail)
	}
}

// SetPrefixOn says how to find the prefix delegated on an interface. The DHCPv6 client sets it.
func (r *Runtime) SetPrefixOn(f func(iface string) string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prefixOn = f
}

// PrefixOn is the prefix delegated on an interface now, or empty, for a PPP session's history.
func (r *Runtime) PrefixOn(iface string) string {
	r.mu.Lock()
	f := r.prefixOn
	r.mu.Unlock()
	if f == nil {
		return ""
	}
	return f(iface)
}

// Kick asks for a reconcile soon. It never blocks: a burst of kicks is one pass.
func (r *Runtime) Kick(cause string) {
	select {
	case r.kick <- cause:
	default:
	}
}

// Run serves the hook socket and turns kicks into reconciles, until ctx ends.
func (r *Runtime) Run(ctx context.Context, reconcile func(ctx context.Context, cause string) error) {
	go r.Hooks.Serve(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case cause := <-r.kick:
			// Let a burst settle: a PPP session coming up sends several hooks in a row.
			t := time.NewTimer(150 * time.Millisecond)
		settle:
			for {
				select {
				case <-ctx.Done():
					t.Stop()
					return
				case more := <-r.kick:
					if more != cause {
						cause = cause + ", " + more
						if len(cause) > 200 {
							cause = cause[:200]
						}
					}
				case <-t.C:
					break settle
				}
			}
			if err := reconcile(ctx, cause); err != nil && ctx.Err() == nil {
				r.log.Warn("reconcile after a WAN event", "cause", cause, "error", err)
			}
		}
	}
}

// Pools works out every pool's state for a config: static ones from it, and delegated ones
// from their feeders. It is a reader: the feeders keep nothing from c, which may be a candidate's
// (A-4000). The running config's pools are kept by the running layer's build.
func (r *Runtime) Pools(c *schema.Config) pool.Set {
	r.mu.Lock()
	feeders := append([]Feeder(nil), r.feeders...)
	r.mu.Unlock()
	return PoolsFor(c, feeders, r.now(), false)
}

// StalePrefixes is the delegated prefixes being deprecated now, and every prefix the pools hold
// or held, for RFC 7084 L-14's rule in the firewall.
func (r *Runtime) StalePrefixes(c *schema.Config) (stale, own []netip.Prefix) {
	now := r.now()
	pools := r.Pools(c)
	names := make([]string, 0, len(pools))
	for n := range pools {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p := pools[n]
		if p.Has() {
			own = append(own, p.Prefix)
		}
		for _, o := range p.Previous {
			if now.Before(o.Until) && o.Prefix != p.Prefix {
				stale = append(stale, o.Prefix)
				own = append(own, o.Prefix)
			}
		}
	}
	return stale, own
}

// PoolsFor is Pools, with the feeders given. running is the build's: see Feeder.
func PoolsFor(c *schema.Config, feeders []Feeder, now time.Time, running bool) pool.Set {
	out := pool.Set{}
	if c == nil {
		return out
	}
	for _, row := range c.Rows(PoolPath) {
		if row.Get("disabled").Bool() {
			continue // no pool: what takes from it waits, as for one that isn't there
		}
		name := row.Get("name").Str()
		p := pool.Pool{Name: name, Length: 64, Usable: true}
		if v := row.Get("prefix-length"); !v.IsZero() {
			p.Length = int(v.Int())
		}
		if s := row.Get("prefix").Str(); s != "" {
			if pr, err := netip.ParsePrefix(s); err == nil {
				p.Prefix = pr.Masked()
			}
		} else {
			p.Dynamic = true
		}
		out[name] = p
	}
	for _, f := range feeders {
		for _, fed := range f.Feeds(c, now, running) {
			have, ok := out[fed.Name]
			if !ok || !have.Dynamic {
				continue // a static pool has its prefix from config, and validation says so
			}
			fed.Length = have.Length
			fed.Dynamic = true
			out[fed.Name] = fed
		}
	}
	return out
}

// Layer builds the dynamic layer for a config. It never fails: a contributor's value that
// doesn't fit its field is logged and left out. running says c is the config the box runs (the
// engine's Effective.Running): without it no contributor keeps anything from c or acts on it, as c may
// be a dry run's, a lockout check's or a view's (A-3940, A-4000).
func (r *Runtime) Layer(c *schema.Config, ids map[schema.PoolName]map[string]uint32, running bool) schema.Layer {
	r.mu.Lock()
	contribs := append([]Contributor(nil), r.contribs...)
	feeders := append([]Feeder(nil), r.feeders...)
	r.mu.Unlock()
	b := &Build{Config: c, IDs: ids, Now: r.now(), Running: running, reg: r.reg,
		layer: schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{}, Rows: map[schema.RowKey]schema.Row{}, RowOwners: map[schema.RowKey]string{}}}
	b.Pools = PoolsFor(c, feeders, b.Now, running)
	for _, k := range contribs {
		k.Contribute(b)
	}
	for _, e := range b.errs {
		r.log.Warn("dynamic layer", "error", e)
	}
	return b.layer
}

// Build is one rebuild of the layer.
type Build struct {
	Config *schema.Config
	IDs    map[schema.PoolName]map[string]uint32
	Pools  pool.Set
	Now    time.Time
	// Running says Config is the config the box runs. A contributor keeps what it learns from the
	// build (an alarm's input, the facts a lease event is checked against) only when it is set, and
	// never changes a lease while building (A-4000).
	Running bool
	reg     *schema.Registry
	layer   schema.Layer
	errs    []error
}

// Row publishes a row, with its fields in their input form. The id is the row's own, which
// has to be stable for as long as the row means the same thing, so a pass doesn't see it as
// removed and added again.
func (b *Build) Row(path, id, owner string, fields map[string]any) {
	o := b.reg.Object(path)
	if o == nil {
		b.errs = append(b.errs, fmt.Errorf("no object %s", path))
		return
	}
	row := schema.NewRow(id, "")
	names := make([]string, 0, len(fields))
	for n := range fields {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		f := o.Field(n)
		if f == nil {
			b.errs = append(b.errs, fmt.Errorf("%s has no field %s", path, n))
			return
		}
		if fields[n] == nil {
			continue
		}
		v, err := f.Type.Normalize(fields[n])
		if err != nil {
			b.errs = append(b.errs, fmt.Errorf("%s %s %s=%v: %w", path, id, n, fields[n], err))
			return
		}
		row = row.With(n, v)
	}
	k := schema.RowKey{Path: path, ID: id}
	b.layer.Rows[k] = row
	b.layer.RowOwners[k] = owner
}

// Set puts one value over a row's, from the config or published.
func (b *Build) Set(path, id, owner, field string, value any) {
	o := b.reg.Object(path)
	if o == nil {
		b.errs = append(b.errs, fmt.Errorf("no object %s", path))
		return
	}
	f := o.Field(field)
	if f == nil {
		b.errs = append(b.errs, fmt.Errorf("%s has no field %s", path, field))
		return
	}
	var v schema.Value
	if value != nil {
		var err error
		if v, err = f.Type.Normalize(value); err != nil {
			b.errs = append(b.errs, fmt.Errorf("%s %s %s=%v: %w", path, id, field, value, err))
			return
		}
	}
	k := schema.RowKey{Path: path, ID: id}
	if b.layer.Fields[k] == nil {
		b.layer.Fields[k] = map[string]schema.LayerValue{}
	}
	b.layer.Fields[k][field] = schema.LayerValue{Value: v, Owner: owner}
}

// Errorf records a problem a contributor found, for the log.
func (b *Build) Errorf(format string, args ...any) {
	b.errs = append(b.errs, fmt.Errorf(format, args...))
}

// Registry is the schema the layer is built against.
func (b *Build) Registry() *schema.Registry { return b.reg }
