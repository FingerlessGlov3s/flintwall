package ra

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/nd"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/wan"
)

// Options say where things are.
type Options struct {
	Root   string // the state dataset: what's deprecating is kept here
	RunDir string // radvd.conf, its pid file and its log
	Radvd  string // the program
	User   string // radvd drops to this user. Empty keeps it root
	Log    *slog.Logger
	// Proc runs and signals radvd. Tests replace it.
	Proc Proc
	// OnExit is told when radvd stops by itself, so it can be started again at once.
	OnExit func()
	// Default6 says whether a table has a usable IPv6 default route, and through what. Tests
	// replace it.
	Default6 func(table uint32) (bool, string)
}

// Proc is radvd as a process.
type Proc interface {
	// Running says whether radvd is up, with its pid.
	Running() (int, bool)
	// Start runs radvd on a config file.
	Start(conf string) error
	// Reload has it reread its config.
	Reload() error
	// Stop ends it.
	Stop() error
	// Test checks a config file, as radvd --configtest does.
	Test(ctx context.Context, conf string) error
}

// Subsystem is the router advertisement subsystem.
type Subsystem struct {
	o   Options
	rt  *wan.Runtime
	dir *store.Dir

	mu   sync.Mutex
	rec  Record
	snap *Snapshot
	last Desired // the last Desired worked out, for status
	mon  *monitor
}

const recordFile = "ra.json"

// New returns the subsystem.
func New(rt *wan.Runtime, o Options) (*Subsystem, error) {
	dir, err := store.OpenDir(filepath.Join(o.Root, "ra"))
	if err != nil {
		return nil, err
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	s := &Subsystem{o: o, rt: rt, dir: dir}
	if _, err := dir.Load(recordFile, &s.rec); err != nil {
		return nil, err
	}
	if s.o.OnExit == nil && rt != nil {
		s.o.OnExit = func() { rt.Kick("radvd stopped") }
	}
	if s.o.Default6 == nil {
		s.o.Default6 = default6
	}
	if s.o.Proc == nil {
		s.o.Proc = newProc(s.o)
	}
	s.mon = newMonitor()
	return s, nil
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "radvd" }

// DependsOn implements recon.Subsystem: a prefix is advertised once its address is there.
func (s *Subsystem) DependsOn() []string { return []string{"addresses"} }

func (s *Subsystem) now() time.Time {
	if s.rt != nil {
		return s.rt.Now()
	}
	return time.Now()
}

// Prepare implements recon.Preparer: the pools as they are now, so Desired stays pure. A candidate's
// Desired works its own out, and leaves the running config's (A-4005).
func (s *Subsystem) Prepare(_ context.Context, e *schema.Effective) {
	if !e.Running {
		return
	}
	snap := s.snapshot(e)
	s.mu.Lock()
	s.snap = &snap
	s.mu.Unlock()
}

func (s *Subsystem) snapshot(e *schema.Effective) Snapshot {
	snap := Snapshot{Now: s.now()}
	if s.rt != nil {
		snap.Pools = s.rt.Pools(e.Config)
		snap.Pieces = wan.Pieces(e.Config, e.IDs, snap.Pools)
	}
	snap.Defaults = map[string]DefaultRoute{}
	for _, r := range e.Rows(nd.NDPath) {
		if !r.Enabled() || r.Get("default-router").Str() != "auto" {
			continue
		}
		iface := r.Get("interface").Str()
		var pfx []netip.Prefix
		for _, a := range ipfam.EffAddresses(e) {
			if p, err := netip.ParsePrefix(a.Get("address").Str()); err == nil && a.Enabled() && a.Get("interface").Str() == iface && p.Addr().Is6() && !waitsForPool(a) {
				pfx = append(pfx, p.Masked())
			}
		}
		num, name, ok := TableNumber(e, LANTable(e, iface, pfx))
		dr := DefaultRoute{Table: name, Detail: "none"}
		if ok && s.o.Default6 != nil {
			dr.Has, dr.Detail = s.o.Default6(num)
		}
		snap.Defaults[iface] = dr
	}
	return snap
}

// Desired implements recon.Subsystem.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	var snap *Snapshot
	if e.Running {
		s.mu.Lock()
		snap = s.snap
		s.mu.Unlock()
	}
	if snap == nil {
		x := s.snapshot(e)
		snap = &x
	}
	d := Build(e, *snap)
	if e.Running {
		// Status reads the running config's advertisements alone (A-4005).
		s.mu.Lock()
		s.last = d
		s.mu.Unlock()
	}
	return &want{D: d, Now: snap.Now}, nil
}

type want struct {
	D   Desired
	Now time.Time
}

// Actual is what was last applied, and whether radvd runs.
type Actual struct {
	Rec     Record
	Running bool
	Now     time.Time
}

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, up := s.o.Proc.Running()
	return &Actual{Rec: s.rec, Running: up, Now: s.now()}, nil
}

// applyData is an op's payload.
type applyData struct {
	Final []IfaceSpec
	Rec   Record
	Do    string // start, reload, stop
}

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	w := desired.(*want)
	var a *Actual
	if actual != nil {
		a = actual.(*Actual)
	} else {
		a = &Actual{Rec: s.rec, Now: w.Now}
	}
	now := a.Now
	if now.IsZero() {
		now = w.Now
	}
	final, next := Final(w.D, a.Rec, now)
	same := sameJSON(withoutWhy(final), withoutWhy(a.Rec.Applied)) && sameJSON(next.Deprecating, a.Rec.Deprecating) && sameJSON(next.Retiring, a.Rec.Retiring)
	switch {
	case len(final) == 0 && !a.Running && same:
		return nil
	case len(final) == 0:
		return []recon.Op{{Kind: "stop", Object: "radvd", Detail: "nothing advertises", Impact: schema.Restart, Remove: true, Data: applyData{Final: final, Rec: next, Do: "stop"}}}
	case !a.Running:
		return []recon.Op{{Kind: "start", Object: "radvd", Detail: describe(final, a.Rec), Impact: schema.Live, Data: applyData{Final: final, Rec: next, Do: "start"}}}
	case !same || actual == nil:
		return []recon.Op{{Kind: "reload", Object: "radvd", Detail: describe(final, a.Rec), Impact: schema.Live, Data: applyData{Final: final, Rec: next, Do: "reload"}}}
	}
	return nil
}

// withoutWhy is specs without the words that say why the router lifetime is what it is. The words
// are for status: one that changes with the kernel's read (a failed read, then a good one) with the
// lifetime the same must not reload radvd, which sends an advertisement on every interface at once.
func withoutWhy(in []IfaceSpec) []IfaceSpec {
	out := make([]IfaceSpec, len(in))
	for i, s := range in {
		s.DefaultRoute = ""
		out[i] = s
	}
	return out
}

func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// describe says what a change does to hosts, deprecations and retirements first.
func describe(final []IfaceSpec, rec Record) string {
	before := map[string]bool{}
	for _, s := range rec.Applied {
		for _, p := range s.Prefixes {
			if p.Deprecating {
				before[Key(s.Name, p.Prefix)] = true
			}
		}
	}
	var parts []string
	for _, s := range final {
		if s.Retiring {
			if _, was := rec.Retiring[s.Name]; !was {
				parts = append(parts, fmt.Sprintf("%s retires: router lifetime 0 and its prefixes deprecated until %s", s.Name, s.RetireUntil.UTC().Format(time.RFC3339)))
			}
			continue
		}
		for _, p := range s.Prefixes {
			if p.Deprecating && !before[Key(s.Name, p.Prefix)] {
				parts = append(parts, fmt.Sprintf("%s on %s deprecated until %s", p.Prefix, s.Name, p.DeprecatingUntil.UTC().Format(time.RFC3339)))
			}
		}
	}
	if len(parts) == 0 {
		names := make([]string, 0, len(final))
		for _, s := range final {
			names = append(names, s.Name)
		}
		return "advertising on " + strings.Join(names, ", ")
	}
	return strings.Join(parts, "; ")
}

func (s *Subsystem) confPath() string { return filepath.Join(s.o.RunDir, "radvd.conf") }

// Check implements recon.Subsystem: radvd --configtest on what would be written.
func (s *Subsystem) Check(ctx context.Context, ops []recon.Op) error {
	for _, op := range ops {
		d := op.Data.(applyData)
		if d.Do == "stop" {
			continue
		}
		if err := os.MkdirAll(s.o.RunDir, 0o755); err != nil {
			return err
		}
		tmp := filepath.Join(s.o.RunDir, "radvd.conf.check")
		if err := os.WriteFile(tmp, []byte(Render(d.Final, s.now())), 0o644); err != nil {
			return err
		}
		err := s.o.Proc.Test(ctx, tmp)
		os.Remove(tmp)
		if err != nil {
			return fmt.Errorf("radvd refuses the config: %w", err)
		}
	}
	return nil
}

// Apply implements recon.Subsystem.
func (s *Subsystem) Apply(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		d := op.Data.(applyData)
		if d.Do != "stop" {
			if err := os.MkdirAll(s.o.RunDir, 0o755); err != nil {
				return err
			}
			text := Render(d.Final, s.now())
			tmp := s.confPath() + ".new"
			if err := os.WriteFile(tmp, []byte(text), 0o644); err != nil {
				return err
			}
			if err := os.Rename(tmp, s.confPath()); err != nil {
				return err
			}
		}
		var err error
		switch d.Do {
		case "start":
			err = s.o.Proc.Start(s.confPath())
		case "reload":
			if _, up := s.o.Proc.Running(); up {
				err = s.o.Proc.Reload()
			} else {
				err = s.o.Proc.Start(s.confPath())
			}
		case "stop":
			err = s.o.Proc.Stop()
		}
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.rec = d.Rec
		rec := s.rec
		s.mu.Unlock()
		if err := s.dir.Save(recordFile, rec); err != nil {
			return err
		}
		s.mon.advertising(advertisingOn(d.Final))
		s.mon.devices(devicesOf(d.Final))
	}
	return nil
}

func devicesOf(final []IfaceSpec) map[string]string {
	out := map[string]string{}
	for _, f := range final {
		if f.Advertise && f.Device != "" {
			out[f.Name] = f.Device
		}
	}
	return out
}

func advertisingOn(final []IfaceSpec) []string {
	var out []string
	for _, f := range final {
		if f.Advertise {
			out = append(out, f.Name)
		}
	}
	return out
}

// Verify implements recon.Subsystem: radvd is up while anything advertises.
func (s *Subsystem) Verify(_ context.Context, desired recon.State) []recon.Drift {
	w, _ := desired.(*want)
	s.mu.Lock()
	applied := len(s.rec.Applied)
	s.mu.Unlock()
	if w == nil || applied == 0 {
		return nil
	}
	if _, up := s.o.Proc.Running(); !up {
		return []recon.Drift{{Object: "radvd", Field: "running", Want: "yes", Got: "no"}}
	}
	return nil
}

// Run follows the counters and listens for other routers, until ctx ends.
func (s *Subsystem) Run(ctx context.Context) {
	s.mu.Lock()
	on := advertisingOn(s.rec.Applied)
	s.mu.Unlock()
	s.mon.advertising(on)
	s.mon.devices(devicesOf(s.rec.Applied))
	if s.rt != nil {
		s.mon.mu.Lock()
		s.mon.onNew = func(iface string) { s.rt.Kick("another router advertises on " + iface) }
		s.mon.mu.Unlock()
	}
	s.mon.run(ctx, s.o.Log)
}

// Alerts implements recon.Alerter: another router advertising on an interface this box does.
func (s *Subsystem) Alerts(context.Context, recon.State) []recon.Alert {
	var out []recon.Alert
	for iface, routers := range s.mon.others(s.now()) {
		var parts []string
		for _, r := range routers {
			parts = append(parts, r.describe(false))
		}
		sort.Strings(parts)
		out = append(out, recon.Alert{Kind: "ra-other-router:" + iface, Detail: "another router advertises on " + iface + ": " + strings.Join(parts, "; ")})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string { return []string{nd.NDPath, nd.PrefixPath} }

// Status implements recon.StatusSource.
func (s *Subsystem) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	return s.statusIn(row, &warnings{})
}

// StatusRows implements recon.ListStatusSource: the config is validated once for every row of
// the listing, not once for each row, to find each row's warnings.
func (s *Subsystem) StatusRows(_ context.Context, path string, rows []schema.EffRow) []recon.RowStatus {
	w := &warnings{}
	out := make([]recon.RowStatus, len(rows))
	for i, r := range rows {
		out[i].Status, out[i].Err = s.statusIn(r, w)
	}
	return out
}

func (s *Subsystem) statusIn(row schema.EffRow, w *warnings) (map[string]any, error) {
	s.mu.Lock()
	rec, last := s.rec, s.last
	s.mu.Unlock()
	now := s.now()
	switch row.Path() {
	case nd.NDPath:
		return s.ndStatus(row, rec, last, now, w), nil
	case nd.PrefixPath:
		return prefixStatus(row, rec, last, now), nil
	}
	return map[string]any{}, nil
}

func (s *Subsystem) ndStatus(row schema.EffRow, rec Record, last Desired, now time.Time, w *warnings) map[string]any {
	iface := row.Get("interface").Str()
	out := map[string]any{"advertised-prefixes": []string{}, "advertised-routes": []string{}, "advertised-dns": []string{}, "warnings": w.of(row), "other-routers": []string{}, "last-ra-sent": ""}
	_, up := s.o.Proc.Running()
	var spec *IfaceSpec
	for i := range rec.Applied {
		if rec.Applied[i].Name == iface {
			spec = &rec.Applied[i]
		}
	}
	switch {
	case !row.Enabled() && spec != nil && spec.Retiring:
		out["state"] = "retiring"
	case !row.Enabled():
		out["state"] = "disabled"
	case !row.Get("advertise").Bool():
		out["state"] = "not-advertising"
	case !up:
		out["state"] = "radvd-down"
	case !ifaceExists(iface):
		out["state"] = "waiting-for-interface"
	default:
		out["state"] = "running"
	}
	if spec != nil {
		var ps, rs, ds []string
		for _, p := range spec.Prefixes {
			v, pr := p.Rendered(now)
			line := fmt.Sprintf("%s valid %s preferred %s", p.Prefix, life(v), life(pr))
			if p.Deprecating {
				line += " deprecating until " + p.DeprecatingUntil.UTC().Format(time.RFC3339)
			}
			ps = append(ps, line)
		}
		for _, r := range spec.Routes {
			rs = append(rs, fmt.Sprintf("%s lifetime %s", r.Addr, life(r.Lifetime)))
		}
		for _, d := range spec.DNS {
			ds = append(ds, fmt.Sprintf("%s lifetime %s", d.Addr, life(d.Lifetime)))
		}
		for k, why := range last.Waiting {
			if strings.HasPrefix(k, row.ID+" dns ") {
				ds = append(ds, strings.TrimPrefix(k, row.ID+" dns ")+": "+why)
			}
			if strings.HasPrefix(k, row.ID+" route ") {
				rs = append(rs, strings.TrimPrefix(k, row.ID+" route ")+": "+why)
			}
		}
		out["advertised-prefixes"], out["advertised-routes"], out["advertised-dns"] = nonNil(ps), nonNil(rs), nonNil(ds)
	}
	out["advertised-router-lifetime"], out["default-route"] = "", ""
	if spec != nil {
		out["advertised-router-lifetime"] = life(spec.RALifetime)
		out["default-route"] = spec.DefaultRoute
		// The words are not part of what a reload compares, so the applied copy can be older than the
		// read: status shows the running config's latest.
		for _, d := range last.Ifaces {
			if d.Name == iface {
				out["default-route"] = d.DefaultRoute
			}
		}
	}
	c := readCounters(iface)
	// What is sent leaves by the device radvd runs on, which is the macvlan with a virtual MAC.
	if dev := s.mon.deviceOf(iface); dev != iface {
		c.out = readCounters(dev).out
	}
	out["ras-sent"], out["rss-received"], out["ras-received"] = c.out, c.inRS, c.inRA
	if t := s.mon.lastSent(iface); !t.IsZero() {
		out["last-ra-sent"] = t.UTC().Format(time.RFC3339)
	}
	var others []string
	for _, r := range s.mon.others(now)[iface] {
		others = append(others, r.describe(true))
	}
	sort.Strings(others)
	if d := s.mon.Dropped(); d != "" {
		others = append(others, d)
	}
	out["other-routers"] = nonNil(others)
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func prefixStatus(row schema.EffRow, rec Record, last Desired, now time.Time) map[string]any {
	iface := row.Get("interface").Str()
	out := map[string]any{"on-interface": false, "effective-prefix": "", "deprecating-until": "", "advertised-valid-lifetime": "", "advertised-preferred-lifetime": ""}
	if why, ok := last.Waiting[row.ID]; ok && row.Enabled() {
		out["state"] = "waiting-for-pool"
		out["effective-prefix"] = ""
		out["deprecating-until"] = ""
		_ = why
		return out
	}
	var found *PrefixSpec
	nd := false
	for i := range rec.Applied {
		s := &rec.Applied[i]
		if s.Name != iface {
			continue
		}
		nd = !s.Retiring
		for j := range s.Prefixes {
			p := &s.Prefixes[j]
			if p.Source == "prefix:"+row.ID || (row.Get("prefix").Str() != "" && p.Prefix.String() == row.Get("prefix").Str()) {
				if found == nil || !p.Deprecating {
					found = p
				}
			}
		}
	}
	switch {
	case found != nil && found.Deprecating:
		out["state"] = "deprecating"
		out["deprecating-until"] = found.DeprecatingUntil.UTC().Format(time.RFC3339)
	case !row.Enabled():
		out["state"] = "disabled"
	case !nd:
		out["state"] = "waiting-for-nd"
	case found != nil:
		out["state"] = "advertised"
	default:
		out["state"] = "waiting-for-nd"
	}
	if found != nil {
		v, p := found.Rendered(now)
		out["effective-prefix"] = found.Prefix.String()
		out["advertised-valid-lifetime"] = life(v)
		out["advertised-preferred-lifetime"] = life(p)
		out["on-interface"] = onInterface(iface, found.Prefix)
	} else if lit := row.Get("prefix").Str(); lit != "" {
		out["effective-prefix"] = lit
	}
	return out
}

// warnings are the commit checker's findings on the rows of one configuration, found by one
// validation the first time a row asks for them.
type warnings struct {
	e      *schema.Effective
	byRow  map[schema.RowKey][]string
	runs   int // validations made, for a test to say a listing makes one
}

// of runs the commit checker's rules on this row, as they stand in running config.
func (w *warnings) of(row schema.EffRow) []string {
	e := row.Effective()
	o := e.Registry.Object(row.Path())
	if o == nil || o.Validate == nil {
		return []string{}
	}
	if w.byRow == nil || w.e != e {
		w.e, w.byRow = e, map[schema.RowKey][]string{}
		w.runs++
		for _, p := range schema.ValidateRows(e.Registry, e.Config) {
			k := schema.RowKey{Path: p.Path, ID: p.ID}
			w.byRow[k] = append(w.byRow[k], p.Code+": "+p.Message)
		}
	}
	out := []string{}
	return append(out, w.byRow[schema.RowKey{Path: row.Path(), ID: row.ID}]...)
}
