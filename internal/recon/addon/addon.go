// Package addon is the reconciler's subsystem for /system/addon: which addons run, with what
// limits and timers, their status, and the install, upgrade, revert, uninstall, restart and
// clear-managed actions. Running them is a Runner's job, so this is tested against a fake one and
// the box runs the supervisor and fw-addon-run (stage 8 of the M9 plan).
package addon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/addon/host"
	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/addon/pkg"
	"flintwall.org/flintwall/internal/addon/sandbox"
	"flintwall.org/flintwall/internal/addon/supervisor"
	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/upload"
)

// Want is how one addon should run.
type Want struct {
	Version       string
	Limits        sandbox.Limits
	Timers        supervisor.Settings
	OutboundZones []string
	ListenZones   []string
	DataQuota     string
}

// restartKey is what a change of restarts the addon: its version and limits. Timers and zones are
// live.
func (w Want) restartKey() string { return fmt.Sprintf("%s %+v", w.Version, w.Limits) }

// RunStatus is what the runner says of one addon.
type RunStatus struct {
	State    supervisor.State
	Uptime   time.Duration
	Restarts int
	LastExit string
	Memory   int64
	CPU      int64
	Pids     int64
	Reported string
	// LimitWarnings is a limit the last start couldn't apply as set.
	LimitWarnings string
}

// Runner runs addons: the supervisor and fw-addon-run on a box, a fake in tests.
type Runner interface {
	Run(ctx context.Context, name string, w Want) error // start, or update a running one's live settings
	Stop(ctx context.Context, name string) error
	Restart(ctx context.Context, name string) error
	Running() map[string]Want
	Status(name string) RunStatus
	// ReportedRow is what a running addon last said of a row of its own objects, or nil.
	ReportedRow(name, path, id string) map[string]any
}

// Options are the subsystem's.
type Options struct {
	Host   *host.Host
	Runner Runner
	// ProjectKeys are the image's own keys, always trusted, alone signing for flintwall.
	ProjectKeys []pkg.TrustedKey
	// UploadDir is where packages are uploaded to, by SFTP or the API.
	UploadDir string
	// Platform is this box's version, for a manifest's min-platform.
	Platform string
	// ClearOwner removes everything an owner has set and published, and reconciles: the engine's
	// ManagedClearOwner.
	ClearOwner func(ctx context.Context, owner string) error
	// OwnerRecords lists them, for uninstall's preview.
	OwnerRecords func(owner string) []string
	// WritesRefused is the engine's count of an addon's refused writes.
	WritesRefused func(name string) int64
	// SchemaChanged is called after an install, upgrade, revert or uninstall changed which objects
	// exist, so the control plane loads the new registry (A-666).
	SchemaChanged func()
	// Logs reads /log with a query, as the log view does: the logs action's source.
	Logs func(ctx context.Context, query map[string]string) ([]map[string]any, error)
	// LinkExists says whether an interface of this name is on the box now. Nil asks the kernel.
	LinkExists func(name string) bool
}

// Subsystem is the addon subsystem.
type Subsystem struct {
	o  Options
	up *upload.Dir

	badMu   sync.Mutex
	badKeys []string // trusted-keys entries the stored config holds that can't be read (A-5121)
}

// UploadQuota is the most the upload directory may hold: four packages at the most a package may be.
const UploadQuota = 4 * pkg.DefaultMaxSize

// New makes the subsystem.
func New(o Options) *Subsystem {
	return &Subsystem{o: o, up: &upload.Dir{Path: o.UploadDir, Quota: UploadQuota, Code: "E-ADDON-3",
		Kinds: []upload.Kind{{Ext: ".fwa", Max: pkg.DefaultMaxSize, HeadMax: pkg.HeadMax}}}}
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "addon" }

// DependsOn implements recon.Subsystem: an addon starts after the firewall that limits its uid and
// the interfaces it may bind to.
func (s *Subsystem) DependsOn() []string { return nil }

// State is the addons that should run, by name.
type State map[string]Want

func sizeOr(v schema.Value, fallback string) int64 {
	if !v.IsZero() {
		return v.Int()
	}
	if fallback == "" {
		return 0
	}
	n, _ := schema.Size(0, 1<<44).Normalize(fallback)
	return n.Int()
}

func intOr(v schema.Value, fallback int) int {
	if !v.IsZero() {
		return int(v.Int())
	}
	return fallback
}

// Desired implements recon.Subsystem. A row naming an addon that isn't installed refuses the
// commit (A-665).
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	out := State{}
	s.trust(e) // notes the unreadable trusted-keys entries for Alerts (A-5121)
	for _, r := range e.Rows(system.AddonPath) {
		name := r.Get("name").Str()
		if name == "settings" {
			return nil, errors.New("/system/addon: an addon can't be named settings")
		}
		rec, ok := s.o.Host.Get(name)
		if !ok && s.o.Host.IsSetAside(name) {
			continue // not run while its record can't be read; the alarm says so, and the row stays
		}
		if !ok {
			return nil, fmt.Errorf("/system/addon %s: no addon of that name is installed: install it first", name)
		}
		if r.Get("disabled").Bool() {
			continue
		}
		res := rec.Parsed().Resources
		w := Want{Version: rec.Version, DataQuota: r.Get("data-quota").Str()}
		w.Limits = sandbox.Limits{
			MemoryMax:  sizeOr(r.Get("memory-max"), or(res.MemoryMax, "64M")),
			MemoryHigh: sizeOr(r.Get("memory-high"), res.MemoryHigh),
			PidsMax:    intOr(r.Get("pids-max"), res.PidsMax),
			CPUWeight:  intOr(r.Get("cpu-weight"), res.CPUWeight),
			CPUMax:     or(r.Get("cpu-max").Str(), res.CPUMax),
			IOWeight:   intOr(r.Get("io-weight"), res.IOWeight),
			NoFile:     intOr(r.Get("nofile"), res.NoFile),
			TmpSize:    r.Get("tmp-size").Int(),
		}.Defaults()
		w.Timers = supervisor.Settings{
			StartTimeout: dur(r.Get("start-timeout")), SettleTime: dur(r.Get("settle-time")),
			StopTimeout: dur(r.Get("stop-timeout")), BackoffMin: time.Second, BackoffMax: dur(r.Get("backoff-max")),
			BackoffReset: 10 * time.Minute, LoopExits: int(r.Get("crash-loop-exits").Int()), LoopWindow: dur(r.Get("crash-loop-window")),
		}
		for _, z := range r.Get("outbound-zones").Items() {
			w.OutboundZones = append(w.OutboundZones, z.Str())
		}
		for _, z := range r.Get("listen-zones").Items() {
			w.ListenZones = append(w.ListenZones, z.Str())
		}
		out[name] = w
	}
	return out, nil
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	return State(s.o.Runner.Running()), nil
}

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d, _ := desired.(State)
	a, _ := actual.(State)
	var ops []recon.Op
	for _, name := range sortedNames(d, a) {
		w, want := d[name]
		have, has := a[name]
		obj := "addon/" + name
		switch {
		case want && !has:
			ops = append(ops, recon.Op{Kind: "start", Object: obj, Detail: name + " " + w.Version, Impact: schema.Restart, Data: w})
		case !want && has:
			ops = append(ops, recon.Op{Kind: "stop", Object: obj, Impact: schema.Restart, Remove: true})
		case w.restartKey() != have.restartKey():
			ops = append(ops, recon.Op{Kind: "restart", Object: obj, Detail: "its version or limits changed", Impact: schema.Restart, Data: w})
		case fmt.Sprint(w) != fmt.Sprint(have):
			ops = append(ops, recon.Op{Kind: "update", Object: obj, Detail: "timers, zones or quota", Impact: schema.Live, Data: w})
		}
	}
	return ops
}

func sortedNames(a, b State) []string {
	var out []string
	for k := range a {
		out = append(out, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Check implements recon.Subsystem.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem. Restarting for new limits is a stop and a start, so the new
// cgroup values are written before anything runs under them.
func (s *Subsystem) Apply(ctx context.Context, ops []recon.Op) error {
	var errs []error
	for _, op := range ops {
		name := strings.TrimPrefix(op.Object, "addon/")
		var err error
		// What the op was planned with, never what a later Plan (a dry run's) was given.
		w, _ := op.Data.(Want)
		switch op.Kind {
		case "start", "update":
			if q := w.DataQuota; q != "" {
				err = s.o.Host.SetQuota(name, q)
			}
			if err == nil {
				err = s.o.Runner.Run(ctx, name, w)
			}
		case "stop":
			err = s.o.Runner.Stop(ctx, name)
		case "restart":
			if err = s.o.Runner.Stop(ctx, name); err == nil {
				err = s.o.Runner.Run(ctx, name, w)
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s %s: %w", op.Kind, name, err))
		}
	}
	return errors.Join(errs...)
}

// Verify implements recon.Subsystem: each addon that should run is running, at its version.
// A crash isn't drift: the supervisor restarts it, and status shows it.
func (s *Subsystem) Verify(_ context.Context, desired recon.State) []recon.Drift {
	d, _ := desired.(State)
	have := s.o.Runner.Running()
	var out []recon.Drift
	for _, name := range sortedNames(d, State(have)) {
		w, want := d[name]
		h, has := have[name]
		switch {
		case want && !has:
			out = append(out, recon.Drift{Object: "addon/" + name, Want: "running", Got: "not running"})
		case !want && has:
			out = append(out, recon.Drift{Object: "addon/" + name, Want: "stopped", Got: "running"})
		case want && h.Version != w.Version:
			out = append(out, recon.Drift{Object: "addon/" + name, Field: "version", Want: w.Version, Got: h.Version})
		}
	}
	return out
}

// Alerts implements recon.Alerter: an addon that should run and is down for good, or crash-looping,
// is an alarm that clears itself when the addon runs again. The supervisor's own alarm
// actions only reach the log; the state is what the box can always read.
func (s *Subsystem) Alerts(_ context.Context, desired recon.State) []recon.Alert {
	d, _ := desired.(State)
	var out []recon.Alert
	for _, name := range sortedNames(d, nil) {
		st := s.o.Runner.Status(name)
		switch st.State {
		case supervisor.Failed:
			out = append(out, recon.Alert{Kind: "addon-failed:" + name, Detail: name + " is not running: " + st.LastExit + ". Fix the cause and run restart on it"})
		case supervisor.CrashLooping:
			out = append(out, recon.Alert{Kind: "addon-crash-looping:" + name, Detail: name + " keeps exiting; the last exit: " + st.LastExit})
		}
	}
	// A trusted-keys entry that can't be read trusts nothing, which is said, not left (A-5121).
	s.badMu.Lock()
	bad := slices.Clone(s.badKeys)
	s.badMu.Unlock()
	if len(bad) > 0 {
		out = append(out, recon.Alert{Kind: "addon-trusted-key-unreadable", Detail: "trusted-keys on /system/addon/settings holds " + strings.Join(bad, "; ") + ". It trusts nothing, so addons it should have signed are not trusted. Correct or remove it"})
	}
	// An addon the core could not load is set aside, not run, and its config rows are carried unread:
	// said until it is installed again.
	if s.o.Host != nil {
		for _, u := range s.o.Host.Unreadable() {
			out = append(out, recon.Alert{Kind: "addon-unreadable:" + u.Name, Detail: u.Name + " is set aside and not run: " + u.Why + ". Its settings are kept as they are and not read. Install a working version of it to use it again"})
		}
	}
	return out
}

// StatusPaths implements recon.StatusSource: /system/addon, and each installed addon's objects that
// declare status, which the addon reports.
func (s *Subsystem) StatusPaths() []string {
	out := []string{system.AddonPath, system.AddonSettingsPath}
	for _, rec := range s.o.Host.Installed() {
		m := rec.Parsed()
		for _, o := range m.Objects {
			if len(o.Status) > 0 {
				out = append(out, objectPath(m, o.Path))
			}
		}
	}
	return out
}

func objectPath(m *manifest.Manifest, rel string) string {
	if rel == "" {
		return m.Root()
	}
	return m.Root() + "/" + rel
}

// addonRowStatus is a row of an addon's own objects: what the addon reported, for the status fields
// its manifest declares, and nothing else. A field it hasn't reported is left out rather than
// guessed, and with the addon not running there's nothing.
func (s *Subsystem) addonRowStatus(row schema.EffRow) map[string]any {
	path := row.Path()
	name, _, _ := strings.Cut(strings.TrimPrefix(path, "/addon/"), "/")
	rec, ok := s.o.Host.Get(name)
	if !ok {
		return map[string]any{}
	}
	m := rec.Parsed()
	got := s.o.Runner.ReportedRow(name, path, row.ID)
	out := map[string]any{}
	// Each value is held to the type its field declares, as a config value is: what does not fit is left
	// out, as one never reported, so a trigger watching the field and a screen showing it meet only what
	// the schema says can be there.
	var types map[string]schema.Type
	if reg := row.Effective().Registry; reg != nil {
		if so := reg.Object(path); so != nil {
			types = map[string]schema.Type{}
			for _, f := range so.Status {
				types[f.Name] = f.Type
			}
		}
	}
	for _, o := range m.Objects {
		if objectPath(m, o.Path) != path {
			continue
		}
		for _, d := range o.Status {
			v, ok := got[d.Name]
			if !ok {
				continue
			}
			t := types[d.Name]
			if t == nil {
				continue // no declared type to hold it to: not shown
			}
			nv, err := t.Normalize(v)
			if err != nil {
				continue
			}
			b, err := json.Marshal(nv)
			if err != nil {
				continue
			}
			var shown any
			if json.Unmarshal(b, &shown) == nil {
				out[d.Name] = shown
			}
		}
	}
	return out
}

// outbound is what the addon's firewall chain lets it send off the box, as the compiler writes it
// from the same config (nft.compileAddons), one line a granted zone, with the interfaces the kernel
// has now: a listed interface that isn't on the box, or is in none of its outbound zones, lets
// nothing out, and says so (A-781).
func (s *Subsystem) outbound(row schema.EffRow) string {
	if d := row.Get("disabled"); d.IsZero() || d.Bool() {
		return "nothing: it's disabled, so its chain grants no zone"
	}
	exists := s.o.LinkExists
	if exists == nil {
		exists = func(n string) bool { _, err := net.InterfaceByName(n); return err == nil }
	}
	zoneIfs := map[string][]string{}
	for _, z := range row.Effective().Rows("/firewall/zone") {
		ifs := []string{}
		for _, it := range z.Get("interfaces").Items() {
			ifs = append(ifs, it.Str())
		}
		zoneIfs[z.Get("name").Str()] = ifs
	}
	var zones, list []string
	for _, it := range row.Get("outbound-zones").Items() {
		zones = append(zones, it.Str())
	}
	for _, it := range row.Get("outbound-interfaces").Items() {
		list = append(list, it.Str())
	}
	return DescribeOutbound(row.Get("name").Str(), zones, list, zoneIfs, exists)
}

// DescribeOutbound is the outbound status of an enabled addon: its granted zones, its
// outbound-interfaces, each zone's interfaces from config, and which interfaces the box has now.
func DescribeOutbound(addon string, zones, list []string, zoneIfs map[string][]string, exists func(string) bool) string {
	name := func(n string) string {
		if !exists(n) {
			return n + " (not on the box now: nothing leaves by it until it is)"
		}
		return n
	}
	var lines []string
	reached := map[string]bool{}
	for _, z := range zones {
		ifs, ok := zoneIfs[z]
		switch {
		case !ok:
			lines = append(lines, z+": no such zone, so nothing")
		case len(list) == 0:
			var ns []string
			for _, n := range ifs {
				ns = append(ns, name(n))
			}
			if len(ns) == 0 {
				lines = append(lines, z+": any of its interfaces, and it has none")
			} else {
				lines = append(lines, z+": any of its interfaces: "+strings.Join(ns, ", "))
			}
		default:
			var ns []string
			for _, n := range ifs {
				if slices.Contains(list, n) {
					ns = append(ns, name(n))
					reached[n] = true
				}
			}
			if len(ns) == 0 {
				lines = append(lines, z+": none of its interfaces is in outbound-interfaces, so nothing")
			} else {
				lines = append(lines, z+": by "+strings.Join(ns, ", "))
			}
		}
	}
	if len(lines) == 0 {
		lines = append(lines, "nothing off the box: no outbound-zones")
	}
	for _, n := range list {
		if !reached[n] {
			lines = append(lines, name(n)+": in none of its outbound-zones, so nothing leaves by it")
		}
	}
	if len(list) > 0 {
		lines = append(lines, "anything else it sends off the box is dropped, and counted in "+nft.AddonIfaceCounter(addon)+" when it would have left by an interface not listed")
	}
	return strings.Join(lines, "\n")
}

// Status implements recon.StatusSource.
func (s *Subsystem) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	if row.Path() == system.AddonSettingsPath {
		return map[string]any{"uploaded": s.up.List()}, nil
	}
	if row.Path() != system.AddonPath {
		return s.addonRowStatus(row), nil
	}
	name := row.Get("name").Str()
	rec, ok := s.o.Host.Get(name)
	if !ok {
		return map[string]any{"state": "not-installed"}, nil
	}
	st := s.o.Runner.Status(name)
	state := string(st.State)
	if state == "" {
		state = string(supervisor.Stopped)
	}
	signer := rec.Signer.KeyID
	if rec.Signer.Unsigned {
		signer = "unsigned"
	}
	out := map[string]any{
		"version": rec.Version, "previous-version": rec.Previous, "publisher": rec.Publisher, "signer": signer,
		"signer-state": string(s.trust(row.Effective()).StateOf(rec.Signer, rec.Publisher)), "state": state,
		"restarts": st.Restarts, "last-exit": st.LastExit,
		"uid": rec.UID, "memory": st.Memory, "cpu-usage": st.CPU, "pids": st.Pids,
		"capabilities": strings.Join(rec.Parsed().Capabilities.Items(), "\n"), "reported-status": st.Reported,
		"limit-warnings": st.LimitWarnings, "outbound": s.outbound(row),
	}
	if s.o.OwnerRecords != nil {
		n, claims := 0, []string{}
		for _, r := range s.o.OwnerRecords(manifest.OwnerPrefix + name) {
			if strings.HasPrefix(r, "published ") {
				n++
			} else {
				claims = append(claims, r)
			}
		}
		out["published"], out["claims"] = n, strings.Join(claims, "\n")
	}
	if s.o.WritesRefused != nil {
		out["writes-refused"] = s.o.WritesRefused(name)
	}
	return out, nil
}

// trust is the trust store: the image's keys and the operator's, from the running config.
func (s *Subsystem) trust(e *schema.Effective) *pkg.Trust {
	t, bad := Trust(e, s.o.ProjectKeys)
	// Only the running build says what the box trusts now. A dry run or a check of another candidate
	// must not set, or clear, the alarm for the running config (A-5121).
	if e != nil && e.Running {
		s.badMu.Lock()
		s.badKeys = bad
		s.badMu.Unlock()
	}
	return t
}

// Trust builds the trust store from the image's keys and the config's trusted-keys, and returns a plain
// sentence for each entry it can't read, naming its position, so none is dropped without a word. A
// commit refuses such an entry (E-ADDON-13), so one is met here only in a config stored before that.
func Trust(e *schema.Effective, project []pkg.TrustedKey) (*pkg.Trust, []string) {
	t := &pkg.Trust{Keys: slices.Clone(project)}
	var bad []string
	if e == nil {
		return t, nil
	}
	for _, r := range e.Rows(system.AddonSettingsPath) {
		for i, k := range r.Get("trusted-keys").Items() {
			tk, err := pkg.ParseOperatorKey(k.Str())
			if err != nil {
				bad = append(bad, fmt.Sprintf("entry %d: %v", i+1, err))
				continue
			}
			t.Keys = append(t.Keys, tk)
		}
	}
	return t, bad
}

func allowUnsigned(e *schema.Effective) bool {
	for _, r := range e.Rows(system.AddonSettingsPath) {
		return r.Get("allow-unsigned").Bool()
	}
	return false
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string { return []string{system.AddonPath} }

// Action implements recon.ActionSource.
func (s *Subsystem) Action(ctx context.Context, path, name string, row *schema.EffRow, selector string, args map[string]any) (map[string]any, error) {
	env := recon.ActionEnvFrom(ctx)
	if env == nil {
		return nil, errors.New("addon actions need the engine")
	}
	running := env.Running()
	str := func(k string) string { v, _ := args[k].(string); return v }
	yes := func(k string) bool {
		switch v := args[k].(type) {
		case bool:
			return v
		case string:
			return v == "yes" || v == "true"
		}
		return false
	}
	addon := str("name")
	if row != nil {
		addon = row.Get("name").Str()
	}
	switch name {
	case "upload":
		return s.upload(args, running)
	case "remove-upload":
		return s.up.Remove(str("file"))
	case "install", "upgrade":
		recon.Report(ctx, 0, 3, "steps", "reading and checking the package")
		p, err := s.read(str("file"), running)
		if err != nil {
			return nil, err
		}
		recon.Report(ctx, 1, 3, "steps", "checking "+p.Manifest.Name+" against what the box allows")
		// A package whose list reaches who may log in hands over the whole box once approved, so only
		// someone who holds the whole box may look at the approval for it, let alone give it (A-3485).
		if items := p.Manifest.Capabilities.AccountItems(); len(items) > 0 && !env.Full {
			return nil, recon.Refused("E-ADDON-5", "%s asks for %s, which reaches the box's accounts: only root or a user in the full group may %s a package like that", p.Manifest.Name, strings.Join(items, "; "), name)
		}
		if err := newGrantsRefusal(env, p.Manifest, name); err != nil {
			return nil, err
		}
		var pv host.Preview
		if name == "install" {
			pv, err = s.o.Host.InstallWith(p, str("approve"), s.o.Platform, host.InstallOpts{ReplaceData: yes("replace-data"), AcceptKeyChange: yes("accept-key-change")})
		} else {
			pv, err = s.o.Host.Upgrade(p, str("approve"), yes("allow-downgrade"), s.o.Platform)
		}
		out := previewMap(pv)
		if err != nil {
			return out, hostRefusal(err)
		}
		recon.Report(ctx, 3, 3, "steps", p.Manifest.Name+" is done")
		done := str("approve") != "" || (name == "upgrade" && !pv.NeedsApproval)
		out["installed"] = done
		if done {
			if name == "install" {
				out["next"] = "/system/addon add name=" + pv.Name + " disabled=no, then commit, to run it"
			}
			s.schemaChanged()
		} else {
			out["next"] = "run " + name + " again with approve=" + pv.Hash + " to approve exactly this list"
			if pv.ReplacesData {
				out["next"] = out["next"].(string) + ", and replace-data=yes to destroy the other addon's kept data"
			}
			if pv.KeyChange != nil {
				out["next"] = out["next"].(string) + ", and accept-key-change=yes once you have checked that the new signing key " + pv.KeyChange.New + " (the kept data was installed under " + pv.KeyChange.Old + ") is the publisher's"
			}
		}
		return out, nil
	case "revert":
		if _, ok := s.o.Host.Get(addon); !ok {
			return nil, recon.BadArg("name", "E-ADDON-10", "%s isn't installed", addon)
		}
		// The previous version's objects may grant what the rows did not under this one (A-3936).
		if pm, err := s.o.Host.PreviousManifest(addon); err == nil {
			if err := newGrantsRefusal(env, pm, name); err != nil {
				return nil, err
			}
		}
		recon.Report(ctx, 0, 2, "steps", "returning "+addon+" to its previous version")
		// Code that comes back with more reach than the running version has, or another signer, is held to
		// what an upgrade to it would be: approval, and for the accounts the full group.
		info, done, err := s.o.Host.RevertChecked(addon, str("approve"), env.Full)
		if err != nil {
			if errors.Is(err, host.ErrAccounts) {
				return nil, recon.Refused("E-ADDON-5", "%s's previous version asks for %s, which reaches the box's accounts: only root or a user in the full group may revert to it", addon, strings.Join(info.AccountAdded, "; "))
			}
			return nil, hostRefusal(err)
		}
		if !done {
			out := map[string]any{"reverted": false, "version": info.Version, "added": info.Added, "signer-change": info.SignerChange, "approval-hash": info.Hash,
				"next": "run revert again with approve=" + info.Hash + " to approve returning to this version, with what it asks for beyond the running one's"}
			return out, nil
		}
		s.schemaChanged()
		return map[string]any{"reverted": addon}, env.Reconcile(ctx, "revert of addon "+addon)
	case "uninstall":
		rec, ok := s.o.Host.Get(addon)
		aside := !ok && s.o.Host.IsSetAside(addon)
		if !ok && !aside {
			return nil, recon.BadArg("name", "E-ADDON-10", "%s isn't installed", addon)
		}
		root := "/addon/" + addon
		if ok {
			root = rec.Parsed().Root()
		}
		hasConfig := false
		if aside {
			// Its objects are not known, so its rows are carried: any row under its root is its config.
			for _, p := range running.Config.Paths() {
				if (p == root || strings.HasPrefix(p, root+"/")) && len(running.Config.Rows(p)) > 0 {
					hasConfig = true
				}
			}
		}
		for _, p := range running.Registry.Paths() {
			if (p == root || strings.HasPrefix(p, root+"/")) && len(running.Config.Rows(p)) > 0 {
				hasConfig = true
			}
		}
		for _, r := range running.Rows(system.AddonPath) {
			if r.Get("name").Str() == addon {
				hasConfig = true
			}
		}
		if hasConfig && aside {
			return nil, recon.Refused("E-ADDON-11", "%s is set aside and still has config: its rows under %s are kept unread, and cannot be removed by a commit while its objects are not known; remove its /system/addon row, import a configuration without those rows, then uninstall it. A working version installed over it reads them again", addon, root)
		}
		if hasConfig {
			return nil, recon.Refused("E-ADDON-11", "%s still has config: remove its /system/addon row and its rows under %s, and commit, first", addon, root)
		}
		var cleared []string
		if s.o.OwnerRecords != nil {
			cleared = s.o.OwnerRecords(manifest.OwnerPrefix + addon)
		}
		recon.Report(ctx, 0, 2, "steps", "clearing what "+addon+" manages")
		if err := s.o.ClearOwner(ctx, manifest.OwnerPrefix+addon); err != nil {
			return nil, err
		}
		recon.Report(ctx, 1, 2, "steps", "removing "+addon)
		if err := s.o.Host.Uninstall(addon, yes("purge"), false); err != nil {
			return nil, err
		}
		recon.Report(ctx, 2, 2, "steps", addon+" is removed")
		s.schemaChanged()
		return map[string]any{"uninstalled": addon, "cleared": cleared, "purged": yes("purge")}, nil
	case "restart":
		return map[string]any{"restarted": addon}, s.o.Runner.Restart(ctx, addon)
	case "logs":
		return s.logs(ctx, addon, args)
	case "clear-managed":
		var cleared []string
		if s.o.OwnerRecords != nil {
			cleared = s.o.OwnerRecords(manifest.OwnerPrefix + addon)
		}
		return map[string]any{"cleared": cleared}, s.o.ClearOwner(ctx, manifest.OwnerPrefix+addon)
	}
	return nil, recon.ErrNoAction
}

// newGrantsRefusal refuses an install, upgrade or revert after which the rows already committed would give
// the addon a claim the caller could not make by a commit (A-3936), naming the rows in the way.
func newGrantsRefusal(env *recon.ActionEnv, m *manifest.Manifest, action string) error {
	if env.NewGrants == nil {
		return nil
	}
	objs, err := m.SchemaObjects()
	if err != nil {
		return recon.BadArg("file", "E-ADDON-6", "%v", err)
	}
	if rows := env.NewGrants(manifest.OwnerPrefix+m.Name, objs); len(rows) > 0 {
		return recon.Refused("E-PERM", "after this %s the committed rows would give %s claims you could not give it by a commit: %s. Change or remove those rows, or ask someone who may write there", action, m.Name, strings.Join(rows, "; "))
	}
	return nil
}

func (s *Subsystem) schemaChanged() {
	if s.o.SchemaChanged != nil {
		s.o.SchemaChanged()
	}
}

// read opens an uploaded package and checks it with the box's trust store.
func (s *Subsystem) read(file string, e *schema.Effective) (*pkg.Package, error) {
	if file == "" || file != filepath.Base(file) || strings.HasPrefix(file, ".") {
		return nil, recon.BadArg("file", "E-ADDON-6", "file %q: a package's name in the upload directory", file)
	}
	b, err := os.ReadFile(filepath.Join(s.o.UploadDir, file))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, recon.BadArg("file", "E-ADDON-6", "file %q isn't in the upload directory: upload it first", file)
	}
	if err != nil {
		return nil, err
	}
	p, err := pkg.Read(bytes.NewReader(b), pkg.Options{Trust: s.trust(e), AllowUnsigned: allowUnsigned(e)})
	if err != nil {
		return nil, recon.BadArg("file", "E-ADDON-6", "%v", err)
	}
	return p, nil
}

// upload takes one chunk of a package into the upload directory, as the core, which alone writes
// there (A-1881). The package's header is checked on its first bytes against the trust store as an
// install would read it: its first member is the index, and once the index and its signature are in,
// the signature is a trusted key's, or the package is unsigned and allow-unsigned is on. Nothing past
// a bad header is taken. done=yes closes it, and with sha256= checks the whole file's hash.
func (s *Subsystem) upload(args map[string]any, e *schema.Effective) (map[string]any, error) {
	if s.o.UploadDir == "" {
		return nil, recon.Unavailable("E-ADDON-3", "this box has no addon upload directory")
	}
	c, err := s.up.ChunkFrom(args, "file")
	if err != nil {
		return nil, s.up.Refuse("data", err)
	}
	o := pkg.Options{Trust: s.trust(e), AllowUnsigned: allowUnsigned(e)}
	res, err := s.up.Receive(c, func(b []byte, final bool) (bool, error) {
		if final {
			return pkg.CheckHead(b, o.Final())
		}
		return pkg.CheckHead(b, o)
	})
	if err != nil {
		return nil, s.up.Refuse("file", err)
	}
	return res, nil
}

func previewMap(pv host.Preview) map[string]any {
	signer := pv.Signer.KeyID
	if pv.Signer.Unsigned {
		signer = "unsigned"
	}
	out := map[string]any{"name": pv.Name, "publisher": pv.Publisher, "version": pv.Version, "signer": signer,
		"description": pv.Description, "capabilities": pv.Items, "approval-hash": pv.Hash, "needs-approval": pv.NeedsApproval}
	for k, v := range map[string]string{"license": pv.License, "homepage": pv.Homepage, "source": pv.Source, "changelog": pv.Changelog} {
		if v != "" {
			out[k] = v
		}
	}
	if len(pv.Added) > 0 {
		out["added"] = pv.Added
	}
	if len(pv.Warnings) > 0 {
		out["warnings"] = pv.Warnings
	}
	if pv.KeyChange != nil {
		out["key-change"] = map[string]any{"old": pv.KeyChange.Old, "new": pv.KeyChange.New}
	}
	return out
}

func dur(v schema.Value) time.Duration {
	d, _ := schema.ParseDuration(v.Str())
	return d
}

// logs is an addon's log: its stdout and stderr and what it sends through the API, all logged with
// object addon:<name> in the addon topic, the newest lines first up to lines (100, at most 1000),
// or with after, those since that id, so a caller follows it by asking again with the last id.
func (s *Subsystem) logs(ctx context.Context, name string, args map[string]any) (map[string]any, error) {
	if name == "" {
		return nil, recon.BadArg("name", "E-ADDON-10", "logs needs the addon's name")
	}
	if s.o.Logs == nil {
		return nil, recon.Unavailable("E-ADDON-12", "the log isn't readable here")
	}
	n := 100
	switch v := args["lines"].(type) {
	case float64:
		n = int(v)
	case string:
		if x, err := strconv.Atoi(v); err == nil {
			n = x
		}
	}
	n = max(1, min(n, 1000))
	q := map[string]string{"topic": "addon", "object": "addon:" + name, "limit": strconv.Itoa(n)}
	if a, _ := args["after"].(string); a != "" {
		q["after"] = a
	}
	rows, err := s.o.Logs(ctx, q)
	if err != nil {
		return nil, err
	}
	last := ""
	if len(rows) > 0 {
		last, _ = rows[len(rows)-1]["id"].(string)
	}
	return map[string]any{"lines": rows, "last": last}, nil
}
