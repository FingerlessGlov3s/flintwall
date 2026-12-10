package snapshot

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/alarm"
	"flintwall.org/flintwall/internal/clockguard"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/tz"
)

// Options say where things are.
type Options struct {
	Pool string // zroot
	Zfs  string
	// RunningBE names the running boot environment, whose config dataset is config-<name>.
	RunningBE func() string
	// Revision is the commit revision now, recorded on a config snapshot.
	Revision func() int
	// Exec runs a program. Tests replace it.
	Exec func(ctx context.Context, name string, args ...string) ([]byte, error)
	Now  func() time.Time
	// Guard is the clock guard: it holds age cuts after a forward step, and says whether this
	// boot's clock has been checked against a time source (its trust), which while it has not, keeps a
	// scheduled snapshot taken beside snapshots stamped later than now from being believed over them
	// Nil is the process's.
	Guard *clockguard.Guard
	Log   *slog.Logger
	// AddonStop and AddonStart stop and start an addon or container around a rollback of its dataset
	// (kind is "addon" or "container"). Unset, such a restore is refused.
	Stop, Start func(ctx context.Context, kind, name string) error
	// ReadTree reads the config a config snapshot held (its last applied commit's tree) and the
	// revision. The default reads the snapshot's read-only copy of the config dataset.
	ReadTree func(ctx context.Context, snap Snap) (rev int, tree []byte, err error)
	// VersionOf is the installed version of an addon, "" when unknown. A snapshot records it, and a
	// restore is refused when it differs from what is installed now.
	VersionOf func(kind, name string) string
	Limit     time.Duration
	// Containers are the containers' dataset trees by name: a container's data is its root clone and one
	// dataset per volume under <pool>/ct/<id>, which the view shows as one (A-1744).
	Containers func() map[string]string
}

// Settings are the schedule.
type Settings struct {
	Keep         Keep
	IncludeState bool
}

// Subsystem is /system/snapshot.
type Subsystem struct {
	o Options

	mu       sync.Mutex
	set      Settings
	applied  bool
	lastSlot string
	failed   string
	// ahead is how many scheduled snapshots are stamped later than the clock, as retention last
	// found them (A-3180).
	ahead int
}

// New returns the subsystem.
func New(o Options) *Subsystem {
	if o.Pool == "" {
		o.Pool = "zroot"
	}
	if o.Zfs == "" {
		o.Zfs = "/usr/sbin/zfs"
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Limit <= 0 {
		o.Limit = 30 * time.Second
	}
	if o.Exec == nil {
		o.Exec = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		}
	}
	return &Subsystem{o: o}
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "snapshot" }

// DependsOn implements recon.Subsystem.
func (s *Subsystem) DependsOn() []string { return nil }

// Desired implements recon.Subsystem.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	st := Settings{Keep: Keep{Hourly: 48, Daily: 30}}
	if rows := e.Rows(system.SnapshotSettingsPath); len(rows) > 0 {
		r := rows[0]
		st = Settings{Keep: Keep{int(r.Get("hourly-keep").Int()), int(r.Get("daily-keep").Int()), int(r.Get("weekly-keep").Int()), int(r.Get("monthly-keep").Int())},
			IncludeState: r.Get("include-state").Bool()}
	}
	return st, nil
}

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.set, nil
}

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(Settings)
	s.mu.Lock()
	same := s.applied && actual != nil && actual.(Settings) == d
	s.mu.Unlock()
	if same {
		return nil
	}
	return []recon.Op{{Kind: "update", Object: "snapshot schedule", Detail: fmt.Sprintf("keep %d hourly, %d daily, %d weekly, %d monthly", d.Keep.Hourly, d.Keep.Daily, d.Keep.Weekly, d.Keep.Monthly), Impact: schema.Live, Data: d}}
}

// Check implements recon.Subsystem.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem.
func (s *Subsystem) Apply(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		s.mu.Lock()
		s.set, s.applied = op.Data.(Settings), true
		s.mu.Unlock()
	}
	return nil
}

// Verify implements recon.Subsystem.
func (s *Subsystem) Verify(_ context.Context, desired recon.State) []recon.Drift {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.set != desired.(Settings) {
		return []recon.Drift{{Object: "snapshot schedule", Field: "settings", Want: "as committed", Got: "different"}}
	}
	return nil
}

func (s *Subsystem) zfs(ctx context.Context, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, s.o.Limit)
	defer cancel()
	out, err := s.o.Exec(cctx, s.o.Zfs, args...)
	if cctx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
		return out, fmt.Errorf("zfs %s didn't finish within %s", args[0], s.o.Limit)
	}
	return out, err
}

func (s *Subsystem) data() string { return s.o.Pool + "/data" }

func (s *Subsystem) containers() map[string]string {
	if s.o.Containers == nil {
		return nil
	}
	return s.o.Containers()
}

// inTree says whether ds is root or below it.
func inTree(root, ds string) bool { return ds == root || strings.HasPrefix(ds, root+"/") }

// DatasetOf is the ZFS dataset for a label: config is the running boot environment's.
func (s *Subsystem) DatasetOf(label string) (string, error) {
	switch {
	case label == "config":
		be := ""
		if s.o.RunningBE != nil {
			be = s.o.RunningBE()
		}
		if be == "" {
			return "", errors.New("the running boot environment is not known, so its config dataset is not")
		}
		return s.data() + "/config-" + be, nil
	case label == "state" || label == "log" || label == "metrics":
		return s.data() + "/" + label, nil
	case strings.HasPrefix(label, "addon:") && len(label) > 6:
		return s.data() + "/addon/" + label[6:], nil
	case strings.HasPrefix(label, "container:") && len(label) > 10:
		if ds, ok := s.containers()[label[10:]]; ok {
			return ds, nil
		}
		return "", badArg("dataset", "E-SNAP-9", "there is no container %q with datasets", label[10:])
	}
	return "", badArg("dataset", "E-SNAP-9", "%q is not config, state, log, metrics, addon:<name> or container:<name>", label)
}

// LabelOf is the label a dataset is listed under, and false for one the view does not show.
func (s *Subsystem) LabelOf(ds string) (label, be string, ok bool) {
	for name, root := range s.containers() {
		if ds == root {
			return "container:" + name, "", true
		}
	}
	rest, found := strings.CutPrefix(ds, s.data()+"/")
	if !found {
		return "", "", false
	}
	switch {
	case strings.HasPrefix(rest, "config-"):
		return "config", strings.TrimPrefix(rest, "config-"), true
	case rest == "state" || rest == "log" || rest == "metrics":
		return rest, "", true
	case strings.HasPrefix(rest, "addon/") && strings.Count(rest, "/") == 1:
		return "addon:" + rest[6:], "", true
	}
	return "", "", false
}

func dash(v string) string {
	if v == "-" {
		return ""
	}
	return v
}

// List reads the snapshots of the data datasets.
func (s *Subsystem) List(ctx context.Context) ([]Snap, error) {
	snaps, err := s.listUnder(ctx, s.data())
	if err != nil {
		return nil, err
	}
	// A container whose pool-dataset is not under data has its snapshots elsewhere.
	for _, root := range s.containers() {
		if !inTree(s.data(), root) {
			more, err := s.listUnder(ctx, root)
			if err != nil {
				return nil, err
			}
			snaps = append(snaps, more...)
		}
	}
	return snaps, nil
}

func (s *Subsystem) listUnder(ctx context.Context, root string) ([]Snap, error) {
	out, err := s.zfs(ctx, "list", "-Hp", "-t", "snapshot", "-r", "-o",
		"name,creation,used,referenced,written,userrefs,clones,"+PropOrigin+","+PropBy+","+PropRevision+","+PropComment, root)
	if err != nil {
		return nil, fmt.Errorf("zfs list: %s", firstLine(out, err))
	}
	var snaps []Snap
	for _, l := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		f := strings.Split(l, "\t")
		if len(f) < 11 {
			continue
		}
		ds, name, _ := strings.Cut(f[0], "@")
		cr, _ := strconv.ParseInt(f[1], 10, 64)
		sn := Snap{Dataset: ds, Name: name, Created: time.Unix(cr, 0).UTC(), Origin: dash(f[7]), By: dash(f[8]), Revision: dash(f[9]), Comment: dash(f[10])}
		sn.Used, _ = strconv.ParseInt(f[2], 10, 64)
		sn.Refer, _ = strconv.ParseInt(f[3], 10, 64)
		sn.Written, _ = strconv.ParseInt(dash(f[4]), 10, 64)
		if n, _ := strconv.Atoi(f[5]); n > 0 {
			sn.Holds = s.holds(ctx, f[0])
			if len(sn.Holds) == 0 {
				sn.Holds = []string{"held"}
			}
		}
		if c := dash(f[6]); c != "" {
			sn.Clones = strings.Split(c, ",")
		}
		snaps = append(snaps, sn)
	}
	return snaps, nil
}

func (s *Subsystem) holds(ctx context.Context, snap string) []string {
	out, err := s.zfs(ctx, "holds", "-H", snap)
	if err != nil && len(out) == 0 {
		return nil
	}
	var tags []string
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Split(l, "\t"); len(f) >= 2 {
			tags = append(tags, f[1])
		}
	}
	return tags
}

// ViewPaths implements the view interface.
func (s *Subsystem) ViewPaths() []string { return []string{system.SnapshotPath} }

// View implements the view interface: one row per snapshot.
func (s *Subsystem) View(ctx context.Context, _ string, _ map[string]string) ([]map[string]any, error) {
	snaps, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	rows := []map[string]any{}
	for _, sn := range snaps {
		label, be, ok := s.LabelOf(sn.Dataset)
		if !ok {
			continue
		}
		rows = append(rows, map[string]any{"name": label + "@" + sn.Name, "dataset": label, "boot-environment": be, "created": sn.Created.Format(time.RFC3339),
			"used": strconv.FormatInt(sn.Used, 10), "referenced": strconv.FormatInt(sn.Refer, 10), "written": strconv.FormatInt(sn.Written, 10),
			"origin": OriginOf(sn), "revision": sn.Revision, "comment": sn.Comment, "holds": strings.Join(sn.Holds, ", "), "clones": strings.Join(sn.Clones, ", "), "by": sn.By})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i]["created"].(string) > rows[j]["created"].(string) })
	return rows, nil
}

// find resolves a listed name, label@snapshot, to its snapshot.
func (s *Subsystem) find(ctx context.Context, listed string) (Snap, error) {
	label, name, ok := strings.Cut(listed, "@")
	if !ok || name == "" {
		return Snap{}, badArg("name", "E-SNAP-10", "%q is not a snapshot as listed (dataset@snapshot)", listed)
	}
	snaps, err := s.List(ctx)
	if err != nil {
		return Snap{}, err
	}
	for _, sn := range snaps {
		if l, _, ok := s.LabelOf(sn.Dataset); ok && l == label && sn.Name == name {
			return sn, nil
		}
	}
	return Snap{}, badArg("name", "E-SNAP-6", "no snapshot %s", listed)
}

// problem is a rule's refusal. A bad snapshot name is the caller's argument (E-SNAP-1); the others are
// about the snapshot's state or what may be done to its dataset.
func problem(code, rule, msg string) error {
	p := &schema.Problem{Severity: schema.SevError, Code: code, Path: system.SnapshotPath, ID: schema.SingletonID, Rule: rule, Message: msg}
	if code == "E-SNAP-1" {
		return &refusal{p, recon.BadArg("name", code, "%s", msg)}
	}
	return &refusal{p, recon.Refused(code, "%s", msg)}
}

// CanRemove is E-SNAP-2: a snapshot with a hold, or that something was cloned from, is not removed.
func CanRemove(sn Snap) error {
	if strings.HasPrefix(sn.Name, "update-") {
		return problem("E-SNAP-2", "update", fmt.Sprintf("%s was taken for the boot environment %s and goes with it: remove the boot environment instead", sn.Name, strings.TrimPrefix(sn.Name, "update-")))
	}
	if len(sn.Holds) > 0 {
		return problem("E-SNAP-2", "held", fmt.Sprintf("%s is held (%s): release it first", sn.Name, strings.Join(sn.Holds, ", ")))
	}
	if len(sn.Clones) > 0 {
		return problem("E-SNAP-2", "clones", fmt.Sprintf("%s has clones (%s), which depend on it", sn.Name, strings.Join(sn.Clones, ", ")))
	}
	return nil
}

// CanRestore is the rule for what a restore may touch (A-1420). The state dataset holds the security
// floor, the update index's anti-rollback record, TOTP's last steps, the lockout counters and the
// operators' keys, all of which must never go back; logs are evidence; metrics gain nothing.
func CanRestore(label string) error {
	switch {
	case label == "state", label == "log", label == "metrics":
		why := map[string]string{
			"state":   "it holds the security floor, the update index's rollback record, the second factor's last codes, the lockout counters and the operators' keys, all of which must never go back",
			"log":     "the logs are evidence, and rolling them back destroys it",
			"metrics": "rolling back the metrics gains nothing",
		}[label]
		return problem("E-SNAP-3", "dataset", fmt.Sprintf("%s is not restored: %s", label, why))
	}
	return nil
}

// Action implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string { return []string{system.SnapshotPath} }

// Action implements recon.ActionSource.
func (s *Subsystem) Action(ctx context.Context, _, name string, _ *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	str := func(k string) string { v, _ := args[k].(string); return v }
	switch name {
	case "add":
		return s.add(ctx, str("dataset"), str("name"), str("comment"))
	case "remove", "hold", "release", "comment", "restore":
		sn, err := s.find(ctx, str("name"))
		if err != nil {
			return nil, err
		}
		switch name {
		case "remove":
			if err := CanRemove(sn); err != nil {
				return nil, err
			}
			if out, err := s.zfs(ctx, append(s.treeFlag(sn, "destroy"), sn.Full())...); err != nil {
				return nil, fmt.Errorf("zfs destroy: %s", firstLine(out, err))
			}
		case "hold":
			if out, err := s.zfs(ctx, append(s.treeFlag(sn, "hold"), HoldKeep, sn.Full())...); err != nil && !strings.Contains(string(out), "already exists") {
				return nil, fmt.Errorf("zfs hold: %s", firstLine(out, err))
			}
		case "release":
			if out, err := s.zfs(ctx, append(s.treeFlag(sn, "release"), HoldKeep, sn.Full())...); err != nil {
				return nil, fmt.Errorf("zfs release: %s", firstLine(out, err))
			}
		case "comment":
			if out, err := s.zfs(ctx, "set", PropComment+"="+str("text"), sn.Full()); err != nil {
				return nil, fmt.Errorf("zfs set: %s", firstLine(out, err))
			}
		case "restore":
			return s.restore(ctx, sn, str("candidate"), str("ack"))
		}
		return map[string]any{"ok": true}, nil
	}
	return nil, recon.ErrNoAction
}

// treeFlag is a zfs command with -r when the snapshot is a container's, whose root and volumes carry
// the same snapshot name: removing or holding one without the rest would leave the others behind.
func (s *Subsystem) treeFlag(sn Snap, cmd string) []string {
	if l, _, ok := s.LabelOf(sn.Dataset); ok && strings.HasPrefix(l, "container:") {
		return []string{cmd, "-r"}
	}
	return []string{cmd}
}

// Expand turns an add's dataset argument into labels: a list, or all.
func (s *Subsystem) Expand(ctx context.Context, arg string) ([]string, error) {
	if arg == "" {
		arg = "config"
	}
	var labels []string
	for _, l := range strings.Split(arg, ",") {
		l = strings.TrimSpace(l)
		if l == "all" {
			labels = append(labels, "config", "state", "log", "metrics")
			out, err := s.zfs(ctx, "list", "-H", "-o", "name", "-d", "2", "-t", "filesystem", s.data())
			if err == nil {
				for _, ds := range strings.Fields(string(out)) {
					if lab, _, ok := s.LabelOf(ds); ok && strings.HasPrefix(lab, "addon:") {
						labels = append(labels, lab)
					}
				}
			}
			var names []string
			for n := range s.containers() {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				labels = append(labels, "container:"+n)
			}
			continue
		}
		if _, err := s.DatasetOf(l); err != nil {
			return nil, err
		}
		labels = append(labels, l)
	}
	seen := map[string]bool{}
	var out []string
	for _, l := range labels {
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	return out, nil
}

// AddArgs is the one zfs snapshot command for some labels: every name in one call, which ZFS takes
// atomically across the datasets, each with its marks.
func (s *Subsystem) AddArgs(labels []string, snap, origin, by, comment string, rev int) ([]string, error) {
	args := []string{"snapshot", "-o", PropOrigin + "=" + origin}
	if by != "" {
		args = append(args, "-o", PropBy+"="+by)
	}
	if comment != "" {
		args = append(args, "-o", PropComment+"="+comment)
	}
	if rev > 0 {
		args = append(args, "-o", PropRevision+"="+strconv.Itoa(rev))
	}
	var versions []string
	for _, l := range labels {
		if kind, name, ok := strings.Cut(l, ":"); ok && kind == "addon" && s.o.VersionOf != nil {
			if v := s.o.VersionOf(kind, name); v != "" {
				versions = append(versions, l+"="+v)
			}
		}
	}
	if len(versions) > 0 {
		args = append(args, "-o", PropVersions+"="+strings.Join(versions, " "))
	}
	for _, l := range labels {
		ds, err := s.DatasetOf(l)
		if err != nil {
			return nil, err
		}
		args = append(args, ds+"@"+snap)
	}
	return args, nil
}

func (s *Subsystem) add(ctx context.Context, dataset, name, comment string) (map[string]any, error) {
	labels, err := s.Expand(ctx, dataset)
	if err != nil {
		return nil, err
	}
	now := s.o.Now()
	if name == "" {
		name = "manual-" + now.UTC().Format("20060102T150405Z")
	} else if err := ValidName(name); err != nil {
		return nil, problem("E-SNAP-1", "name", strings.TrimPrefix(err.Error(), "E-SNAP-1: "))
	}
	rev := 0
	if s.o.Revision != nil {
		rev = s.o.Revision()
	}
	args, err := s.AddArgs(labels, name, "manual", "", comment, rev)
	if err != nil {
		return nil, err
	}
	// A container's snapshot is its root and every volume at once: they all go in the one command, which
	// ZFS takes atomically, so a restore puts them back to the same instant (A-1744).
	for _, l := range labels {
		if !strings.HasPrefix(l, "container:") {
			continue
		}
		top, _ := s.DatasetOf(l)
		tree, err := s.tree(ctx, top)
		if err != nil {
			return nil, err
		}
		for _, ds := range tree {
			if ds != top {
				args = append(args, ds+"@"+name)
			}
		}
	}
	if out, err := s.zfs(ctx, args...); err != nil {
		return nil, fmt.Errorf("zfs snapshot: %s", firstLine(out, err))
	}
	return map[string]any{"snapshot": name, "datasets": labels}, nil
}

func (s *Subsystem) restore(ctx context.Context, sn Snap, candidate, ack string) (map[string]any, error) {
	label, _, _ := s.LabelOf(sn.Dataset)
	if err := CanRestore(label); err != nil {
		return nil, err
	}
	if label == "config" {
		return s.restoreConfig(ctx, sn, candidate, ack)
	}
	kind, name, _ := strings.Cut(label, ":")
	if err := s.versionMatches(ctx, sn, label, kind, name); err != nil {
		return nil, err
	}
	if s.o.Stop == nil || s.o.Start == nil {
		return nil, recon.Unavailable("E-SNAP-7", "restoring a %s's dataset needs the %s host to stop and start it, and this daemon has none", kind, kind)
	}
	all, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	var newer []string
	for _, o := range all {
		if o.Dataset == sn.Dataset && o.Created.After(sn.Created) {
			newer = append(newer, o.Name)
		}
	}
	if len(newer) > 0 && ack != "destroy-newer" {
		return nil, problem("E-SNAP-3", "newer", fmt.Sprintf("%d newer snapshots exist (%s) and a rollback destroys them: ack=destroy-newer to go on", len(newer), strings.Join(newer, ", ")))
	}
	if err := s.o.Stop(ctx, kind, name); err != nil {
		return nil, fmt.Errorf("stopping %s %s: %w", kind, name, err)
	}
	args := []string{"rollback"}
	if len(newer) > 0 {
		args = append(args, "-r")
	}
	var out []byte
	var rerr error
	rolled := []string{sn.Full()}
	if kind == "container" {
		// ZFS has no recursive rollback: each dataset that has the snapshot is rolled back, the container's
		// own first, with it stopped so nothing is written in between.
		var in []Snap
		for _, o := range all {
			if o.Name == sn.Name && inTree(sn.Dataset, o.Dataset) {
				in = append(in, o)
			}
		}
		sort.Slice(in, func(i, j int) bool { return in[i].Dataset < in[j].Dataset })
		rolled = nil
		for _, o := range in {
			rolled = append(rolled, o.Full())
		}
	}
	for i, full := range rolled {
		recon.Report(ctx, int64(i), int64(len(rolled)), "datasets", "rolling back "+full)
		if out, rerr = s.zfs(ctx, append(append([]string{}, args...), full)...); rerr != nil {
			break
		}
	}
	// The thing is started again whether or not the rollback worked.
	serr := s.o.Start(ctx, kind, name)
	if rerr != nil {
		return nil, fmt.Errorf("zfs rollback: %s", firstLine(out, rerr))
	}
	if serr != nil {
		return nil, fmt.Errorf("the rollback is done, but starting %s %s failed: %w", kind, name, serr)
	}
	return map[string]any{"restored": sn.Full(), "destroyed": newer, "datasets": rolled}, nil
}

// tree is a dataset and everything below it.
func (s *Subsystem) tree(ctx context.Context, root string) ([]string, error) {
	out, err := s.zfs(ctx, "list", "-H", "-o", "name", "-r", root)
	if err != nil {
		return nil, fmt.Errorf("zfs list: %s", firstLine(out, err))
	}
	var ds []string
	for _, n := range strings.Fields(string(out)) {
		if inTree(root, n) {
			ds = append(ds, n)
		}
	}
	return ds, nil
}

func firstLine(out []byte, err error) string {
	l := strings.TrimSpace(string(out))
	if i := strings.IndexByte(l, '\n'); i >= 0 {
		l = l[:i]
	}
	if l == "" && err != nil {
		return err.Error()
	}
	return l
}

// --- the schedule ---

// Tick is one look: at a new slot it takes the scheduled snapshot and then applies retention. A slot is
// the hour, counted from the wall clock but remembered, so a clock step cannot take two for one hour.
func (s *Subsystem) Tick(ctx context.Context) {
	now := s.o.Now()
	s.mu.Lock()
	set, applied := s.set, s.applied
	slot := now.UTC().Format("2006010215")
	if !applied || slot == s.lastSlot || (set.Keep == Keep{}) {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	period := SlotPeriod(now.Truncate(time.Hour), tz.Local())
	labels := []string{"config"}
	if set.IncludeState {
		labels = append(labels, "state")
	}
	rev := 0
	if s.o.Revision != nil {
		rev = s.o.Revision()
	}
	args, err := s.AddArgs(labels, ScheduledName(period, now.Truncate(time.Hour)), "schedule", "schedule", "", rev)
	var out []byte
	if err == nil {
		out, err = s.zfs(ctx, args...)
	}
	if err != nil && !strings.Contains(string(out), "dataset already exists") {
		msg := err.Error()
		if len(out) > 0 {
			msg = firstLine(out, err)
		}
		s.mu.Lock()
		s.failed = "the scheduled snapshot failed: " + msg
		s.mu.Unlock()
		s.o.Log.Warn("the scheduled snapshot failed", "topic", "snapshot", "error", msg)
		return // the slot is not marked, so the next look tries again
	}
	s.mu.Lock()
	s.lastSlot, s.failed = slot, ""
	s.mu.Unlock()
	s.retain(ctx, set, now, ScheduledName(period, now.Truncate(time.Hour)))
}

func (s *Subsystem) retain(ctx context.Context, set Settings, now time.Time, fresh string) {
	snaps, err := s.List(ctx)
	if err != nil {
		s.o.Log.Warn("retention could not list the snapshots", "topic", "snapshot", "error", err)
		return
	}
	n := Ahead(snaps, now)
	s.mu.Lock()
	s.ahead = n
	s.mu.Unlock()
	g := s.o.Guard
	if g == nil {
		g = clockguard.Shared
	}
	// A clock that is not trusted and a snapshot just taken beside real ones stamped later than now: the
	// clock may be behind, and the one just taken is the one not to believe. With a trusted clock the
	// later ones are the wrong ones (A-3180), as before.
	var suspect map[string]bool
	if !g.Trusted() {
		later := map[string]bool{}
		for _, sn := range snaps {
			if IsScheduled(sn) && sn.Name != fresh && sn.Created.After(now) {
				later[sn.Dataset] = true
			}
		}
		for _, sn := range snaps {
			if IsScheduled(sn) && sn.Name == fresh && later[sn.Dataset] {
				if suspect == nil {
					suspect = map[string]bool{}
				}
				suspect[sn.Full()] = true
			}
		}
	}
	gone := RetentionSuspect(snaps, set.Keep, now, tz.Local(), suspect)
	// Snapshots are counted in buckets, so a step alone takes few; it is held all the same with every other
	// cut by the clock.
	if !g.AllowFrom("the snapshots", len(gone), len(snaps), 1<<30) {
		return
	}
	for _, sn := range gone {
		if out, err := s.zfs(ctx, "destroy", sn.Full()); err != nil {
			s.o.Log.Warn("retention could not remove a snapshot", "topic", "snapshot", "snapshot", sn.Full(), "error", firstLine(out, err))
		}
	}
}

// Alerts implements recon.Alerter: snapshot-failed until the next success.
func (s *Subsystem) Alerts(context.Context, recon.State) []recon.Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []recon.Alert
	if s.failed != "" {
		out = append(out, recon.Alert{Kind: "snapshot-failed", Severity: alarm.Warning, Detail: s.failed})
	}
	if s.ahead > 0 {
		// A clock that was ahead stamped them; they keep a place in the retention only while there is
		// room, and give way to new ones (A-3180).
		out = append(out, recon.Alert{Kind: "snapshot-ahead", Severity: alarm.Info, Detail: fmt.Sprintf("%d scheduled snapshots are stamped later than the clock, which was ahead when they were taken or is behind now: they are kept while there is room, and new snapshots take their places one for one", s.ahead)})
	}
	return out
}

// Run looks every minute.
func (s *Subsystem) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Tick(ctx)
		}
	}
}

// RunningBootEnvironment reads the running boot environment's name from a mounts table: the dataset
// mounted at / is <pool>/ROOT/<name>.
func RunningBootEnvironment(mounts string) string {
	for _, l := range strings.Split(mounts, "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 && f[1] == "/" && f[2] == "zfs" {
			if i := strings.LastIndex(f[0], "/"); i >= 0 {
				return f[0][i+1:]
			}
		}
	}
	return ""
}

// versionMatches is the refusal for a restore across a version: the snapshot says which version of the
// addon it was taken under, and the data may not suit another. A snapshot that records none (an older
// one, or an addon whose version was not known) is let through, and the result says so.
func (s *Subsystem) versionMatches(ctx context.Context, sn Snap, label, kind, name string) error {
	if s.o.VersionOf == nil || kind != "addon" {
		return nil
	}
	out, err := s.zfs(ctx, "get", "-H", "-o", "value", PropVersions, sn.Full())
	if err != nil {
		return fmt.Errorf("zfs get: %s", firstLine(out, err))
	}
	for _, f := range strings.Fields(string(out)) {
		l, v, _ := strings.Cut(f, "=")
		if l != label {
			continue
		}
		if now := s.o.VersionOf(kind, name); now != v {
			return problem("E-SNAP-3", "version", fmt.Sprintf("%s was taken under version %s and %s %s is %s now: a restore across a version is refused", sn.Name, v, kind, name, now))
		}
	}
	return nil
}
