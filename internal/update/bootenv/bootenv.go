// Package bootenv keeps boot environments: making one for an update, its config clone, marking
// what it is and how its trial went, listing them, retention, and removing one with the clones that
// depend on it (09-updates.md, 08-os-platform.md).
//
// A boot environment is zroot/ROOT/<name>, and its config is zroot/data/config-<name>, a clone of
// a snapshot of the config it was updated from. Each carries what it is in properties, so nothing
// needs mounting to list them (M10's audit, "BE properties").
package bootenv

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Properties on a boot environment.
const (
	PropTrial       = "org.flintwall:trial"
	PropReason      = "org.flintwall:trial-reason"
	PropVersion     = "org.flintwall:version"
	PropCounter     = "org.flintwall:counter"
	PropSchema      = "org.flintwall:schema"
	PropAlpine      = "org.flintwall:alpine"
	PropKernel      = "org.flintwall:kernel"
	PropInstalled   = "org.flintwall:installed"
	PropInstalledBy = "org.flintwall:installed-by"
	PropFrom        = "org.flintwall:from"
	PropPinned      = "org.flintwall:pinned"
	PropNote        = "org.flintwall:note"
	PropZFS         = "org.flintwall:zfs"
	PropBootMenu    = "org.flintwall:boot-menu"
	// PropConfigRev is on a config clone: the revision of the running config it was cloned at.
	PropConfigRev = "org.flintwall:config-revision"
)

// Trial states, one set everywhere (M10's audit, item 1). Empty is a boot environment the
// installer made, which is as good as committed.
const (
	Preparing = "preparing" // being made: a start of the updater destroys anything left so
	Prepared  = "prepared"  // whole, with its config, not armed
	Pending   = "pending"   // armed, or on trial
	Committed = "committed"
	Failed    = "failed"
)

// Root is where boot environments live, and Data where their configs do.
const (
	Root = Pool + "/ROOT"
	Data = Pool + "/data"
)

// Dataset and Config name a boot environment's datasets.
func Dataset(name string) string { return Root + "/" + name }

// Config is a boot environment's config dataset.
func Config(name string) string { return Data + "/config-" + name }

// BE is one boot environment, as List reads it.
type BE struct {
	Name, Dataset    string
	Version          string
	Alpine, Kernel   string
	Counter, Schema  int
	Installed        time.Time
	InstalledBy      string
	State, Reason    string
	From             string
	Pinned           bool
	Running, Default bool
	Used, ConfigUsed int64
	// Frees is what removing it would free: its dataset and its config clone, when nothing is cloned from
	// the clone, as zfs destroy -nvp counts them. Zero when that can't be worked out.
	Frees          int64
	ConfigRevision int
	HasConfig      bool
	ConfigOrigin   string
	// Note is the operator's label, ZFS and BootMenu the versions this image carries.
	Note, ZFS, BootMenu string
	DependentConfigs    []string
}

// Manager does the work.
type Manager struct {
	ZFS ZFS
	Now func() time.Time
	// MountDir is where a new boot environment is mounted while it's filled.
	MountDir string
	// ReadSchema finds the config schema of a boot environment that records none, from the manifest
	// inside its dataset (the installer's own never had the property). List writes what it finds, so
	// it is asked once. Nil, or an error, leaves the schema unknown, which is 0.
	ReadSchema func(b BE) (int, error)
}

var nameRe = regexp.MustCompile(`^fw-[0-9A-Za-z.-]{1,64}$`)

// NextName is fw-<version>, then fw-<version>-2 and so on, so a reinstall or a retry after a failed
// trial never collides. The name is a label: the trial record names the dataset's GUID too.
func NextName(version string, existing []string) string {
	base := "fw-" + version
	if !slices.Contains(existing, base) {
		return base
	}
	for i := 2; ; i++ {
		n := base + "-" + strconv.Itoa(i)
		if !slices.Contains(existing, n) {
			return n
		}
	}
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// Names lists the boot environments' names.
func (m *Manager) Names() ([]string, error) {
	kids, err := m.ZFS.Children(Root)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, k := range kids {
		out = append(out, path.Base(k))
	}
	return out, nil
}

// List reads every boot environment. running is the dataset / is mounted from.
func (m *Manager) List(running string) ([]BE, error) {
	names, err := m.Names()
	if err != nil {
		return nil, err
	}
	bootfs, err := m.ZFS.Bootfs()
	if err != nil {
		return nil, err
	}
	var out []BE
	for _, n := range names {
		ds := Dataset(n)
		get := func(p string) string { v, _ := m.ZFS.Get(ds, p); return v }
		b := BE{Name: n, Dataset: ds, Version: get(PropVersion), Alpine: get(PropAlpine), Kernel: get(PropKernel),
			Counter: atoi(get(PropCounter)), Schema: atoi(get(PropSchema)), InstalledBy: get(PropInstalledBy),
			State: get(PropTrial), Reason: get(PropReason), From: get(PropFrom), Pinned: get(PropPinned) == "yes",
			Running: ds == running, Default: ds == bootfs}
		if b.Version == "" {
			b.Version = strings.TrimPrefix(n, "fw-")
		}
		if b.Schema == 0 && m.ReadSchema != nil && b.State != Preparing {
			if v, err := m.ReadSchema(b); err == nil && v > 0 {
				b.Schema = v
				_ = m.ZFS.Set(ds, map[string]string{PropSchema: strconv.Itoa(v)})
			}
		}
		b.Installed, _ = time.Parse(time.RFC3339, get(PropInstalled))
		b.Note, b.ZFS, b.BootMenu = get(PropNote), get(PropZFS), get(PropBootMenu)
		b.Used, _ = m.ZFS.Space(ds)
		b.Frees, _ = m.ZFS.Frees(ds)
		cfg := Config(n)
		if m.ZFS.Exists(cfg) {
			b.HasConfig = true
			b.ConfigUsed, _ = m.ZFS.Space(cfg)
			v, _ := m.ZFS.Get(cfg, PropConfigRev)
			b.ConfigRevision = atoi(v)
			b.ConfigOrigin, _ = m.ZFS.Get(cfg, "origin")
			snaps, _ := m.ZFS.Snapshots(cfg)
			for _, s := range snaps {
				cl, _ := m.ZFS.Clones(s)
				b.DependentConfigs = append(b.DependentConfigs, cl...)
			}
			if len(b.DependentConfigs) == 0 {
				if n, err := m.ZFS.Frees(cfg); err == nil {
					b.Frees += n
				}
			}
		}
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Installed.Equal(out[j].Installed) {
			return out[i].Installed.After(out[j].Installed)
		}
		return out[i].Name > out[j].Name
	})
	return out, nil
}

// Spec says what's being made.
type Spec struct {
	Version, Alpine, Kernel string
	Counter, Schema         int
	InstalledBy             string
	// ZFS and BootMenu are the OpenZFS and boot menu versions the image carries, for what a pool upgrade may enable.
	ZFS, BootMenu string
	// From is the running boot environment's name, whose config is cloned.
	From string
}

// Create makes a new boot environment, marked preparing before anything is written into it, and
// mounts it read-write at MountDir. The caller fills it, then calls Seal.
func (m *Manager) Create(s Spec) (string, error) {
	names, err := m.Names()
	if err != nil {
		return "", err
	}
	// A name whose config dataset is still there is taken too: a config left behind by something that
	// destroyed the root alone would fail the install at the config clone.
	taken := append(slices.Clone(names), m.configNames()...)
	name := NextName(s.Version, taken)
	if !nameRe.MatchString(name) {
		return "", fmt.Errorf("version %q doesn't make a boot environment name", s.Version)
	}
	props := map[string]string{
		"canmount": "noauto", "mountpoint": "/",
		PropTrial: Preparing, PropVersion: s.Version, PropCounter: strconv.Itoa(s.Counter), PropSchema: strconv.Itoa(s.Schema),
		PropAlpine: s.Alpine, PropKernel: s.Kernel, PropInstalled: m.Now().UTC().Format(time.RFC3339),
		PropInstalledBy: s.InstalledBy, PropFrom: s.From, PropZFS: s.ZFS, PropBootMenu: s.BootMenu,
	}
	if err := m.ZFS.Create(Dataset(name), props); err != nil {
		return "", err
	}
	if err := m.ZFS.Mount(Dataset(name), m.MountDir); err != nil {
		return name, err
	}
	return name, nil
}

// configNames lists the boot environment names that have a config dataset, whether or not the root is there.
func (m *Manager) configNames() []string {
	kids, err := m.ZFS.Children(Data)
	if err != nil {
		return nil
	}
	var out []string
	for _, k := range kids {
		if b := path.Base(k); strings.HasPrefix(b, "config-") {
			out = append(out, strings.TrimPrefix(b, "config-"))
		}
	}
	return out
}

// Seal unmounts a filled boot environment, snapshots it as @image, which verify compares with
// later, and makes it read-only.
func (m *Manager) Seal(name string) error {
	if err := m.ZFS.Unmount(m.MountDir); err != nil {
		return err
	}
	if err := m.ZFS.Snapshot(Dataset(name) + "@image"); err != nil {
		return err
	}
	return m.ZFS.Set(Dataset(name), map[string]string{"readonly": "on"})
}

// UpdateSnap is the name of the snapshots taken when name was made.
func UpdateSnap(name string) string { return "update-" + name }

// CloneConfig snapshots the running config and the state dataset as @update-<name>, and clones the
// config for the new boot environment, recording the revision it was cloned at.
func (m *Manager) CloneConfig(name, from string, revision int) error {
	snap := Config(from) + "@" + UpdateSnap(name)
	if err := m.ZFS.Snapshot(snap); err != nil {
		return err
	}
	// Held, so the snapshot view's remove, a retention pass or a hand-typed destroy cannot take what
	// the clone and a revert depend on. Destroy releases it for the code that owns it.
	if err := m.ZFS.Hold(snap, HoldUpdate); err != nil {
		return err
	}
	state := Data + "/state@" + UpdateSnap(name)
	if !m.ZFS.Exists(state) {
		if err := m.ZFS.Snapshot(state); err != nil {
			return err
		}
		if err := m.ZFS.Hold(state, HoldUpdate); err != nil {
			return err
		}
	}
	return m.ZFS.Clone(snap, Config(name), map[string]string{
		"canmount": "noauto", "mountpoint": "/config", "exec": "off", "setuid": "off", "devices": "off",
		PropConfigRev: strconv.Itoa(revision),
	})
}

// Reclone makes the clone again if the running config has moved on since it was made, so a commit
// between prepare and the reboot is on the new version (M10's audit, item 8). It says whether it
// did. The caller runs the migrations again after.
func (m *Manager) Reclone(name, from string, revision int) (bool, error) {
	v, err := m.ZFS.Get(Config(name), PropConfigRev)
	if err != nil {
		return false, err
	}
	if atoi(v) == revision {
		return false, nil
	}
	return true, m.Recut(name, from, revision)
}

// Recut makes a boot environment's config clone again from the running config, whatever revision
// it holds: a retried version's clone has been booted, and may have been changed by it.
func (m *Manager) Recut(name, from string, revision int) error {
	// The clone may hold snapshots of its own by now: the core's hourly one is taken while it runs, as it
	// was in the lab on 2026-11-24 (a retry then failed with "filesystem has children").
	// The new clone is made from the config of the version running now, which is not always the one the
	// failed version was first installed from: what goes is the snapshot the old clone came from.
	if !m.ZFS.Exists(Config(from)) {
		return fmt.Errorf("the running config, %s, is not there to clone", Config(from))
	}
	origin, _ := m.ZFS.Get(Config(name), "origin")
	var plan RemovePlan
	if _, err := m.destroyTree(Config(name), &plan); err != nil {
		return err
	}
	for _, snap := range []string{origin, Config(from) + "@" + UpdateSnap(name)} {
		if strings.Contains(snap, "@") && m.ZFS.Exists(snap) {
			if err := m.ZFS.Destroy(snap); err != nil {
				return err
			}
		}
	}
	return m.CloneConfig(name, from, revision)
}

// SetState marks a boot environment's trial state, with a reason for a failure.
func (m *Manager) SetState(name, state, reason string) error {
	props := map[string]string{PropTrial: state}
	if reason != "" || state == Failed {
		props[PropReason] = oneLine(reason)
	}
	return m.ZFS.Set(Dataset(name), props)
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 1000 {
		s = s[:1000]
	}
	return s
}

// State reads a boot environment's trial state.
func (m *Manager) State(name string) (string, error) { return m.ZFS.Get(Dataset(name), PropTrial) }

// Commit makes a boot environment the default: bootfs, then the mark, then a sync, in that order,
// so a power cut between them leaves the box booting it with a mark the report reads as committed
// or pending, never the reverse.
func (m *Manager) Commit(name string) error {
	if err := m.ZFS.SetBootfs(Dataset(name)); err != nil {
		return err
	}
	if err := m.SetState(name, Committed, ""); err != nil {
		return err
	}
	if err := m.ZFS.Inherit(Dataset(name), PropReason); err != nil {
		return err
	}
	return m.ZFS.Sync()
}

// Pin keeps a boot environment whatever retention says.
// SetNote sets or clears (empty) a boot environment's label.
func (m *Manager) SetNote(name, text string) error {
	if !m.ZFS.Exists(Dataset(name)) {
		return fmt.Errorf("no boot environment %s", name)
	}
	if text == "" {
		return m.ZFS.Inherit(Dataset(name), PropNote)
	}
	return m.ZFS.Set(Dataset(name), map[string]string{PropNote: text})
}

func (m *Manager) Pin(name string, on bool) error {
	if !m.ZFS.Exists(Dataset(name)) {
		return fmt.Errorf("no boot environment %s", name)
	}
	if on {
		return m.ZFS.Set(Dataset(name), map[string]string{PropPinned: "yes"})
	}
	return m.ZFS.Inherit(Dataset(name), PropPinned)
}

// Discard removes a boot environment that never booted: one being prepared, prepared, or whose
// preparation failed, with its config clone and the snapshots made for it.
func (m *Manager) Discard(name string) error {
	ds := Dataset(name)
	if !m.ZFS.Exists(ds) {
		return nil
	}
	// Only a boot environment that never booted: one marked committed, failed or not marked at all has
	// been on the box, and destroying it can't be undone.
	switch st, _ := m.State(name); st {
	case Preparing, Prepared, Pending:
	default:
		return fmt.Errorf("%s is %s, not a boot environment that was never booted: remove it instead", name, stateWord(st))
	}
	from, _ := m.ZFS.Get(ds, PropFrom)
	var errs []error
	if m.ZFS.Exists(Config(name)) {
		errs = append(errs, m.ZFS.Destroy(Config(name)))
	}
	if from != "" && m.ZFS.Exists(Config(from)+"@"+UpdateSnap(name)) {
		errs = append(errs, m.ZFS.Destroy(Config(from)+"@"+UpdateSnap(name)))
	}
	if s := Data + "/state@" + UpdateSnap(name); m.ZFS.Exists(s) {
		errs = append(errs, m.ZFS.Destroy(s))
	}
	if s := ds + "@image"; m.ZFS.Exists(s) {
		errs = append(errs, m.ZFS.Destroy(s))
	}
	_ = m.ZFS.Unmount(m.MountDir)
	errs = append(errs, m.ZFS.Destroy(ds))
	return errors.Join(errs...)
}

func stateWord(st string) string {
	if st == "" {
		return "a kept version"
	}
	return st
}

// CleanInterrupted discards every boot environment still marked preparing: a power cut or crash
// part-way through making one (M10's audit, "Interrupted preparation").
func (m *Manager) CleanInterrupted() ([]string, error) {
	names, err := m.Names()
	if err != nil {
		return nil, err
	}
	var gone []string
	for _, n := range names {
		if st, _ := m.State(n); st == Preparing {
			if err := m.Discard(n); err != nil {
				return gone, fmt.Errorf("discarding %s, left half-made: %w", n, err)
			}
			gone = append(gone, n)
		}
	}
	return gone, nil
}

// RemovePlan says what removing a boot environment would do, before it's done, for the action's
// preview.
type RemovePlan struct {
	Name  string
	Steps []string
}

// Remove deletes a boot environment and its config. The running one, the default, and one armed
// or on trial are refused. A config other configs were cloned from is promoted away first, as ZFS
// won't destroy an origin, and the update snapshots that existed only for it go too.
func (m *Manager) Remove(name, running string) (RemovePlan, error) {
	plan := RemovePlan{Name: name}
	ds := Dataset(name)
	if !m.ZFS.Exists(ds) {
		return plan, fmt.Errorf("no boot environment %s", name)
	}
	bootfs, _ := m.ZFS.Bootfs()
	st, _ := m.State(name)
	switch {
	case ds == running:
		return plan, errors.New("it's the one running")
	case ds == bootfs:
		return plan, errors.New("it's the default, which boots next: activate another first")
	case st == Pending:
		return plan, errors.New("it's armed for a trial: cancel the update first")
	}
	var moved []string
	if m.ZFS.Exists(Config(name)) {
		mv, err := m.destroyTree(Config(name), &plan)
		if err != nil {
			return plan, err
		}
		moved = append(moved, mv...)
	}
	for _, s := range moved {
		if _, short, _ := strings.Cut(s, "@"); !strings.HasPrefix(short, "update-") {
			continue
		}
		if cl, _ := m.ZFS.Clones(s); len(cl) == 0 {
			if err := m.ZFS.Destroy(s); err != nil {
				return plan, err
			}
			plan.Steps = append(plan.Steps, "destroy "+s)
		}
	}
	// The snapshot of its parent's config that this one's was cloned from. Left behind, installing
	// the same version again fails with "dataset already exists".
	if from, _ := m.ZFS.Get(ds, PropFrom); from != "" {
		if s := Config(from) + "@" + UpdateSnap(name); m.ZFS.Exists(s) {
			if cl, _ := m.ZFS.Clones(s); len(cl) == 0 {
				if err := m.ZFS.Destroy(s); err != nil {
					return plan, err
				}
				plan.Steps = append(plan.Steps, "destroy "+s)
			}
		}
	}
	// State snapshots made for this one, or by updates from it.
	names, _ := m.Names()
	for _, n := range append(names, name) {
		f, _ := m.ZFS.Get(Dataset(n), PropFrom)
		if n != name && f != name {
			continue
		}
		if s := Data + "/state@" + UpdateSnap(n); m.ZFS.Exists(s) {
			if err := m.ZFS.Destroy(s); err != nil {
				return plan, err
			}
			plan.Steps = append(plan.Steps, "destroy "+s)
		}
	}
	if _, err := m.destroyTree(ds, &plan); err != nil {
		return plan, err
	}
	return plan, m.ZFS.Sync()
}

// destroyTree destroys a file system, promoting a clone of its newest cloned snapshot first if it
// has one, so its dependents move off it. It returns the snapshots that moved to other datasets.
func (m *Manager) destroyTree(fs string, plan *RemovePlan) ([]string, error) {
	var moved []string
	for i := 0; i < 64; i++ {
		snaps, err := m.ZFS.Snapshots(fs)
		if err != nil {
			return nil, err
		}
		var latest string
		var clone string
		for _, s := range snaps {
			if cl, _ := m.ZFS.Clones(s); len(cl) > 0 {
				latest, clone = s, cl[0]
			}
		}
		if latest == "" {
			break
		}
		before := map[string]bool{}
		for _, s := range snaps {
			before[s] = true
		}
		if err := m.ZFS.Promote(clone); err != nil {
			return nil, fmt.Errorf("promoting %s, so %s can go: %w", clone, fs, err)
		}
		plan.Steps = append(plan.Steps, "promote "+clone)
		after, _ := m.ZFS.Snapshots(clone)
		for _, s := range after {
			_, short, _ := strings.Cut(s, "@")
			if before[fs+"@"+short] {
				moved = append(moved, s)
			}
		}
	}
	snaps, err := m.ZFS.Snapshots(fs)
	if err != nil {
		return nil, err
	}
	for i := len(snaps) - 1; i >= 0; i-- {
		if err := m.ZFS.Destroy(snaps[i]); err != nil {
			return nil, err
		}
		plan.Steps = append(plan.Steps, "destroy "+snaps[i])
	}
	if err := m.ZFS.Destroy(fs); err != nil {
		return nil, err
	}
	plan.Steps = append(plan.Steps, "destroy "+fs)
	return moved, nil
}

// RetentionVictims lists what keep-versions would remove: of the previous versions that can be gone
// back to (committed, or the installer's), all beyond the newest keep; and a failed version once a
// newer version has committed. Failed versions do not count towards keep: one is always newer than
// the good version it was installed from, so counting them pushed the last known-good version out
// A failed version newer than every good one stays, as the box is back on the version it
// came from and the failure is still being looked at. Never the running, the default, a pinned one,
// or one not yet tried.
func RetentionVictims(bes []BE, keep int) []BE {
	var good, failed []BE
	var newestGood time.Time
	for _, b := range bes {
		if (b.State == "" || b.State == Committed) && b.Installed.After(newestGood) {
			newestGood = b.Installed
		}
		if b.Running || b.Default || b.Pinned {
			continue
		}
		switch b.State {
		case "", Committed:
			good = append(good, b)
		case Failed:
			failed = append(failed, b)
		}
	}
	var victims []BE
	if len(good) > keep {
		sort.SliceStable(good, func(i, j int) bool { return good[i].Installed.After(good[j].Installed) })
		victims = append(victims, good[keep:]...)
	}
	for _, b := range failed {
		if b.Installed.Before(newestGood) {
			victims = append(victims, b)
		}
	}
	sort.SliceStable(victims, func(i, j int) bool { return victims[i].Installed.After(victims[j].Installed) })
	return victims
}
