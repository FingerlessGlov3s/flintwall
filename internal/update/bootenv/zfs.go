package bootenv

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// ZFS is what boot environments need from ZFS. CmdZFS runs the real commands, and FakeZFS keeps
// ZFS's rules in memory, so every plan here is tested against the refusals ZFS would give.
type ZFS interface {
	// Children lists the file systems directly under a dataset.
	Children(parent string) ([]string, error)
	Exists(name string) bool
	// Lookup is Exists that tells "not there" from "could not tell": a failed zfs list (the pool busy at
	// early boot, the context ended) is an error, not a false.
	Lookup(name string) (bool, error)
	Get(name, prop string) (string, error)
	Set(name string, props map[string]string) error
	Inherit(name, prop string) error
	Create(name string, props map[string]string) error
	Snapshot(snap string) error
	// Hold puts a hold with a tag on a snapshot, so nothing else destroys it. Destroy of a snapshot
	// releases HoldUpdate first, so the boot environment code can still remove its own.
	Hold(snap, tag string) error
	// Snapshots lists a file system's snapshots, oldest first, as full names.
	Snapshots(fs string) ([]string, error)
	// Clones lists the file systems cloned from a snapshot.
	Clones(snap string) ([]string, error)
	Clone(snap, name string, props map[string]string) error
	// Destroy removes one file system or snapshot. ZFS refuses a file system with snapshots or
	// children, and a snapshot with clones, and so does this.
	Destroy(name string) error
	Promote(name string) error
	Bootfs() (string, error)
	SetBootfs(name string) error
	Sync() error
	Mount(name, dir string) error
	Unmount(dir string) error
	// Used and the space removing a dataset would free, in bytes.
	Space(name string) (used int64, err error)
	// Frees is what removing a file system, and everything under it, would free, as far as ZFS can say: its
	// used, or for one a clone depends on, what is not shared with the clone (CmdZFS.Frees). It is an
	// estimate of the pool's allocated space after the removal, not a promise.
	Frees(name string) (int64, error)
	// Diff lists what changed in a file system since a snapshot of it: one line a change, as zfs diff -H prints it.
	Diff(snap string) ([]string, error)
}

// HoldUpdate is the hold tag on the snapshots an update takes of the config and the state dataset.
const HoldUpdate = "flintwall-update"

// Pool is the pool's name everywhere in Flintwall.
const Pool = "zroot"

// Runner runs a command and returns its output, for CmdZFS.
type Runner func(ctx context.Context, name string, args ...string) (string, error)

// ExecRunner runs commands for real, with their error text in the error.
func ExecRunner(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// CmdZFS runs zfs and zpool.
type CmdZFS struct {
	Run Runner
	Ctx context.Context
}

func (c *CmdZFS) out(name string, args ...string) (string, error) {
	ctx := c.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	s, err := c.Run(ctx, name, args...)
	return strings.TrimSpace(s), err
}

func lines(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return strings.Split(strings.TrimSpace(s), "\n")
}

func propArgs(props map[string]string) []string {
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var a []string
	for _, k := range keys {
		a = append(a, "-o", k+"="+props[k])
	}
	return a
}

// Children implements ZFS.
func (c *CmdZFS) Children(parent string) ([]string, error) {
	s, err := c.out("zfs", "list", "-H", "-o", "name", "-t", "filesystem", "-d", "1", parent)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range lines(s) {
		if l != parent {
			out = append(out, l)
		}
	}
	return out, nil
}

// Exists implements ZFS.
func (c *CmdZFS) Exists(name string) bool {
	_, err := c.out("zfs", "list", "-H", "-o", "name", "-t", "all", name)
	return err == nil
}

// Lookup implements ZFS.
func (c *CmdZFS) Lookup(name string) (bool, error) {
	_, err := c.out("zfs", "list", "-H", "-o", "name", "-t", "all", name)
	switch {
	case err == nil:
		return true, nil
	case strings.Contains(err.Error(), "does not exist"):
		return false, nil
	}
	return false, err
}

// Get implements ZFS. A user property that isn't set reads as empty, where zfs prints "-".
func (c *CmdZFS) Get(name, prop string) (string, error) {
	s, err := c.out("zfs", "get", "-H", "-p", "-o", "value", prop, name)
	if s == "-" {
		s = ""
	}
	return s, err
}

// Set implements ZFS.
func (c *CmdZFS) Set(name string, props map[string]string) error {
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	args := []string{"set"}
	for _, k := range keys {
		args = append(args, k+"="+props[k])
	}
	_, err := c.out("zfs", append(args, name)...)
	return err
}

// Inherit implements ZFS.
func (c *CmdZFS) Inherit(name, prop string) error {
	_, err := c.out("zfs", "inherit", prop, name)
	return err
}

// Create implements ZFS.
func (c *CmdZFS) Create(name string, props map[string]string) error {
	_, err := c.out("zfs", append(append([]string{"create"}, propArgs(props)...), name)...)
	return err
}

// Snapshot implements ZFS.
func (c *CmdZFS) Snapshot(snap string) error {
	_, err := c.out("zfs", "snapshot", snap)
	return err
}

// Snapshots implements ZFS.
func (c *CmdZFS) Snapshots(fs string) ([]string, error) {
	s, err := c.out("zfs", "list", "-H", "-o", "name", "-t", "snapshot", "-s", "createtxg", "-d", "1", fs)
	return lines(s), err
}

// Clones implements ZFS.
func (c *CmdZFS) Clones(snap string) ([]string, error) {
	s, err := c.out("zfs", "get", "-H", "-o", "value", "clones", snap)
	if err != nil || s == "" || s == "-" {
		return nil, err
	}
	return strings.Split(s, ","), nil
}

// Clone implements ZFS.
func (c *CmdZFS) Clone(snap, name string, props map[string]string) error {
	_, err := c.out("zfs", append(append([]string{"clone"}, propArgs(props)...), snap, name)...)
	return err
}

// Destroy implements ZFS. Never -r or -R: every removal is planned, one dataset at a time.
func (c *CmdZFS) Destroy(name string) error {
	if strings.Contains(name, "@") {
		// Our own hold goes first. A snapshot with none says so, which is no matter.
		c.out("zfs", "release", HoldUpdate, name)
	}
	_, err := c.out("zfs", "destroy", name)
	return err
}

// Hold implements ZFS. A hold that is already there is no error.
func (c *CmdZFS) Hold(snap, tag string) error {
	out, err := c.out("zfs", "hold", tag, snap)
	if err != nil && strings.Contains(out, "already exists") {
		return nil
	}
	return err
}

// Promote implements ZFS.
func (c *CmdZFS) Promote(name string) error {
	_, err := c.out("zfs", "promote", name)
	return err
}

// Bootfs implements ZFS.
func (c *CmdZFS) Bootfs() (string, error) {
	s, err := c.out("zpool", "get", "-H", "-o", "value", "bootfs", Pool)
	if s == "-" {
		s = ""
	}
	return s, err
}

// SetBootfs implements ZFS.
func (c *CmdZFS) SetBootfs(name string) error {
	_, err := c.out("zpool", "set", "bootfs="+name, Pool)
	return err
}

// Sync implements ZFS.
func (c *CmdZFS) Sync() error {
	_, err := c.out("zpool", "sync", Pool)
	return err
}

// Mount implements ZFS.
// The mount point is made first, root's alone: /run starts empty at every boot, and mount refuses
// a point that isn't there ("canonicalization error", M10's eighth lab round).
func (c *CmdZFS) Mount(name, dir string) error {
	ctx := c.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return MountAt(ctx, c.Run, dir, "-t", "zfs", "-o", "zfsutil", name)
}

// MountAt is every mount fw-update makes: the point and its parents made first, root's alone, and
// read back as a directory, then mount with the arguments given and the point last. A point that
// still isn't there after making it is said, with what each parent is, rather than left to mount's
// "canonicalization error" (rounds 8 and 9).
func MountAt(ctx context.Context, run Runner, dir string, args ...string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("making the mount point %s: %w", dir, err)
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		var chain []string
		for p := dir; p != filepath.Dir(p); p = filepath.Dir(p) {
			st, err := os.Lstat(p)
			if err != nil {
				chain = append(chain, p+": "+err.Error())
			} else {
				chain = append(chain, p+": "+st.Mode().String())
			}
		}
		return fmt.Errorf("the mount point %s isn't a directory after making it: %s", dir, strings.Join(chain, "; "))
	}
	out, err := run(ctx, "mount", append(args, dir)...)
	if err != nil {
		return fmt.Errorf("%w (the point %s was there before mount ran)", err, dir)
	}
	_ = out
	return nil
}

// Unmount implements ZFS.
// The point it made is removed after, if empty: it's only ever an update's.
func (c *CmdZFS) Unmount(dir string) error {
	if _, err := c.out("umount", dir); err != nil {
		return err
	}
	_ = os.Remove(dir)
	return nil
}

// Space implements ZFS.
func (c *CmdZFS) Space(name string) (int64, error) {
	s, err := c.Get(name, "used")
	if err != nil {
		return 0, err
	}
	var n int64
	_, err = fmt.Sscan(s, &n)
	return n, err
}

// Frees implements ZFS. zfs destroy -nvp has no reclaim figure for a file system (it lists what would go; only
// a snapshot range gets "would reclaim", checked on OpenZFS 2.4.4 with a pool of files), so this works it out
// from the properties. A file system nothing is cloned from frees its used, snapshots and children in it. One
// whose snapshot a clone depends on can only go once the clone is promoted, and then only what is not shared
// with that snapshot is freed: what was written since the newest cloned snapshot (written@), and the space
// only each later snapshot holds. A pool of files with 7 MiB written after the snapshot freed 7.5 MB, where
// used said 28 MB (20 MB of it shared with the clone).
func (c *CmdZFS) Frees(name string) (int64, error) {
	num := func(ds, prop string) (int64, error) {
		v, err := c.Get(ds, prop)
		if err != nil {
			return 0, err
		}
		var n int64
		if _, err := fmt.Sscan(v, &n); err != nil {
			return 0, fmt.Errorf("%s of %s is %q, not a number", prop, ds, v)
		}
		return n, nil
	}
	snaps, err := c.Snapshots(name)
	if err != nil {
		return 0, err
	}
	cut := -1
	for i, sn := range snaps {
		if cl, _ := c.Clones(sn); len(cl) > 0 {
			cut = i
		}
	}
	if cut < 0 {
		return num(name, "used")
	}
	_, short, _ := strings.Cut(snaps[cut], "@")
	total, err := num(name, "written@"+short)
	if err != nil {
		return 0, err
	}
	for _, sn := range snaps[cut+1:] {
		n, err := num(sn, "used")
		if err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}

// Diff implements ZFS.
func (c *CmdZFS) Diff(snap string) ([]string, error) {
	s, err := c.out("zfs", "diff", "-H", snap)
	return lines(s), err
}

// FakeZFS is ZFS in memory, with its refusals: a file system with snapshots or children can't be
// destroyed, nor a snapshot with clones, nor anything mounted, and promote moves snapshots as
// zfs-promote(8) says.
type FakeZFS struct {
	fs      map[string]*fakeFS
	snaps   map[string]*fakeSnap
	txg     int
	bootfs  string
	mounted map[string]string // dir -> dataset
	diffs   map[string][]string
	frees   map[string]int64
	// Fail makes the next operation on a name fail, for testing what a failure part-way leaves.
	Fail map[string]error
	// Log records every change, in order.
	Log []string
}

type fakeFS struct {
	props  map[string]string
	origin string
	used   int64
}

type fakeSnap struct {
	txg    int
	clones []string
	holds  []string
}

// NewFakeZFS makes an empty pool with the given file systems.
func NewFakeZFS(fss ...string) *FakeZFS {
	f := &FakeZFS{fs: map[string]*fakeFS{}, snaps: map[string]*fakeSnap{}, mounted: map[string]string{}, Fail: map[string]error{}}
	for _, n := range fss {
		f.fs[n] = &fakeFS{props: map[string]string{}}
	}
	return f
}

func (f *FakeZFS) fail(op, name string) error {
	if err, ok := f.Fail[op+" "+name]; ok {
		delete(f.Fail, op+" "+name)
		return err
	}
	return nil
}

// Children implements ZFS.
func (f *FakeZFS) Children(parent string) ([]string, error) {
	if _, ok := f.fs[parent]; !ok {
		return nil, fmt.Errorf("dataset %s does not exist", parent)
	}
	var out []string
	for n := range f.fs {
		if strings.HasPrefix(n, parent+"/") && !strings.Contains(n[len(parent)+1:], "/") {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Exists implements ZFS.
func (f *FakeZFS) Exists(name string) bool {
	_, a := f.fs[name]
	_, b := f.snaps[name]
	return a || b
}

// Lookup implements ZFS. Fail["lookup <name>"] makes it fail once, as a zfs list that could not run does.
func (f *FakeZFS) Lookup(name string) (bool, error) {
	if err := f.fail("lookup", name); err != nil {
		return false, err
	}
	return f.Exists(name), nil
}

// Get implements ZFS.
func (f *FakeZFS) Get(name, prop string) (string, error) {
	if s, ok := f.snaps[name]; ok {
		if prop == "clones" {
			return strings.Join(s.clones, ","), nil
		}
		return "", nil
	}
	d, ok := f.fs[name]
	if !ok {
		return "", fmt.Errorf("dataset %s does not exist", name)
	}
	switch prop {
	case "origin":
		return d.origin, nil
	case "used":
		return fmt.Sprint(d.used), nil
	}
	if v, ok := d.props[prop]; ok {
		return v, nil
	}
	// Inherited from a parent, as user properties and canmount-free ones are.
	for p := parentOf(name); p != ""; p = parentOf(p) {
		if pd, ok := f.fs[p]; ok {
			if v, ok := pd.props[prop]; ok && strings.Contains(prop, ":") {
				return v, nil
			}
		}
	}
	return "", nil
}

func parentOf(n string) string {
	i := strings.LastIndex(n, "/")
	if i < 0 {
		return ""
	}
	return n[:i]
}

// Set implements ZFS.
func (f *FakeZFS) Set(name string, props map[string]string) error {
	if err := f.fail("set", name); err != nil {
		return err
	}
	d, ok := f.fs[name]
	if !ok {
		return fmt.Errorf("dataset %s does not exist", name)
	}
	keys := make([]string, 0, len(props))
	for k, v := range props {
		d.props[k] = v
		keys = append(keys, k+"="+v)
	}
	sort.Strings(keys)
	f.Log = append(f.Log, "set "+strings.Join(keys, " ")+" "+name)
	return nil
}

// Inherit implements ZFS.
func (f *FakeZFS) Inherit(name, prop string) error {
	d, ok := f.fs[name]
	if !ok {
		return fmt.Errorf("dataset %s does not exist", name)
	}
	delete(d.props, prop)
	f.Log = append(f.Log, "inherit "+prop+" "+name)
	return nil
}

// Create implements ZFS.
func (f *FakeZFS) Create(name string, props map[string]string) error {
	if err := f.fail("create", name); err != nil {
		return err
	}
	if f.Exists(name) {
		return fmt.Errorf("dataset %s already exists", name)
	}
	if _, ok := f.fs[parentOf(name)]; !ok {
		return fmt.Errorf("parent of %s does not exist", name)
	}
	d := &fakeFS{props: map[string]string{}}
	for k, v := range props {
		d.props[k] = v
	}
	f.fs[name] = d
	f.Log = append(f.Log, "create "+name)
	return nil
}

// Snapshot implements ZFS.
func (f *FakeZFS) Snapshot(snap string) error {
	if err := f.fail("snapshot", snap); err != nil {
		return err
	}
	fs, _, ok := strings.Cut(snap, "@")
	if !ok || f.fs[fs] == nil {
		return fmt.Errorf("can't snapshot %s", snap)
	}
	if f.snaps[snap] != nil {
		return fmt.Errorf("snapshot %s already exists", snap)
	}
	f.txg++
	f.snaps[snap] = &fakeSnap{txg: f.txg}
	f.Log = append(f.Log, "snapshot "+snap)
	return nil
}

// Snapshots implements ZFS.
func (f *FakeZFS) Snapshots(fs string) ([]string, error) {
	var out []string
	for n := range f.snaps {
		if strings.HasPrefix(n, fs+"@") {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return f.snaps[out[i]].txg < f.snaps[out[j]].txg })
	return out, nil
}

// Clones implements ZFS.
func (f *FakeZFS) Clones(snap string) ([]string, error) {
	s, ok := f.snaps[snap]
	if !ok {
		return nil, fmt.Errorf("snapshot %s does not exist", snap)
	}
	return append([]string{}, s.clones...), nil
}

// Clone implements ZFS.
func (f *FakeZFS) Clone(snap, name string, props map[string]string) error {
	if err := f.fail("clone", name); err != nil {
		return err
	}
	s, ok := f.snaps[snap]
	if !ok {
		return fmt.Errorf("snapshot %s does not exist", snap)
	}
	if err := f.Create(name, props); err != nil {
		return err
	}
	f.fs[name].origin = snap
	s.clones = append(s.clones, name)
	f.Log[len(f.Log)-1] = "clone " + snap + " " + name
	return nil
}

// Hold implements ZFS.
func (f *FakeZFS) Hold(snap, tag string) error {
	if err := f.fail("hold", snap); err != nil {
		return err
	}
	s, ok := f.snaps[snap]
	if !ok {
		return fmt.Errorf("snapshot %s does not exist", snap)
	}
	if !slices.Contains(s.holds, tag) {
		s.holds = append(s.holds, tag)
	}
	f.Log = append(f.Log, "hold "+tag+" "+snap)
	return nil
}

// Holds says which tags hold a snapshot.
func (f *FakeZFS) Holds(snap string) []string {
	if s, ok := f.snaps[snap]; ok {
		return append([]string{}, s.holds...)
	}
	return nil
}

// Destroy implements ZFS. Like the real one, it releases HoldUpdate first and is stopped by any other.
func (f *FakeZFS) Destroy(name string) error {
	if err := f.fail("destroy", name); err != nil {
		return err
	}
	if s, ok := f.snaps[name]; ok {
		s.holds = remove(s.holds, HoldUpdate)
		if len(s.holds) > 0 {
			return fmt.Errorf("cannot destroy '%s': snapshot is held: %s", name, strings.Join(s.holds, ","))
		}
		if len(s.clones) > 0 {
			return fmt.Errorf("cannot destroy '%s': snapshot has dependent clones: %s", name, strings.Join(s.clones, ","))
		}
		delete(f.snaps, name)
		f.Log = append(f.Log, "destroy "+name)
		return nil
	}
	d, ok := f.fs[name]
	if !ok {
		return fmt.Errorf("dataset %s does not exist", name)
	}
	if snaps, _ := f.Snapshots(name); len(snaps) > 0 {
		return fmt.Errorf("cannot destroy '%s': filesystem has children: %s", name, strings.Join(snaps, ","))
	}
	if kids, _ := f.Children(name); len(kids) > 0 {
		return fmt.Errorf("cannot destroy '%s': filesystem has children", name)
	}
	for _, ds := range f.mounted {
		if ds == name {
			return fmt.Errorf("cannot destroy '%s': it's mounted", name)
		}
	}
	if d.origin != "" {
		s := f.snaps[d.origin]
		s.clones = remove(s.clones, name)
	}
	delete(f.fs, name)
	f.Log = append(f.Log, "destroy "+name)
	return nil
}

func remove(list []string, s string) []string {
	var out []string
	for _, x := range list {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}

// Promote implements ZFS: the clone takes its origin's snapshots up to and including the one it
// was cloned from, and the origin becomes a clone of it.
func (f *FakeZFS) Promote(name string) error {
	c, ok := f.fs[name]
	if !ok {
		return fmt.Errorf("dataset %s does not exist", name)
	}
	if c.origin == "" {
		return fmt.Errorf("cannot promote '%s': not a cloned filesystem", name)
	}
	originFS, originSnap, _ := strings.Cut(c.origin, "@")
	o := f.fs[originFS]
	limit := f.snaps[c.origin].txg
	snaps, _ := f.Snapshots(originFS)
	for _, sn := range snaps {
		s := f.snaps[sn]
		if s.txg > limit {
			continue
		}
		_, short, _ := strings.Cut(sn, "@")
		moved := name + "@" + short
		if f.snaps[moved] != nil {
			return fmt.Errorf("cannot promote '%s': snapshot name %s conflicts", name, moved)
		}
		delete(f.snaps, sn)
		s.clones = remove(s.clones, name)
		f.snaps[moved] = s
		for _, cl := range s.clones {
			f.fs[cl].origin = moved
		}
	}
	// The clone takes the origin's own origin, and the origin becomes a clone of the clone.
	c.origin = o.origin
	if o.origin != "" {
		s := f.snaps[o.origin]
		s.clones = append(remove(s.clones, originFS), name)
	}
	o.origin = name + "@" + originSnap
	f.snaps[o.origin].clones = append(f.snaps[o.origin].clones, originFS)
	f.Log = append(f.Log, "promote "+name)
	return nil
}

// Bootfs implements ZFS.
func (f *FakeZFS) Bootfs() (string, error) { return f.bootfs, nil }

// SetBootfs implements ZFS.
func (f *FakeZFS) SetBootfs(name string) error {
	if err := f.fail("bootfs", name); err != nil {
		return err
	}
	if f.fs[name] == nil {
		return fmt.Errorf("dataset %s does not exist", name)
	}
	f.bootfs = name
	f.Log = append(f.Log, "bootfs "+name)
	return nil
}

// Sync implements ZFS.
func (f *FakeZFS) Sync() error { f.Log = append(f.Log, "sync"); return nil }

// Mount implements ZFS.
func (f *FakeZFS) Mount(name, dir string) error {
	if err := f.fail("mount", name); err != nil {
		return err
	}
	if f.fs[name] == nil {
		return fmt.Errorf("dataset %s does not exist", name)
	}
	if _, busy := f.mounted[dir]; busy {
		return fmt.Errorf("%s is already a mount point", dir)
	}
	f.mounted[dir] = name
	return nil
}

// Unmount implements ZFS.
func (f *FakeZFS) Unmount(dir string) error {
	if _, ok := f.mounted[dir]; !ok {
		return errors.New(dir + " isn't mounted")
	}
	delete(f.mounted, dir)
	return nil
}

// Mounted says what's mounted where, for tests.
func (f *FakeZFS) Mounted() map[string]string { return f.mounted }

// Diff implements ZFS.
func (f *FakeZFS) Diff(snap string) ([]string, error) {
	if f.snaps[snap] == nil {
		return nil, fmt.Errorf("snapshot %s does not exist", snap)
	}
	return f.diffs[snap], nil
}

// SetDiff sets what Diff reports for a snapshot.
func (f *FakeZFS) SetDiff(snap string, lines ...string) {
	if f.diffs == nil {
		f.diffs = map[string][]string{}
	}
	f.diffs[snap] = lines
}

// Space implements ZFS.
func (f *FakeZFS) Space(name string) (int64, error) {
	d, ok := f.fs[name]
	if !ok {
		return 0, fmt.Errorf("dataset %s does not exist", name)
	}
	return d.used, nil
}

// Frees implements ZFS: a file system's size and its snapshots', and an error for one with clones, as
// zfs destroy -r refuses it without -R.
func (f *FakeZFS) Frees(name string) (int64, error) {
	d, ok := f.fs[name]
	if !ok {
		return 0, fmt.Errorf("dataset %s does not exist", name)
	}
	for sn, s := range f.snaps {
		if strings.HasPrefix(sn, name+"@") {
			if cl, _ := f.Clones(sn); len(cl) > 0 {
				return 0, fmt.Errorf("%s has dependent clones", sn)
			}
			_ = s
		}
	}
	if n, ok := f.frees[name]; ok {
		return n, nil
	}
	return d.used, nil
}

// SetFrees sets what a fake dataset's destruction would free, where it differs from its size.
func (f *FakeZFS) SetFrees(name string, n int64) {
	if f.frees == nil {
		f.frees = map[string]int64{}
	}
	f.frees[name] = n
}

// SetUsed sets a fake dataset's size.
func (f *FakeZFS) SetUsed(name string, n int64) { f.fs[name].used = n }

// Origin is a clone's origin, for tests.
func (f *FakeZFS) Origin(name string) string { return f.fs[name].origin }
