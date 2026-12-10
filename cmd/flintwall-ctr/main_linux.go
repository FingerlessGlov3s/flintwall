// Command flintwall-ctr is the containers component's manager and, with the argument shim, the
// per-container shim. It's built into the component only, never the base image (A-680). It holds
// no config: the core sends what it wants on a private socket. It has no firewall code at all, which
// TestManagerHasNoFirewallCode holds it to.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/container/fetch"
	"flintwall.org/flintwall/internal/container/host"
	"flintwall.org/flintwall/internal/container/image"
	"flintwall.org/flintwall/internal/container/layer"
	"flintwall.org/flintwall/internal/container/manager"
	"flintwall.org/flintwall/internal/container/netattach"
	"flintwall.org/flintwall/internal/container/oci"
	"flintwall.org/flintwall/internal/container/pull"
	"flintwall.org/flintwall/internal/container/registry"
	"flintwall.org/flintwall/internal/container/sign"
	ct "flintwall.org/flintwall/internal/schema/container"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "seccomp" {
		// The default profile, as the component ships it for reference, with its hash in status.
		b, _ := json.MarshalIndent(oci.Profile(nil), "", "\t")
		os.Stdout.Write(append(b, '\n'))
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "fetch" {
		// A pull's network half, started by the manager as flintwall-ctr (M13-3).
		if err := runFetch(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 2 && os.Args[1] == "shim" {
		var a host.ShimArgs
		if err := json.Unmarshal([]byte(os.Args[2]), &a); err != nil {
			log.Fatal(err)
		}
		if err := host.RunShim(a); err != nil {
			log.Fatal(err)
		}
		return
	}
	pool := flag.String("pool", "zroot/data/container", "pool-dataset")
	component := flag.String("component", "", "the mounted component's directory")
	runDir := flag.String("run", "/run/flintwall/ctr", "runtime directory, on tmpfs")
	stateDir := flag.String("state", "/var/lib/flintwall/container", "state directory")
	sock := flag.String("socket", manager.SocketPath, "the core's socket")
	nsDir := flag.String("ns-dir", "", "keep the containers' network and user namespaces under this directory (netns, userns), not /run/netns and /run/flintwall/userns")
	cgroup := flag.String("cgroup", "", "the containers' parent cgroup under /sys/fs/cgroup, with its leading slash (default /flintwall-containers)")
	flag.Parse()
	if *nsDir != "" {
		netattach.NSDir, netattach.UserNSDir = filepath.Join(*nsDir, "netns"), filepath.Join(*nsDir, "userns")
		// The directory is passable: a container with its own ids opens its network namespace as a user of the
		// host (the userns subdirectory is 0700).
		if err := os.MkdirAll(*nsDir, 0o755); err != nil {
			log.Fatal(err)
		}
		os.Chmod(*nsDir, 0o755)
	}
	if err := serve(host.Paths{Pool: *pool, Component: *component, Run: *runDir, State: *stateDir, CgroupParent: *cgroup}, *sock); err != nil {
		log.Fatal(err)
	}
}

type daemon struct {
	p       host.Paths
	h       *host.Linux
	m       *manager.Manager
	mu      sync.Mutex
	secrets map[string][]byte // held in memory only, from the core's apply
	seen    map[string]host.ShimRecord
	// unpacking makes the pulls of one digest take turns.
	unpacking digestLocks
}

// digestLocks lets one pull at a time make an image's dataset. Two pulls of one digest at once (an operator's
// beside update-policy=auto's) shared the dataset: the second destroyed the first's from under it and could
// mark the image ready half unpacked. The second now waits, and finds the image stored.
type digestLocks struct {
	mu sync.Mutex
	m  map[string]*digestLock
}

type digestLock struct {
	mu   sync.Mutex
	refs int
}

// once runs make, unless stored says the image is there once this caller has its turn, with no other pull of
// the digest in step. It says whether make ran.
func (l *digestLocks) once(digest string, stored func() bool, make func() error) (bool, error) {
	l.mu.Lock()
	if l.m == nil {
		l.m = map[string]*digestLock{}
	}
	e := l.m[digest]
	if e == nil {
		e = &digestLock{}
		l.m[digest] = e
	}
	e.refs++
	l.mu.Unlock()
	e.mu.Lock()
	defer func() {
		e.mu.Unlock()
		l.mu.Lock()
		if e.refs--; e.refs == 0 {
			delete(l.m, digest)
		}
		l.mu.Unlock()
	}()
	if stored() {
		return false, nil
	}
	return true, make()
}

func serve(p host.Paths, sock string) error {
	for _, d := range []string{p.Run, p.CrunRoot(), filepath.Join(p.State, "images")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	// Containers' own ids pass through the runtime directory to their bundles and roots.
	if err := host.PassThrough(p.Run); err != nil {
		return err
	}
	// Clones, images and the fetch dataset are mounted under these: shared, so a mount namespace
	// made later doesn't keep them busy after they're unmounted here.
	for _, d := range []string{p.Run, p.State} {
		if err := host.SharedMount(d); err != nil {
			return fmt.Errorf("making %s a shared mount: %w", d, err)
		}
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if err := fetchDataset(p); err != nil {
		return err
	}
	d := &daemon{p: p, secrets: map[string][]byte{}, seen: map[string]host.ShimRecord{}}
	d.h = &host.Linux{P: p, Self: self, Secrets: d.secret, Images: d.image}
	d.m = manager.New(d.h, time.Now)
	d.m.Log = func(f string, a ...any) { log.Printf(f, a...) }
	os.Remove(sock)
	l, err := listenPrivate(sock)
	if err != nil {
		return err
	}
	go d.watch()
	return d.m.Serve(l, d.extra)
}

func (d *daemon) secret(ref string) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	v, ok := d.secrets[ref]
	if !ok {
		return nil, errors.New("the core sent no value for it")
	}
	return v, nil
}

// askRecent has a running container's shim write its recent lines, and waits for it for a few seconds. A
// container that has stopped left them in the file when it ended.
func (d *daemon) askRecent(id string) {
	r, ok := host.ReadShim(d.p.ShimFile(id))
	if !ok || r.Started.IsZero() || !r.Exited.IsZero() {
		return
	}
	req := d.p.RecentReq(id)
	if os.WriteFile(req, nil, 0o600) != nil {
		return
	}
	for i := 0; i < 40; i++ {
		if _, err := os.Stat(req); err != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	os.Remove(req)
}

func (d *daemon) recordPath(digest string) string {
	return filepath.Join(d.p.State, "images", strings.TrimPrefix(digest, "sha256:")+".json")
}

func (d *daemon) image(digest string) (pull.Record, bool) {
	b, err := os.ReadFile(d.recordPath(digest))
	if err != nil {
		return pull.Record{}, false
	}
	var r pull.Record
	return r, json.Unmarshal(b, &r) == nil
}

// stored says whether the image is in the store: its record, and the dataset's ready snapshot, which
// is what a container clones. A record alone isn't the store: one left with its dataset gone made a
// pull report success and fetch nothing.
func (d *daemon) stored(digest string) bool {
	if _, ok := d.image(digest); !ok {
		return false
	}
	_, err := zfsRun("list", "-H", "-o", "name", d.p.ImageDS(digest)+"@ready")
	return err == nil
}

// watch turns shims' records into the manager's events, and ticks it.
func (d *daemon) watch() {
	for range time.Tick(time.Second) {
		// A shim that was killed, or a pid another process has taken, ends its container here.
		d.h.ReapShims()
		ents, _ := os.ReadDir(d.p.Run)
		for _, e := range ents {
			id := e.Name()
			r, ok := host.ReadShim(d.p.ShimFile(id))
			if !ok {
				continue
			}
			last := d.seen[id]
			if !r.Started.IsZero() && !r.Started.Equal(last.Started) {
				d.m.Event(manager.Event{ID: id, Started: true})
			}
			if !r.Exited.IsZero() && !r.Exited.Equal(last.Exited) {
				d.m.Event(manager.Event{ID: id, Exit: r.Exit, Why: r.Why})
			}
			d.seen[id] = r
		}
		d.m.Tick()
	}
}

// RegistryArgs is a /container/registry row as the core sends it.
type RegistryArgs = fetch.RegistryArgs

func (d *daemon) extra(req manager.Request) (any, error) {
	arg := func(k string, v any) error {
		b, _ := json.Marshal(req.Args[k])
		return json.Unmarshal(b, v)
	}
	switch req.Op {
	case "secrets":
		var vals map[string]string
		if err := arg("values", &vals); err != nil {
			return nil, err
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		d.secrets = map[string][]byte{}
		for k, v := range vals {
			b, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				return nil, err
			}
			d.secrets[k] = b
		}
		return nil, nil
	case "pull", "load", "test", "resolve":
		var ra RegistryArgs
		var ref string
		if err := arg("registry", &ra); err != nil {
			return nil, err
		}
		arg("reference", &ref)
		if req.Op == "test" {
			ctx, cancel := registry.Timeout(context.Background(), ra.Timeout)
			defer cancel()
			px, done, err := d.startFetch(ctx, ra, "")
			if err != nil {
				return nil, err
			}
			defer done()
			err = px.Check(ctx)
			return map[string]string{"pull-limit": px.LastLimit}, err
		}
		if req.Op == "resolve" {
			return d.resolve(ra, ref)
		}
		var file string
		arg("file", &file)
		// At most two at a time (A-824); the rest queue, for up to one pull-timeout, and the
		// pull-timeout itself starts only when a pull has its slot.
		return d.m.Pulls.Do(context.Background(), ra.Timeout, func() (any, error) {
			return d.fetch(req.Op, ra, ref, file)
		})
	case "logs":
		d.askRecent(req.ID)
		b, err := os.ReadFile(d.p.RecentFile(req.ID))
		if err != nil {
			return nil, err
		}
		return json.RawMessage(b), nil
	case "verify":
		// The action had no handler (found by the setting read-back work, A-2520). The stored image is checked
		// again where it came from: its digest is still in the store, and the registry the row's reference names
		// still serves it with a signature one of that registry's trusted keys makes, under its signature-policy.
		var digest, ref string
		var ra RegistryArgs
		arg("digest", &digest)
		arg("reference", &ref)
		if err := arg("registry", &ra); err != nil {
			return nil, err
		}
		if !d.stored(digest) {
			return nil, fmt.Errorf("%s isn't in the store", digest)
		}
		v, err := d.resolve(ra, ref)
		if err != nil {
			return nil, err
		}
		if rec, ok := v.(pull.Record); ok && rec.Digest != digest {
			return nil, fmt.Errorf("the registry names %s for %s", rec.Digest, digest)
		}
		return v, nil
	case "info":
		return d.info(), nil
	case "orphans":
		return d.m.Orphans()
	case "destroy-orphan":
		var ds string
		arg("dataset", &ds)
		return nil, d.m.DestroyOrphan(ds)
	case "remove":
		var digest string
		arg("digest", &digest)
		if _, err := zfsDestroy(d.p.ImageDS(digest)); err != nil {
			return nil, err
		}
		return nil, os.Remove(d.recordPath(digest))
	}
	return nil, fmt.Errorf("unknown op %s", req.Op)
}

// resolve says what a tag names now, for update-policy notify and auto: the manifests and the
// signature only, through the fetch child, checked as a pull's are, and nothing kept.
func (d *daemon) resolve(ra RegistryArgs, refText string) (any, error) {
	ref, ok := ct.ParseRef(refText)
	if !ok {
		return nil, errors.New("E-CT-31: not a full reference")
	}
	keys, err := sign.Keys(ra.Keys)
	if err != nil {
		return nil, err
	}
	ctx, cancel := registry.Timeout(context.Background(), ra.Timeout)
	defer cancel()
	px, done, err := d.startFetch(ctx, ra, ref.Repository)
	if err != nil {
		return nil, err
	}
	defer done()
	rec, _, err := pull.Resolve(ctx, px, ref, pull.Policy{Signature: ra.Policy, Keys: keys, MaxSize: ra.MaxSize, MaxUnpacked: ra.MaxUnpacked})
	return rec, err
}

// fetch pulls or loads into a new image dataset, refquota'd while it's unpacked, and snapshots it
// @ready only once everything checked out. A failure destroys the dataset.
func (d *daemon) fetch(op string, ra RegistryArgs, refText, file string) (any, error) {
	ref, ok := ct.ParseRef(refText)
	if !ok {
		return nil, errors.New("E-CT-31: not a full reference")
	}
	keys, err := sign.Keys(ra.Keys)
	if err != nil {
		return nil, err
	}
	pol := pull.Policy{Signature: ra.Policy, Keys: keys, MaxSize: ra.MaxSize, MaxUnpacked: ra.MaxUnpacked}
	ctx, cancel := registry.Timeout(context.Background(), ra.Timeout)
	defer cancel()
	var src pull.Source
	switch op {
	case "pull":
		// Every network read is the child's, as flintwall-ctr; every check is here, as root.
		px, done, err := d.startFetch(ctx, ra, ref.Repository)
		if err != nil {
			return nil, err
		}
		defer done()
		src = px
	default:
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		st, _ := f.Stat()
		l, err := image.OpenLayout(f, st.Size())
		if err != nil {
			return nil, err
		}
		src = pull.LayoutSource{L: l}
	}
	rec, m, err := pull.Resolve(ctx, src, ref, pol)
	if err != nil {
		return rec, err
	}
	ds := d.p.ImageDS(rec.Digest)
	dir := filepath.Join(d.p.State, "image", strings.TrimPrefix(rec.Digest, "sha256:"))
	// The record is written inside the turn: stored needs it, and a second pull that finds the dataset
	// with no record would destroy it.
	made, err := d.unpacking.once(rec.Digest, func() bool { return d.stored(rec.Digest) }, func() error {
		err := imageDataset(ds, dir, ra.MaxUnpacked+ra.MaxSize, func(root *os.Root, staging string) error {
			var err error
			rec, err = pull.Unpack(ctx, src, rec, m, root, pol, pull.Options{Staging: staging, Now: time.Now, Layer: layer.Options{SetXattr: setXattr}})
			return err
		})
		if err != nil {
			return err
		}
		b, _ := json.Marshal(rec)
		return os.WriteFile(d.recordPath(rec.Digest), b, 0o600)
	})
	_ = made
	return rec, err
}

// imageDataset makes an image's dataset, has fill unpack into its rootfs, and snapshots it ready.
// Any failure destroys the dataset, with nothing of ours holding it open first, and says so if it
// can't; a dataset a failed pull left before is destroyed before it's made again. On the lab a
// refused layer left its dataset (the unpack's root was still open, so the destroy found it busy
// and its error was dropped), and pulling that digest again could only fail.
func imageDataset(ds, dir string, quota int64, fill func(root *os.Root, staging string) error) error {
	if _, err := zfsRun("list", "-H", "-o", "name", ds); err == nil {
		if _, err := zfsDestroy(ds); err != nil {
			return fmt.Errorf("a failed pull's dataset is in the way: %w", err)
		}
	}
	// canmount=noauto: mounted here, under the manager's shared bind, never at boot by zfs mount -a,
	// where a mount namespace made before the manager starts would keep a private copy of it.
	if _, err := zfsRun("create", "-p", "-o", "canmount=noauto", "-o", "mountpoint="+dir, "-o", "setuid=off", "-o", "devices=off", "-o", "exec=off",
		"-o", "refquota="+strconv.FormatInt(quota, 10), ds); err != nil {
		return err
	}
	if _, err := zfsRun("mount", ds); err != nil {
		zfsDestroy(ds)
		return err
	}
	var root *os.Root
	fail := func(err error) error {
		if root != nil {
			root.Close()
			root = nil
		}
		if _, derr := zfsDestroy(ds); derr != nil {
			return fmt.Errorf("%w; and its dataset is left: %v", err, derr)
		}
		return err
	}
	staging := filepath.Join(dir, ".staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		return fail(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "rootfs"), 0o755); err != nil {
		return fail(err)
	}
	var err error
	if root, err = os.OpenRoot(filepath.Join(dir, "rootfs")); err != nil {
		return fail(err)
	}
	if err := fill(root, staging); err != nil {
		return fail(err)
	}
	root.Close()
	root = nil
	os.RemoveAll(staging)
	// The clone's root is the image's rootfs, so a container sees only that.
	if _, err := zfsRun("set", "refquota=none", ds); err != nil {
		return fail(err)
	}
	if _, err := zfsRun("snapshot", ds+"@ready"); err != nil {
		return fail(err)
	}
	return nil
}

func setXattr(f *os.File, name string, value []byte) error {
	return unix.Fsetxattr(int(f.Fd()), name, value, 0)
}

// zfsRun runs zfs; a variable, so tests can play it.
var zfsRun = func(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "zfs", args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("zfs %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func zfsDestroy(ds string) (string, error) {
	out, err := zfsRun("destroy", "-r", ds)
	if err != nil && strings.Contains(out, "does not exist") {
		return out, nil
	}
	return out, err
}

// ownMounts makes the pool's datasets that come and go canmount=noauto, so zfs mount -a at boot
// leaves them for the manager to mount under its shared bind, and mounts the ones it keeps (the
// fetch dataset, images with a record, volumes). Root clones were noauto already. A dataset a
// namespace made at boot held a private copy of (on the lab, the peers' ip netns exec, before the
// manager started) could never be destroyed while that namespace lived.
func ownMounts(p host.Paths) error {
	out, err := zfsRun("list", "-H", "-o", "name,canmount,mounted", "-t", "filesystem", "-r", p.Pool)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		ds, canmount, mounted := f[0], f[1], f[2]
		rel := strings.TrimPrefix(ds, p.Pool+"/")
		keep := rel == "fetch" || strings.HasPrefix(rel, "vol/") || strings.Contains(rel, "/vol/")
		if strings.HasPrefix(rel, "image/") {
			_, err := os.Stat(filepath.Join(p.State, "images", strings.TrimPrefix(rel, "image/")+".json"))
			keep = err == nil
		}
		if canmount == "on" && (keep || strings.HasPrefix(rel, "image/")) {
			if _, err := zfsRun("set", "canmount=noauto", ds); err != nil {
				return err
			}
		}
		if keep && mounted != "yes" {
			if _, err := zfsRun("mount", ds); err != nil {
				return err
			}
		}
	}
	return nil
}

// fetchDataset makes the dataset the fetch children write into, if it isn't there, and empties
// it of anything a child left before a crash. Its top is root's, searchable by flintwall-ctr's
// group only; each pull has a dataset of its own under it, flintwall-ctr's, with a quota
// (fetchStaging). The top's own quota is small, as nothing but those datasets' mountpoints is
// written in it.
func fetchDataset(p host.Paths) error {
	dir := p.FetchDir()
	if _, err := zfsRun("list", "-H", "-o", "name", p.FetchDS()); err != nil {
		if _, err := zfsRun("create", "-p", "-o", "canmount=noauto", "-o", "mountpoint="+dir, "-o", "setuid=off", "-o", "devices=off",
			"-o", "exec=off", "-o", "refquota="+strconv.Itoa(fetchTopQuota), p.FetchDS()); err != nil {
			return err
		}
	} else if q, err := zfsRun("get", "-H", "-p", "-o", "value", "refquota", p.FetchDS()); err == nil && strings.TrimSpace(q) != strconv.Itoa(fetchTopQuota) {
		// One made before the quota (A-813).
		if _, err := zfsRun("set", "refquota="+strconv.Itoa(fetchTopQuota), p.FetchDS()); err != nil {
			return err
		}
	}
	// A pull's dataset left by a crash.
	out, err := zfsRun("list", "-H", "-o", "name", "-r", "-d", "1", p.FetchDS())
	if err != nil {
		return err
	}
	for _, ds := range strings.Fields(out) {
		if ds == p.FetchDS() {
			continue
		}
		if _, err := zfsDestroy(ds); err != nil {
			return fmt.Errorf("a pull's fetch dataset left before: %w", err)
		}
	}
	if err := ownMounts(p); err != nil {
		return err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		os.RemoveAll(filepath.Join(dir, e.Name()))
	}
	if err := os.Chown(dir, 0, fetch.UID); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o710); err != nil {
		return err
	}
	// The child has to reach its directory: the state directory is made 0700 with the images'
	// records, which on the lab stopped every pull at the child's chdir ("fork/exec ...: permission
	// denied"). Search only, so nothing in it can be listed.
	return openFetchPath(p.State)
}

// openFetchPath lets others search the state directory, and checks they can reach it.
func openFetchPath(state string) error {
	if err := os.Chmod(state, 0o711); err != nil {
		return err
	}
	return reachable(filepath.Dir(state))
}

// reachable says whether every directory down to dir lets others search it, so the fetch user can
// pass through; one that doesn't is named, rather than every pull failing at the child's start.
func reachable(dir string) error {
	for d := dir; ; d = filepath.Dir(d) {
		st, err := os.Stat(d)
		if err != nil {
			return err
		}
		if st.Mode().Perm()&0o001 == 0 {
			return fmt.Errorf("the fetch user can't reach its directory: %s is mode %04o, with no search for others", d, st.Mode().Perm())
		}
		if d == filepath.Dir(d) {
			return nil
		}
	}
}

// fetchTopQuota is the fetch dataset's own refquota, which its children's don't count against.
const fetchTopQuota = 16 << 20

// fetchQuota is one pull's fetch dataset's refquota: the largest blob the child may be asked for,
// which max-image-size bounds (a config is at most 8 MiB), with room for ZFS's own blocks. A child
// that writes past what it was asked for, or a size check that's wrong, then meets this quota, not
// the system pool's free space (A-813).
func fetchQuota(maxSize int64) (int64, error) {
	if maxSize <= 0 {
		return 0, errors.New("the registry has no max-image-size, so a pull's fetch dataset would have no quota")
	}
	q := min(max(maxSize, image.MaxConfig), 1<<50)
	return q + q/32 + 16<<20, nil
}

// fetchStaging makes one pull's fetch dataset, mounted at dir and owned by the fetch user, with a
// refquota. remove destroys it, once nothing holds it open.
func fetchStaging(ds, dir string, quota int64, uid, gid int) (remove func() error, err error) {
	if _, err := zfsRun("list", "-H", "-o", "name", ds); err == nil {
		if _, err := zfsDestroy(ds); err != nil {
			return nil, fmt.Errorf("a pull's fetch dataset left before is in the way: %w", err)
		}
	}
	os.RemoveAll(dir)
	if _, err := zfsRun("create", "-o", "canmount=noauto", "-o", "mountpoint="+dir, "-o", "setuid=off", "-o", "devices=off", "-o", "exec=off",
		"-o", "refquota="+strconv.FormatInt(quota, 10), ds); err != nil {
		return nil, err
	}
	remove = func() error {
		_, err := zfsDestroy(ds)
		os.Remove(dir)
		return err
	}
	if _, err := zfsRun("mount", ds); err != nil {
		remove()
		return nil, err
	}
	if err := os.Chown(dir, uid, gid); err != nil {
		remove()
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		remove()
		return nil, err
	}
	return remove, nil
}

var fetchSeq struct {
	sync.Mutex
	n int
}

// startFetch starts a fetch child as flintwall-ctr, in a staging directory of its own, and
// returns the proxy that checks everything it sends. done stops the child and removes the
// directory. The user is looked up by name and must have the fixed uid, so a passwd that's been
// changed can't make the child root or someone else.
func (d *daemon) startFetch(ctx context.Context, ra RegistryArgs, repo string) (*fetch.Proxy, func(), error) {
	u, err := user.Lookup(fetch.User)
	if err != nil {
		return nil, nil, fmt.Errorf("the fetch user: %w", err)
	}
	uid, gid, err := fetch.Account(u.Uid, u.Gid)
	if err != nil {
		return nil, nil, err
	}
	fetchSeq.Lock()
	fetchSeq.n++
	n := fetchSeq.n
	fetchSeq.Unlock()
	quota, err := fetchQuota(ra.MaxSize)
	if err != nil {
		return nil, nil, err
	}
	dir := filepath.Join(d.p.FetchDir(), strconv.Itoa(n))
	remove, err := fetchStaging(d.p.FetchDS()+"/"+strconv.Itoa(n), dir, quota, uid, gid)
	if err != nil {
		return nil, nil, fmt.Errorf("the pull's fetch dataset: %w", err)
	}
	removeLogged := func() {
		if err := remove(); err != nil {
			log.Printf("the pull's fetch dataset %s is left: %v", dir, err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		removeLogged()
		return nil, nil, err
	}
	// The child's own cgroup, with its memory limit (A-2665): made before it starts and entered at
	// exec, so it never runs outside it.
	cg, err := fetch.NewCgroup(d.cgroupParent(), n, ra.FetchMemory)
	if err != nil {
		root.Close()
		removeLogged()
		return nil, nil, err
	}
	removeCg := func() {
		if err := cg.Remove(); err != nil {
			log.Printf("the pull's fetch cgroup %s is left: %v", cg.Dir, err)
		}
	}
	cmd := exec.CommandContext(ctx, d.h.Self, "fetch")
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}},
		Pdeathsig:   syscall.SIGKILL,
		Setsid:      true,
		UseCgroupFD: true,
		CgroupFD:    cg.FD(),
	}
	// The child may fork. At the pull's end the whole session goes, so nothing it started keeps
	// the pipe, or a slot of the pull gate, open.
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	in, err := cmd.StdinPipe()
	if err != nil {
		root.Close()
		removeCg()
		removeLogged()
		return nil, nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		root.Close()
		removeCg()
		removeLogged()
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		root.Close()
		removeCg()
		removeLogged()
		return nil, nil, err
	}
	done := func() {
		in.Close()
		cmd.Wait()
		root.Close()
		removeCg()
		removeLogged()
	}
	if err := json.NewEncoder(in).Encode(fetch.Init{Registry: ra, Repository: repo}); err != nil {
		done()
		return nil, nil, err
	}
	px := fetch.NewProxy(in, out, root)
	px.Died = func() string {
		if cg.OOMKilled() {
			return fmt.Sprintf("it was stopped for passing its memory limit of %d MiB (fetch-memory-max)", fetchMemory(ra)>>20)
		}
		return ""
	}
	return px, done, nil
}

// cgroupParent is the containers' parent cgroup, with its leading slash.
func (d *daemon) cgroupParent() string {
	if d.p.CgroupParent != "" {
		return d.p.CgroupParent
	}
	return oci.CgroupParent
}

func fetchMemory(ra RegistryArgs) int64 {
	if ra.FetchMemory > 0 {
		return ra.FetchMemory
	}
	return fetch.DefaultMemory
}

// runFetch is the child: never root, no new privileges, the registry's client on stdin's
// requests, blobs written in the directory it was started in.
func runFetch() error {
	if err := fetch.NotRoot(os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid()); err != nil {
		return err
	}
	if err := fetch.Harden(); err != nil {
		return err
	}
	dec := json.NewDecoder(os.Stdin)
	var ini fetch.Init
	if err := dec.Decode(&ini); err != nil {
		return err
	}
	c, err := fetch.Client(ini.Registry)
	if err != nil {
		return err
	}
	ctx, cancel := registry.Timeout(context.Background(), ini.Registry.Timeout)
	defer cancel()
	// The decoder may have read past the first line: what it buffered goes first.
	return fetch.Serve(ctx, io.MultiReader(dec.Buffered(), os.Stdin), os.Stdout, fetch.Repo{C: c, Name: ini.Repository}, ".")
}

// listenPrivate listens on a unix socket only root can reach, with a umask of 077 for just that
// call. The umask is process-wide, and left on it masked every mode written later: resolv.conf,
// hosts and hostname (0644 became 0600) and an image's rootfs directory (0755 became 0700), which
// a container whose user isn't host root couldn't read or traverse.
func listenPrivate(sock string) (net.Listener, error) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	return net.Listen("unix", sock)
}
