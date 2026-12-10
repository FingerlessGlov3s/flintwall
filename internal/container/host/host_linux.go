//go:build linux

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/container/netattach"
	"flintwall.org/flintwall/internal/container/oci"
	"flintwall.org/flintwall/internal/container/pull"
	"flintwall.org/flintwall/internal/container/sign"
	"flintwall.org/flintwall/internal/container/restoremark"
	"flintwall.org/flintwall/internal/container/spec"
	"flintwall.org/flintwall/internal/safefs"
)

// Linux is the Host on a box.
type Linux struct {
	P Paths
	// Self is flintwall-ctr's own binary, which runs as the shim.
	Self string
	// Secrets resolves a secret reference: the core sends values with apply, held in memory only.
	Secrets func(ref string) ([]byte, error)
	// Images reads an image's record, as pull wrote it.
	Images func(digest string) (pull.Record, bool)
	// marks is what each container is about to be started with, for its shim's record.
	marks sync.Map
}

// Mark says what the container's next shim is started with.
func (h *Linux) Mark(c spec.Container, m spec.StartMark) { h.marks.Store(c.ID, m) }

// Marks is what each running container, whose shim has not recorded an end, was started with. A shim from
// before marks were kept has none.
func (h *Linux) Marks() map[string]spec.StartMark {
	out := map[string]spec.StartMark{}
	ents, _ := os.ReadDir(h.P.Run)
	for _, e := range ents {
		if r, ok := ReadShim(h.P.ShimFile(e.Name())); ok && r.Exited.IsZero() && r.Mark != nil {
			out[e.Name()] = *r.Mark
		}
	}
	return out
}

func run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// healthOutput is how much of a health command's output is kept: the rest is read and thrown away as
// it arrives, so a command that writes without end holds nothing of the manager's memory.
const healthOutput = 512

// healthWaitDelay is how long the manager waits for a health command's pipes after the command was
// killed or ended: a process left in the container that holds them no longer holds the check.
const healthWaitDelay = 2 * time.Second

type capWriter struct {
	buf bytes.Buffer
	max int
}

func (w *capWriter) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); room > 0 {
		w.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// execHealth runs a health command in the container. A check that does not answer in its time is
// failed and says so; one whose process ended but whose pipe is held open by something it left behind
// is judged by its exit status.
func execHealth(ctx context.Context, name string, args ...string) (bool, string) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.WaitDelay = healthWaitDelay
	w := &capWriter{max: healthOutput}
	cmd.Stdout, cmd.Stderr = w, w
	err := cmd.Run()
	out := strings.TrimSpace(w.buf.String())
	switch {
	case ctx.Err() != nil:
		return false, strings.TrimSpace("the check did not answer in its time. " + out)
	case err == nil || errors.Is(err, exec.ErrWaitDelay):
		return true, out
	}
	return false, out
}

// rootIsCloneOf says whether the root clone is a clone of the image's snapshot. A clone that is not there is
// not; a read that fails on one that is there is an error, not "the image changed", which would destroy what the
// container wrote.
func rootIsCloneOf(root, snap string) (bool, error) {
	origin, err := zfs("get", "-H", "-o", "value", "origin", root)
	if err != nil {
		if exists(root) {
			return false, err
		}
		return false, nil
	}
	return strings.TrimSpace(origin) == snap, nil
}

// zfs is a variable so a test can make a run fail.
var zfs = zfsRun

func zfsRun(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return run(ctx, "zfs", args...)
}

func (h *Linux) crun(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return run(ctx, h.P.Crun(), append([]string{"--root", h.P.CrunRoot()}, args...)...)
}

func exists(ds string) bool { _, err := zfs("list", "-H", "-o", "name", ds); return err == nil }

// HasImage: the image's record and its ready snapshot.
func (h *Linux) HasImage(digest string) bool {
	if _, ok := h.Images(digest); !ok {
		return false
	}
	return exists(h.P.ImageDS(digest) + "@ready")
}

// Prepare makes the root clone of the image (again, when the image changed), re-owned into the
// container's range, the mounts' datasets, and the bundle with config.json.
func (h *Linux) Prepare(c spec.Container) error {
	rec, ok := h.Images(c.Digest)
	if !ok {
		return fmt.Errorf("image-missing: %s", c.Digest)
	}
	// The registry's policy as it is now, against what the image's record says: pulling checked it once.
	if err := sign.Admit(c.SigPolicy, c.SigKeys, rec.Signature, rec.SignedBy); err != nil {
		return err
	}
	bundle := h.P.Bundle(c.ID)
	if err := PassThrough(bundle); err != nil {
		return err
	}
	root := h.P.RootDS(c.ID)
	same, oerr := rootIsCloneOf(root, h.P.ImageDS(c.Digest)+"@ready")
	if oerr != nil {
		return fmt.Errorf("reading where the root clone of %s came from: %w", c.Name, oerr)
	}
	if !same {
		if exists(root) {
			if _, err := zfs("destroy", "-r", root); err != nil {
				return err
			}
		}
		if _, err := zfs("create", "-p", "-o", "canmount=off", h.P.Pool+"/ct/"+c.ID); err != nil && !exists(h.P.Pool+"/ct/"+c.ID) {
			return err
		}
		if _, err := zfs("clone", "-o", "canmount=noauto", "-o", "mountpoint="+h.P.CloneMount(c.ID), "-o", "setuid=off", "-o", "devices=off",
			"-o", fmt.Sprintf("refquota=%d", c.RootQuota), h.P.ImageDS(c.Digest)+"@ready", root); err != nil {
			return err
		}
	}
	if err := mountDS(root); err != nil {
		return err
	}
	if err := h.reown(c, root, h.P.Rootfs(c.ID)); err != nil {
		return err
	}
	if _, err := zfs("set", fmt.Sprintf("refquota=%d", c.RootQuota), root); err != nil {
		return err
	}
	if !c.KeepRemovedVolumes {
		if err := h.dropOrphans(c); err != nil {
			return fmt.Errorf("a mount row's dataset that goes with it: %w", err)
		}
	}
	mounts := map[string]string{}
	for _, m := range c.Mounts {
		if m.Type != "dataset" {
			continue
		}
		dir, err := h.volume(c, m)
		if err != nil {
			return fmt.Errorf("mount %s: %w", m.Name, err)
		}
		mounts[m.ID] = dir
	}
	files := map[string][]byte{"resolv.conf": ResolvConf(c), "hosts": Hosts(c), "hostname": []byte(c.Hostname + "\n")}
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(bundle, n), b, 0o644); err != nil {
			return err
		}
	}
	p := oci.Paths{Rootfs: h.P.Rootfs(c.ID), ResolvConf: filepath.Join(bundle, "resolv.conf"), Hosts: filepath.Join(bundle, "hosts"),
		Hostname: filepath.Join(bundle, "hostname"), Mounts: mounts, CgroupParent: h.P.CgroupParent, IOFile: h.ioFile()}
	if c.Net != nil {
		p.NetNS = netattach.NSPath(c.ID)
		if c.Userns {
			p.UserNS = netattach.UserNSPath(c.ID)
		}
	}
	if fs := oci.FileSecrets(c); len(fs) > 0 {
		p.Secrets = filepath.Join(bundle, "secrets")
		if err := h.secretFiles(c, p.Secrets); err != nil {
			return err
		}
	}
	root2, err := os.OpenRoot(h.P.Rootfs(c.ID))
	if err != nil {
		return err
	}
	defer root2.Close()
	cfg, err := oci.Generate(c, rec.Config.Run, p, imageUsers{root2}, h.Secrets)
	if err != nil {
		return err
	}
	b, err := cfg.JSON()
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(bundle, "config.json"), b, 0o600)
}

func mountDS(ds string) error {
	if out, _ := zfs("get", "-H", "-o", "value", "mounted", ds); strings.TrimSpace(out) == "yes" {
		return nil
	}
	_, err := zfs("mount", ds)
	return err
}

// reown moves a clone's ids into the container's range, once: the clone records the base it was
// moved to, so an image's files are owned by the container's own ids, never the host's (A-693).
func (h *Linux) reown(c spec.Container, ds, dir string) error {
	want := strconv.FormatInt(WantBase(c), 10)
	got, gerr := zfs("get", "-H", "-o", "value", IDBaseProp, ds)
	if gerr != nil {
		return fmt.Errorf("reading the id base of %s: %w", ds, gerr)
	}
	got = strings.TrimSpace(got)
	if got == "-" || got == "" {
		got = "0"
	}
	if got == want {
		return nil
	}
	from, _ := strconv.ParseInt(got, 10, 64)
	to, _ := strconv.ParseInt(want, 10, 64)
	// By descriptor, without following links (safefs), and by where an id is rather than by how far it
	// moves: an id in the old range goes to the new, any other is left. A file with two names is moved
	// once, as its second name finds the new owner; a walk that stopped half way, the manager killed or
	// one file refused, is run again from the top and leaves what it moved. The dataset's mark
	// is set only when the walk is whole.
	if err := safefs.ChownTree(dir, reownRemap(from, to)); err != nil {
		return err
	}
	_, err := zfs("set", IDBaseProp+"="+want, ds)
	return err
}

// reownRemap is what the walk does to each owner.
func reownRemap(from, to int64) func(uid, gid uint32) (uint32, uint32, bool) {
	return func(uid, gid uint32) (uint32, uint32, bool) {
		nu, uc := ShiftID(uid, from, to)
		ng, gc := ShiftID(gid, from, to)
		return nu, ng, uc || gc
	}
}

func (h *Linux) volume(c spec.Container, m spec.Mount) (string, error) {
	ds, dir := h.P.VolDS(c.ID, m.ID), h.P.VolDir(c.ID, m.ID)
	// A volume restore cut between its two renames (power, or the request that ended) leaves the data under
	// replaced-<mount> and nothing under the volume's name. Making an empty volume then would start a
	// database as a new one with the real data aside, so it is put back first.
	if !exists(ds) {
		if prev := h.P.Pool + "/ct/" + c.ID + "/replaced-" + m.ID; exists(prev) {
			if _, err := zfs("rename", prev, ds); err != nil {
				return "", fmt.Errorf("the volume's data is under %s, from a restore that was cut short, and putting it back failed: %w", prev, err)
			}
		}
	}
	// canmount=noauto, mounted by the manager under its shared bind, as images are (A-740).
	if !exists(ds) {
		if _, err := zfs("create", "-p", "-o", "canmount=noauto", "-o", "mountpoint="+dir, "-o", "setuid=off", "-o", "devices=off", ds); err != nil {
			return "", err
		}
		if err := h.volumeProps(ds, m); err != nil {
			return "", err
		}
		if err := mountDS(ds); err != nil {
			return "", err
		}
		// The files below are given in this container's range, so the volume says which.
		if _, err := zfs("set", IDBaseProp+"="+strconv.FormatInt(WantBase(c), 10), ds); err != nil {
			return "", err
		}
		uid, gid := uint32(0), uint32(0)
		if m.Owner != "" {
			a, b, _ := strings.Cut(m.Owner, ":")
			u, _ := strconv.ParseUint(a, 10, 32)
			g, _ := strconv.ParseUint(b, 10, 32)
			uid, gid = uint32(u), uint32(g)
		} else if c.User != "" {
			a, b, _ := strings.Cut(c.User, ":")
			u, _ := strconv.ParseUint(a, 10, 32)
			g, _ := strconv.ParseUint(b, 10, 32)
			uid, gid = uint32(u), uint32(g)
		}
		mode, _ := strconv.ParseUint(m.Mode, 8, 32)
		if err := os.Chown(dir, Shift(c, uid), Shift(c, gid)); err != nil {
			return "", err
		}
		if err := os.Chmod(dir, os.FileMode(mode)); err != nil {
			return "", err
		}
		return dir, nil
	}
	// Quota, reservation, compression and recordsize follow config, and so does exec, which the
	// mount flag in the container comes with.
	if err := h.volumeProps(ds, m); err != nil {
		return "", err
	}
	if err := mountDS(ds); err != nil {
		return "", err
	}
	// A volume put there by a restore holds the ids of the box that made the backup (A-2744).
	if err := h.reownVolume(c, ds, dir); err != nil {
		return "", fmt.Errorf("moving the volume's files into the container's ids: %w", err)
	}
	return dir, nil
}

// reownVolume moves a volume's files into the container's range when the volume says they are in
// another, as a clone's are (reown). A volume that says nothing, made before volumes recorded their base,
// is taken to be in the container's range and says so from now on.
func (h *Linux) reownVolume(c spec.Container, ds, dir string) error {
	want := WantBase(c)
	got, gerr := zfs("get", "-H", "-o", "value", IDBaseProp, ds)
	if gerr != nil {
		return fmt.Errorf("reading the id base of %s: %w", ds, gerr)
	}
	from, walk, err := VolumeBasePlan(got, want)
	if err != nil {
		return err
	}
	if walk {
		if err := safefs.ChownTree(dir, reownRemap(from, want)); err != nil {
			return err
		}
	}
	if strings.TrimSpace(got) == strconv.FormatInt(want, 10) {
		return nil
	}
	_, err = zfs("set", IDBaseProp+"="+strconv.FormatInt(want, 10), ds)
	return err
}

// volumeProps sets a volume dataset's properties from its mount row, and puts back the ones the row no
// longer sets: exec on, no reservation, compression and recordsize inherited. A property that is
// already right is left alone, as zfs set on it would be a write for nothing.
func (h *Linux) volumeProps(ds string, m spec.Mount) error {
	// One process reads them all. If it fails every property is taken as unknown, and set.
	out, _ := zfs("get", "-Hp", "-o", "property,value,source", strings.Join(volumePropNames, ","), ds)
	set, inherit := volumePropPlan(m, parseProps(out))
	for _, kv := range set {
		if _, err := zfs("set", kv[0]+"="+kv[1], ds); err != nil {
			return err
		}
	}
	for _, p := range inherit {
		if _, err := zfs("inherit", p, ds); err != nil {
			return err
		}
	}
	return nil
}


// DropVolumes is dropOrphans for the manager, when the commit that removed a mount row has settled.
func (h *Linux) DropVolumes(c spec.Container) error { return h.dropOrphans(c) }

// dropOrphans destroys the volume datasets of rows that have gone, when they were made with
// keep-on-remove off. A kept one stays, for the destroy action.
func (h *Linux) dropOrphans(c spec.Container) error {
	out, err := zfs("list", "-H", "-o", "name", "-d", "1", "-r", h.P.Pool+"/ct/"+c.ID+"/vol")
	if err != nil {
		return nil
	}
	have := map[string]bool{}
	for _, m := range c.Mounts {
		if m.Type == "dataset" {
			have[h.P.VolDS(c.ID, m.ID)] = true
		}
	}
	// A disabled row is not a removed one: its dataset stays.
	for _, id := range c.HeldVolumes {
		have[h.P.VolDS(c.ID, id)] = true
	}
	for _, ds := range strings.Fields(out) {
		if ds == h.P.Pool+"/ct/"+c.ID+"/vol" || have[ds] {
			continue
		}
		if k, _ := zfs("get", "-H", "-o", "value", VolKeepProp, ds); strings.TrimSpace(k) != "off" {
			continue
		}
		if _, err := zfs("destroy", "-r", ds); err != nil {
			return err
		}
	}
	return nil
}

// secretFiles puts file secrets on a private tmpfs, owned by the container's user, read-only. Each start
// makes the tmpfs afresh, so a file whose row was removed is not there to be shown again. The test is for a
// mount at the directory: the bundle is under /run, itself a tmpfs, so asking what filesystem the directory
// is on says tmpfs before anything is mounted.
func (h *Linux) secretFiles(c spec.Container, dir string) error {
	if err := unmountSecrets(dir); err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil { // files an earlier start left in the plain directory
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := unix.Mount("tmpfs", dir, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=1m,mode=0700"); err != nil {
		return err
	}
	uid, gid := uint32(0), uint32(0)
	if c.User != "" {
		a, b, _ := strings.Cut(c.User, ":")
		u, _ := strconv.ParseUint(a, 10, 32)
		g, _ := strconv.ParseUint(b, 10, 32)
		uid, gid = uint32(u), uint32(g)
	}
	if err := os.Chown(dir, Shift(c, uid), Shift(c, gid)); err != nil {
		return err
	}
	for _, e := range oci.FileSecrets(c) {
		v, err := h.Secrets(e.Secret)
		if err != nil {
			return fmt.Errorf("secret for %s: %w", e.Name, err)
		}
		// The directory is the container user's: the file is written whole and given by its
		// descriptor, never through a link at its name (A-1960).
		if err := safefs.WriteFile(filepath.Join(dir, e.Name), v, 0o400, Shift(c, uid), Shift(c, gid)); err != nil {
			return err
		}
	}
	return nil
}

// Attach makes the namespace and veth, everything but bringing the host end up.
func (h *Linux) Attach(c spec.Container) error {
	if c.Net == nil {
		return nil
	}
	br, err := bridgeState(c.Net.Bridge)
	if err != nil {
		return err
	}
	var base uint32
	if c.Userns {
		base = c.IDBase
	}
	steps, err := netattach.Plan(c.ID, base, c.Name, c.Net, br)
	if err != nil {
		return err
	}
	return netattach.Run(steps[:len(steps)-1])
}

// LinkUp is the plan's last step.
func (h *Linux) LinkUp(c spec.Container) error {
	if c.Net == nil {
		return nil
	}
	if err := netattach.Run([]netattach.Step{{Op: "up", Link: c.Net.HostEnd}}); err != nil {
		return err
	}
	return lateDefault6(c)
}

// lateDefault6 gives the container its IPv6 default route when Prepare couldn't: the bridge had no
// link-local address then, as no port of it was up, and has one a moment after this host end is.
// Found in the lab: the first container on a bridge with no other port had no IPv6 default route,
// and said nothing. A bridge that still has none after five seconds is an error, not a silence.
func lateDefault6(c spec.Container) error {
	br, err := bridgeState(c.Net.Bridge)
	if err != nil {
		return err
	}
	if len(netattach.Addresses6(*c.Net, br)) == 0 {
		return nil // no IPv6 on this container, or on this bridge
	}
	deadline := time.Now().Add(5 * time.Second)
	for !br.LinkLocal.IsValid() {
		if time.Now().After(deadline) {
			return fmt.Errorf("%s has no IPv6 link-local address, so %s has no IPv6 default route", c.Net.Bridge, c.Name)
		}
		time.Sleep(50 * time.Millisecond)
		if br, err = bridgeState(c.Net.Bridge); err != nil {
			return err
		}
	}
	if err := netattach.Run(netattach.LateDefault6(c.ID, br.LinkLocal)); err != nil {
		return err
	}
	return nil
}

// WaitUsable waits for the container's IPv6 addresses to finish duplicate address detection. The manager
// calls it between LinkUp and Spawn without its lock held.
func (h *Linux) WaitUsable(c spec.Container) error {
	if c.Net == nil || !c.Net.Address6.IsValid() {
		return nil
	}
	return netattach.WaitUsable(c.ID, dadWait)
}

// dadWait is how long a container's IPv6 addresses may stay tentative after its host end is up: duplicate
// address detection takes one to two seconds, and a loaded host takes a little more.
const dadWait = 10 * time.Second

func bridgeState(name string) (netattach.Bridge, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return netattach.Bridge{}, err
	}
	b := netattach.Bridge{MTU: l.Attrs().MTU}
	if br, ok := l.(*netlink.Bridge); ok && br.VlanFiltering != nil {
		b.Filtering = *br.VlanFiltering
	}
	addrs, err := netlink.AddrList(l, netlink.FAMILY_V6)
	if err != nil {
		return b, err
	}
	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		ones, _ := a.Mask.Size()
		if ip.IsLinkLocalUnicast() {
			b.LinkLocal = ip
		} else if a.Flags&unix.IFA_F_DEPRECATED == 0 {
			b.Prefixes6 = append(b.Prefixes6, netip.PrefixFrom(ip, ones))
		}
	}
	return b, nil
}

// Spawn starts the shim, detached in its own session, so it outlives a restart of the manager.
func (h *Linux) Spawn(c spec.Container) error {
	var mark *spec.StartMark
	if v, ok := h.marks.Load(c.ID); ok {
		m := v.(spec.StartMark)
		mark = &m
	}
	args, err := json.Marshal(ShimArgs{Mark: mark, ID: c.ID, Name: c.Name, Bundle: h.P.Bundle(c.ID), Crun: h.P.Crun(), CrunRoot: h.P.CrunRoot(),
		Record: h.P.ShimFile(c.ID), Recent: h.P.RecentFile(c.ID), RecentReq: h.P.RecentReq(c.ID), LogConf: h.P.LogFile(c.ID), Log: c.Log, CgroupParent: h.P.CgroupParent})
	if err != nil {
		return err
	}
	os.Remove(h.P.ShimFile(c.ID))
	os.Remove(h.P.LogFile(c.ID))
	cmd := exec.Command(h.Self, "shim", string(args))
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	record := h.P.ShimFile(c.ID)
	return startReaped(cmd, func(err error) { recordShimEnd(record, cmd.Process.Pid, err) })
}

// recordShimEnd is what the manager does when its shim child has ended: a shim that ended before its
// first record (it could not dial the system log, or write the record) tells the manager nothing, and the
// container would stay starting for ever. A record that has its exit is left as the shim wrote it.
func recordShimEnd(record string, pid int, err error) {
	r, ok := ReadShim(record)
	if ok && !r.Exited.IsZero() {
		return
	}
	why := "the container's shim ended without reporting"
	if err != nil {
		why += ": " + err.Error()
	}
	if !ok {
		r = ShimRecord{ShimPID: pid}
	}
	WriteShim(record, ShimGone(r, time.Now(), why))
}

// SharedMount makes dir a shared mount of its own, a bind onto itself, so what's mounted under it
// (root clones, images, the fetch dataset) reaches a mount namespace made later only as a slave
// copy, which an unmount here takes away. On the lab, peers started by ip netns exec kept private
// copies of a root clone, and a container's update failed for ever at "dataset is busy".
func SharedMount(dir string) error {
	if err := os.MkdirAll(dir, 0o711); err != nil {
		return err
	}
	if !isMountpoint(dir) {
		// What's mounted under it already (at boot, zfs mount -a mounts the images and the fetch
		// dataset) is moved aside and back onto the bind: a recursive bind would copy them, and
		// the originals left beneath it would keep each dataset busy for ever.
		hold := dir + ".hold"
		subs := topSubmounts(dir)
		for i, s := range subs {
			h := filepath.Join(hold, strconv.Itoa(i))
			if err := os.MkdirAll(h, 0o700); err != nil {
				return err
			}
			if err := unix.Mount(s, h, "", unix.MS_MOVE, ""); err != nil {
				return fmt.Errorf("moving %s aside: %w", s, err)
			}
		}
		if err := unix.Mount(dir, dir, "", unix.MS_BIND, ""); err != nil {
			return err
		}
		if err := unix.Mount("", dir, "", unix.MS_SHARED, ""); err != nil {
			return err
		}
		for i, s := range subs {
			if err := unix.Mount(filepath.Join(hold, strconv.Itoa(i)), s, "", unix.MS_MOVE, ""); err != nil {
				return fmt.Errorf("moving %s back: %w", s, err)
			}
		}
		os.RemoveAll(hold)
		return nil
	}
	return unix.Mount("", dir, "", unix.MS_SHARED|unix.MS_REC, "")
}

// topSubmounts are the mounts directly below dir, not below another of them, from mountinfo: a
// move takes what's mounted under each with it.
func topSubmounts(dir string) []string {
	b, _ := os.ReadFile("/proc/self/mountinfo")
	var all []string
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) > 4 && strings.HasPrefix(f[4], dir+"/") {
			all = append(all, f[4])
		}
	}
	slices.Sort(all)
	all = slices.Compact(all)
	var out []string
	for _, m := range all {
		if !slices.ContainsFunc(out, func(o string) bool { return strings.HasPrefix(m, o+"/") }) {
			out = append(out, m)
		}
	}
	return out
}

func isMountpoint(dir string) bool {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) > 4 && f[4] == dir {
			return true
		}
	}
	return false
}

// startReaped starts a child the manager doesn't wait on, and reaps it when it ends: released, a
// shim that exited stayed a zombie of the manager, and on the lab every restart left one more,
// counting against the manager's pids.max.
func startReaped(cmd *exec.Cmd, ended func(error)) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { ended(cmd.Wait()) }()
	return nil
}

// Signal is crun kill.
func (h *Linux) Signal(c spec.Container, sig string) error {
	_, err := h.crun("kill", oci.RuntimeID(c.ID), strings.TrimPrefix(sig, "SIG"))
	return err
}

// Health runs one check.
func (h *Linux) Health(c spec.Container) (bool, string) {
	switch c.Health.Probe {
	case "tcp":
		var a netip.Addr
		if c.Net != nil && c.Net.Address.IsValid() {
			a = c.Net.Address
		} else if c.Net != nil && c.Net.Address6.IsValid() && !c.Net.Follows {
			a = c.Net.Address6
		}
		if !a.IsValid() {
			return false, "no address to probe"
		}
		conn, err := net.DialTimeout("tcp", netip.AddrPortFrom(a, uint16(c.Health.Port)).String(), c.Health.Timeout)
		if err != nil {
			return false, err.Error()
		}
		conn.Close()
		return true, "connected"
	default:
		ctx, cancel := context.WithTimeout(context.Background(), c.Health.Timeout)
		defer cancel()
		pidFile := filepath.Join(h.P.Bundle(c.ID), "health.pid")
		os.Remove(pidFile)
		ok, out := execHealth(ctx, h.P.Crun(), healthArgs(h.P.CrunRoot(), oci.RuntimeID(c.ID), pidFile, c.NoNewPrivs, c.Health.Command)...)
		if ctx.Err() != nil {
			// Killing crun leaves the command it started running in the container.
			killHealth(pidFile, c.ID)
		}
		os.Remove(pidFile)
		return ok, out
	}
}

// Update applies live limits with crun update, and the root's quota with ZFS.
func (h *Linux) Update(c spec.Container) error {
	// The log settings go to the shim as a file it reads each second; nothing else reads them live.
	if err := WriteLogConf(h.P.LogFile(c.ID), c.Log); err != nil {
		return err
	}
	res := oci.Limits(c, h.ioFile())
	res.Devices = nil
	b, _ := json.Marshal(res)
	f := filepath.Join(h.P.Bundle(c.ID), "update.json")
	if err := os.WriteFile(f, b, 0o600); err != nil {
		return err
	}
	if _, err := h.crun("update", "-r", f, oci.RuntimeID(c.ID)); err != nil {
		return err
	}
	if _, err := zfs("set", fmt.Sprintf("refquota=%d", c.RootQuota), h.P.RootDS(c.ID)); err != nil {
		return err
	}
	for _, m := range c.Mounts {
		if m.Type != "dataset" || !exists(h.P.VolDS(c.ID, m.ID)) {
			continue
		}
		if err := h.volumeProps(h.P.VolDS(c.ID, m.ID), m); err != nil {
			return err
		}
	}
	return nil
}

// ioFile is the file the kernel's io controller offers for a weight in the containers' parent cgroup:
// io.weight with the io cost controller, io.bfq.weight with bfq only (what the image's kernel has),
// or "".
func (h *Linux) ioFile() string {
	parent := h.P.CgroupParent
	if parent == "" {
		parent = oci.CgroupParent
	}
	for _, f := range []string{"io.weight", "io.bfq.weight"} {
		if _, err := os.Stat(filepath.Join("/sys/fs/cgroup", parent, f)); err == nil {
			return f
		}
	}
	return ""
}

// Cleanup is crun delete, and the secrets' tmpfs going.
func (h *Linux) Cleanup(c spec.Container) error {
	_, err := h.crun("delete", "-f", oci.RuntimeID(c.ID))
	if err != nil && !strings.Contains(err.Error(), "does not exist") {
		return err
	}
	return unmountSecrets(filepath.Join(h.P.Bundle(c.ID), "secrets"))
}

// unmountSecrets takes the secrets' tmpfs away, if there is one, and removes what is left in the directory,
// so the values are not on /run after a stop.
func unmountSecrets(sec string) error {
	// Stacked mounts (a start that mounted again over one) come off one at a time.
	for i := 0; i < 4 && isMountpoint(sec); i++ {
		if e := unix.Unmount(sec, unix.MNT_DETACH); e != nil && !errors.Is(e, unix.EINVAL) && !errors.Is(e, unix.ENOENT) {
			return e
		}
	}
	if isMountpoint(sec) {
		return fmt.Errorf("%s is still mounted", sec)
	}
	return os.RemoveAll(sec)
}

// Detach removes the attachment.
func (h *Linux) Detach(c spec.Container) error {
	return netattach.Run(netattach.Teardown(c.ID, c.Net))
}

// Sweep removes the namespace files a killed manager left for containers that are no longer held.
func (h *Linux) Sweep(keep func(id string) bool) (removed, bound []string, err error) {
	s, err := netattach.Sweep(keep)
	return s.Removed, s.Bound, err
}

// Running lists containers whose shims are alive and haven't recorded an exit.
func (h *Linux) Running() map[string]time.Time {
	out := map[string]time.Time{}
	ents, _ := os.ReadDir(h.P.Run)
	for _, e := range ents {
		r, ok := ReadShim(h.P.ShimFile(e.Name()))
		if !ok || r.Started.IsZero() || !r.Exited.IsZero() {
			continue
		}
		if !ShimEnded(r, shimStart) {
			out[e.Name()] = r.Started
		}
	}
	return out
}

// imageUsers reads names from the image's own files, through its root.
type imageUsers struct{ r *os.Root }

func (u imageUsers) User(name string) (uint32, uint32, bool) {
	for _, f := range u.lines("etc/passwd") {
		if len(f) >= 4 && f[0] == name {
			a, err1 := strconv.ParseUint(f[2], 10, 32)
			b, err2 := strconv.ParseUint(f[3], 10, 32)
			return uint32(a), uint32(b), err1 == nil && err2 == nil
		}
	}
	return 0, 0, false
}

func (u imageUsers) Group(name string) (uint32, bool) {
	for _, f := range u.lines("etc/group") {
		if len(f) >= 3 && f[0] == name {
			a, err := strconv.ParseUint(f[2], 10, 32)
			return uint32(a), err == nil
		}
	}
	return 0, false
}

func (u imageUsers) lines(p string) [][]string {
	// O_NONBLOCK so a FIFO put at this name does not hold the open (and the manager's lock) for a
	// writer that never comes; the rest is judged on the descriptor.
	f, err := u.r.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	b, ok := readImageFile(f)
	if !ok {
		return nil
	}
	var out [][]string
	for _, l := range strings.Split(string(b), "\n") {
		out = append(out, strings.Split(l, ":"))
	}
	return out
}

// Remove deletes what a container whose row has gone leaves: its root clone, the volumes whose mount rows
// said keep-on-remove=no, and its bundle (with config.json, which holds the values delivered in the
// environment). The volumes that are kept stay, as orphans until the destroy action removes them.
func (h *Linux) Remove(c spec.Container) error {
	destroy := func(ds string) error {
		if _, err := zfs("destroy", "-r", "-f", ds); err != nil && !strings.Contains(err.Error(), "does not exist") {
			return err
		}
		return nil
	}
	if err := unmountSecrets(filepath.Join(h.P.Bundle(c.ID), "secrets")); err != nil {
		return err
	}
	if err := destroy(h.P.RootDS(c.ID)); err != nil {
		return err
	}
	for _, m := range c.Mounts {
		if m.Type == "dataset" && !m.Keep {
			if err := destroy(h.P.VolDS(c.ID, m.ID)); err != nil {
				return err
			}
		}
	}
	// The container's own dataset goes when nothing is left under it: kept volumes hold it.
	zfs("destroy", h.P.Pool+"/ct/"+c.ID)
	// Only a directory with nothing mounted in it is removed: a clone still mounted would lose its files.
	if !isMountpoint(h.P.CloneMount(c.ID)) {
		return os.RemoveAll(h.P.Bundle(c.ID))
	}
	return fmt.Errorf("%s is still mounted", h.P.CloneMount(c.ID))
}

// Datasets names a container's root clone and its volumes.
func (h *Linux) Datasets(c spec.Container) []string {
	out := []string{h.P.RootDS(c.ID)}
	for _, m := range c.Mounts {
		if m.Type == "dataset" {
			out = append(out, h.P.VolDS(c.ID, m.ID))
		}
	}
	// The datasets of disabled rows go with the removal too.
	for _, id := range c.HeldVolumes {
		out = append(out, h.P.VolDS(c.ID, id))
	}
	return out
}

// Release lets go of a removed container's bundle and secrets, and keeps its datasets.
func (h *Linux) Release(c spec.Container) error {
	if err := unmountSecrets(filepath.Join(h.P.Bundle(c.ID), "secrets")); err != nil {
		return err
	}
	if !isMountpoint(h.P.CloneMount(c.ID)) {
		return os.RemoveAll(h.P.Bundle(c.ID))
	}
	return fmt.Errorf("%s is still mounted", h.P.CloneMount(c.ID))
}

// Orphans lists the datasets nothing holds (OrphanDatasets).
func (h *Linux) Orphans(held map[string]map[string]bool) ([]string, error) {
	out, err := zfs("list", "-H", "-o", "name,"+restoremark.Prop, "-t", "filesystem", "-r", h.P.Pool+"/ct")
	if err != nil {
		if strings.Contains(err.Error(), "does not exist") {
			return nil, nil
		}
		return nil, err
	}
	var rel []string
	running := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if r, ok := strings.CutPrefix(f[0], h.P.Pool+"/ct/"); ok {
			rel = append(rel, r)
			if len(f) > 1 && restoremark.Live(f[1]) {
				running[r] = true
			}
		}
	}
	return OrphanDatasets(h.P.Pool, rel, held, running), nil
}

// DestroyOrphan destroys one dataset the manager has just found to be an orphan.
func (h *Linux) DestroyOrphan(dataset string) error {
	_, err := zfs("destroy", "-r", "-f", dataset)
	return err
}
