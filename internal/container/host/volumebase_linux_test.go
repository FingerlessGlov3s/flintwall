//go:build linux

package host

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/backup/dataset"
	"flintwall.org/flintwall/internal/container/spec"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testenv"
)

func TestVolumeBasePlan(t *testing.T) {
	cases := []struct {
		rec  string
		want int64
		from int64
		walk bool
		bad  bool
	}{
		{"-", 2_000_000, 2_000_000, false, false},
		{"", 0, 0, false, false},
		{"2000000\n", 2_000_000, 2_000_000, false, false},
		{"2065536", 2_000_000, 2_065_536, true, false},
		{"2065536", 0, 2_065_536, true, false},
		{"0", 2_000_000, 0, true, false},
		{"junk", 2_000_000, 0, false, true},
		{"-5", 2_000_000, 0, false, true},
	}
	for _, c := range cases {
		from, walk, err := VolumeBasePlan(c.rec, c.want)
		if (err != nil) != c.bad || (!c.bad && (from != c.from || walk != c.walk)) {
			t.Errorf("%q to %d: from %d walk %v err %v, want from %d walk %v bad %v", c.rec, c.want, from, walk, err, c.from, c.walk, c.bad)
		}
	}
}

func zfsOut(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("zfs", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("zfs %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// TestVolumeRestoredOntoAnotherIDBase is BACKUP-STREAM-2 (A-2744): a volume of a container with its own
// user namespace is backed up with `zfs send`, the box is "lost" (its datasets destroyed), and the
// volume is restored with the product's own restore onto a box whose container has another id base. The
// files come back owned by the first box's ids; the container host's start moves them into the new
// range, and a container with no namespace of its own gets the host's ids. Owners are read with stat, and
// expected from the ids the test wrote plus each base, worked out here. Controls: until the start the
// owners are still the first box's (the restore alone does not move them), a start with the same base
// moves nothing, and a file outside the range stays. It is about file owners, which have no family.
// Run as root on a VM with ZFS.
// T-CT-14: restoring a container volume onto another id base.
func TestVolumeRestoredOntoAnotherIDBase(t *testing.T) {
	testenv.NeedRoot(t, "for zfs and chown")
	if _, err := exec.LookPath("zfs"); err != nil {
		t.Skip("no zfs")
	}
	exec.Command("modprobe", "zfs").Run()
	const (
		pool  = "vbasetest"
		ctID  = "01CT0000000000000000VBASE1"
		mntID = "01MNT000000000000000VBASE1"
		baseA = 1_000_000 + 3*65536
		baseB = 1_000_000 + 9*65536
	)
	img := filepath.Join(t.TempDir(), "pool.img")
	if err := os.WriteFile(img, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(img, 512<<20); err != nil {
		t.Fatal(err)
	}
	exec.Command("zpool", "destroy", "-f", pool).Run()
	zfsOut2 := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v %s", name, args, err, out)
		}
	}
	zfsOut2("zpool", "create", "-f", "-O", "canmount=off", "-O", "mountpoint=none", pool, img)
	t.Cleanup(func() {
		exec.Command("zfs", "unmount", "-f", pool+"/ct/"+ctID+"/vol/"+mntID).Run()
		exec.Command("zpool", "destroy", "-f", pool).Run()
	})
	state := t.TempDir()
	os.Chmod(state, 0o755)
	h := &Linux{P: Paths{Pool: pool, State: state, Run: filepath.Join(state, "run")}}
	ds := h.P.VolDS(ctID, mntID)
	zfsOut2("zfs", "create", "-o", "canmount=off", pool+"/ct")
	zfsOut2("zfs", "create", "-o", "canmount=off", pool+"/ct/"+ctID)
	mount := spec.Mount{ID: mntID, Name: "data", Type: "dataset", Mode: "0750", Owner: "1000:1000"}
	ctr := func(base uint32, userns bool) spec.Container {
		return spec.Container{ID: ctID, Name: "web", Userns: userns, IDBase: base}
	}
	statOf := func(rel string) (uint32, uint32) {
		t.Helper()
		var st unix.Stat_t
		if err := unix.Lstat(filepath.Join(h.P.VolDir(ctID, mntID), rel), &st); err != nil {
			t.Fatal(err)
		}
		return st.Uid, st.Gid
	}

	// Box A: the volume is made for a container whose range starts at baseA, and filled by it.
	dir, err := h.volume(ctr(baseA, true), mount)
	if err != nil {
		t.Fatal(err)
	}
	if got := zfsOut(t, "get", "-H", "-o", "value", IDBaseProp, ds); got != "1196608" {
		t.Fatalf("the made volume records base %q, want %d", got, baseA)
	}
	files := map[string][2]uint32{ // container ids, by name; the last is outside the range
		"root-file": {0, 0}, "app-file": {1000, 1000}, "group-file": {0, 42}, "outside": {70000, 70000},
	}
	for name, id := range files {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
		u, g := id[0], id[1]
		if u < 65536 {
			u += baseA
		}
		if g < 65536 {
			g += baseA
		}
		if err := os.Lchown(p, int(u), int(g)); err != nil {
			t.Fatal(err)
		}
	}
	if u, g := statOf(""); u != baseA+1000 || g != baseA+1000 {
		t.Fatalf("the made volume's directory is %d:%d, want the owner 1000:1000 in range %d", u, g, baseA)
	}
	zfsOut(t, "snapshot", ds+"@bk")
	if got := zfsOut(t, "get", "-H", "-o", "value", IDBaseProp, ds+"@bk"); got != "1196608" {
		t.Fatalf("the snapshot records base %q, want %d", got, baseA)
	}

	// The backup, as the daemon makes it: planned and sent with the product's own package.
	ctx := context.Background()
	vol := dataset.Volume{MountID: mntID, MountName: "data", ContainerID: ctID, Container: "web", Dataset: ds, MountPoint: dir}
	dh := &dataset.Host{Zfs: dataset.ExecZfs("zfs"), ZfsOut: dataset.ExecZfsOut("zfs"),
		Volume: func(_ *schema.Effective, id string) (dataset.Volume, error) {
			if id != mntID {
				return dataset.Volume{MountID: id}, errors.New("no such mount")
			}
			return vol, nil
		}}
	imgs, _, err := dh.Plan(ctx, nil, []string{mntID})
	if err != nil || len(imgs) != 1 || imgs[0].IDBase == nil || *imgs[0].IDBase != baseA {
		t.Fatalf("plan: %+v %v", imgs, err)
	}
	var stream bytes.Buffer
	if err := dh.Send(ctx, imgs[0], &stream); err != nil {
		t.Fatal(err)
	}
	var file bytes.Buffer
	w, _, err := backup.NewWriter(&file, backup.Header{Box: "vbase", Revision: 1, Time: time.Now()},
		backup.Payload{Config: []byte(`{"format":"flintwall-config","objects":{}}`), Datasets: imgs}, "a passphrase for the test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Volume(func(o io.Writer) error { _, err := o.Write(stream.Bytes()); return err }); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	restoreOnFreshBox := func() {
		t.Helper()
		exec.Command("zfs", "unmount", "-f", ds).Run()
		exec.Command("zfs", "destroy", "-r", pool+"/ct/"+ctID).Run()
		bf, err := backup.ReadFrom(bytes.NewReader(file.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		p, err := bf.Unlock("a passphrase for the test")
		if err != nil {
			t.Fatal(err)
		}
		res, err := dh.Restore(ctx, nil, p.Datasets, bf)
		if err != nil {
			t.Fatalf("restore: %v %v", err, res)
		}
		if got := zfsOut(t, "get", "-H", "-o", "value", IDBaseProp, ds); got != "1196608" {
			t.Fatalf("the restored volume records base %q, want the backup's %d", got, baseA)
		}
		if err := mountDS(ds); err != nil {
			t.Fatal(err)
		}
	}
	checkOwners := func(when string, base uint32) {
		t.Helper()
		for name, id := range files {
			u, g := id[0], id[1]
			if u < 65536 {
				u += base
			}
			if g < 65536 {
				g += base
			}
			if gu, gg := statOf(name); gu != u || gg != g {
				t.Errorf("%s: %s is %d:%d, want %d:%d", when, name, gu, gg, u, g)
			}
		}
	}

	// Box B: nothing there; the restore makes the volume, and its files are the first box's.
	restoreOnFreshBox()
	checkOwners("after the restore, before any start (control: nothing moved)", baseA)
	// The container starts with the same range: nothing moves, and the record stays.
	if _, err := h.volume(ctr(baseA, true), mount); err != nil {
		t.Fatal(err)
	}
	checkOwners("a start with the same base", baseA)
	// Now the range on this box is another.
	if _, err := h.volume(ctr(baseB, true), mount); err != nil {
		t.Fatal(err)
	}
	checkOwners("a start with another base", baseB)
	if got := zfsOut(t, "get", "-H", "-o", "value", IDBaseProp, ds); got != "1589824" {
		t.Errorf("after the move the volume records %q, want %d", got, baseB)
	}
	// Again: nothing more moves (and the out-of-range file is still where it was).
	if _, err := h.volume(ctr(baseB, true), mount); err != nil {
		t.Fatal(err)
	}
	checkOwners("a second start", baseB)

	// A box where the container has no namespace of its own gets the host's ids.
	restoreOnFreshBox()
	if _, err := h.volume(ctr(0, false), mount); err != nil {
		t.Fatal(err)
	}
	checkOwners("a container with no namespace of its own", 0)
	if got := zfsOut(t, "get", "-H", "-o", "value", IDBaseProp, ds); got != "0" {
		t.Errorf("a volume of a container with no namespace records %q, want 0", got)
	}

	// A volume made before volumes recorded their base has no record, is taken to be in range, and is
	// left alone and marked.
	restoreOnFreshBox()
	zfsOut(t, "inherit", IDBaseProp, ds)
	if _, err := h.volume(ctr(baseA, true), mount); err != nil {
		t.Fatal(err)
	}
	checkOwners("a volume with no record", baseA)
	if got := zfsOut(t, "get", "-H", "-o", "value", IDBaseProp, ds); got != "1196608" {
		t.Errorf("a volume with no record was marked %q, want %d", got, baseA)
	}
	// A record that is not a number stops the start, with the files untouched.
	zfsOut(t, "set", IDBaseProp+"=junk", ds)
	if _, err := h.volume(ctr(baseB, true), mount); err == nil {
		t.Fatal("a start went on with a base that is not a number")
	}
	checkOwners("a refused start", baseA)
}
