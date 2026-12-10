//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flintwall.org/flintwall/internal/container/manager"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/container/host"
)

// Found on the lab: the state directory was 0700, so the fetch child, as flintwall-ctr, couldn't
// reach its directory under it and every pull failed at its start. The state directory is opened
// for search, and a directory above it that others can't search is named. The control: a path
// everyone can search passes.
func TestFetchPathIsReachable(t *testing.T) {
	// Not t.TempDir, whose own parent is 0700.
	top, err := os.MkdirTemp("", "fetchpath")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(top) })
	if err := os.Chmod(top, 0o755); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(top, "lib", "container")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	err = openFetchPath(state)
	if err == nil || !strings.Contains(err.Error(), filepath.Join(top, "lib")) {
		t.Fatalf("a 0700 parent: %v", err)
	}
	if err := os.Chmod(filepath.Join(top, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := openFetchPath(state); err != nil {
		t.Fatalf("control: %v", err)
	}
	if st, _ := os.Stat(state); st.Mode().Perm()&0o001 == 0 {
		t.Errorf("the state directory is %04o, not searchable", st.Mode().Perm())
	}
}

// fakeZFS makes a dataset a directory, and refuses to destroy one this process holds open, as the
// kernel's "dataset is busy" does.
func fakeZFS(t *testing.T) (map[string]string, func()) {
	sets := map[string]string{}
	old := zfsRun
	zfsRun = func(args ...string) (string, error) {
		ds := args[len(args)-1]
		switch args[0] {
		case "list":
			if _, ok := sets[ds]; !ok {
				return "", errors.New("does not exist")
			}
		case "create":
			for _, a := range args {
				if m, ok := strings.CutPrefix(a, "mountpoint="); ok {
					sets[ds] = m
					return "", os.MkdirAll(m, 0o755)
				}
			}
		case "destroy":
			dir := sets[ds]
			ents, _ := os.ReadDir("/proc/self/fd")
			for _, e := range ents {
				if l, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); err == nil && dir != "" && strings.HasPrefix(l, dir) {
					return "dataset is busy", errors.New("cannot destroy: dataset is busy")
				}
			}
			os.RemoveAll(dir)
			delete(sets, ds)
		}
		return "", nil
	}
	return sets, func() { zfsRun = old }
}

// Found on the lab: a refused layer left its image dataset, as the unpack's root still held it
// when it was destroyed, and pulling the digest again could only fail. A refused unpack leaves
// nothing, and a dataset left before is cleared for the next. The control: a good unpack keeps its
// dataset.
func TestRefusedImageLeavesNoDataset(t *testing.T) {
	sets, undo := fakeZFS(t)
	defer undo()
	dir := filepath.Join(t.TempDir(), "image", "d1")
	err := imageDataset("pool/image/d1", dir, 1<<20, func(root *os.Root, staging string) error {
		f, err := root.Create("half-written")
		if err != nil {
			return err
		}
		f.Close()
		return errors.New("layer refused")
	})
	if err == nil || strings.Contains(err.Error(), "left") {
		t.Fatalf("a refused unpack: %v", err)
	}
	if len(sets) != 0 {
		t.Fatalf("a refused image's dataset is left: %v", sets)
	}
	sets["pool/image/d1"] = dir
	os.MkdirAll(dir, 0o755)
	if err := imageDataset("pool/image/d1", dir, 1<<20, func(*os.Root, string) error { return nil }); err != nil {
		t.Fatalf("control: a good unpack over a left dataset: %v", err)
	}
	if _, ok := sets["pool/image/d1"]; !ok {
		t.Error("control: a good image's dataset went")
	}
}

// The datasets that come and go are canmount=noauto, so zfs mount -a at boot leaves them for the
// manager, and the ones kept are mounted by it (found on the lab: a refused image's dataset, mounted
// at boot, was held for ever by a namespace made before the manager started). A root clone, noauto
// already, is left as it is: the control.
func TestOwnMounts(t *testing.T) {
	state := t.TempDir()
	os.MkdirAll(filepath.Join(state, "images"), 0o700)
	os.WriteFile(filepath.Join(state, "images", "aa.json"), []byte("{}"), 0o600)
	var calls []string
	old := zfsRun
	defer func() { zfsRun = old }()
	zfsRun = func(args ...string) (string, error) {
		if args[0] == "list" {
			return "pool\ton\tno\npool/fetch\ton\tyes\npool/image\ton\tno\npool/image/aa\ton\tno\npool/image/bb\ton\tyes\n" +
				"pool/ct\toff\tno\npool/ct/x/root\tnoauto\tyes\npool/ct/x/vol/m1\ton\tno\n", nil
		}
		calls = append(calls, strings.Join(args, " "))
		return "", nil
	}
	if err := ownMounts(host.Paths{Pool: "pool", State: state}); err != nil {
		t.Fatal(err)
	}
	want := []string{"set canmount=noauto pool/fetch", "set canmount=noauto pool/image/aa", "mount pool/image/aa",
		"set canmount=noauto pool/image/bb", "set canmount=noauto pool/ct/x/vol/m1", "mount pool/ct/x/vol/m1"}
	if strings.Join(calls, "; ") != strings.Join(want, "; ") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(calls, "; "), strings.Join(want, "; "))
	}
}

// A-813: the fetch child wrote each blob whole into a dataset with no quota,
// on the system pool, so a manifest that beat max-image-size, or a child that ignored its limit,
// could fill the pool. Each pull has a dataset of its own with a refquota from max-image-size, and a
// registry with none is refused rather than given no quota. The control: the dataset is made, the
// fetch user's, and gone when the pull is.
func TestFetchStagingHasAQuota(t *testing.T) {
	for _, bad := range []int64{0, -1} {
		if _, err := fetchQuota(bad); err == nil {
			t.Errorf("max-image-size %d: a quota", bad)
		}
	}
	for maxSize, want := range map[int64]int64{2 << 30: 2<<30 + 64<<20 + 16<<20, 1 << 20: 8<<20 + 256<<10 + 16<<20} {
		if q, err := fetchQuota(maxSize); err != nil || q != want {
			t.Errorf("max-image-size %d: quota %d %v, want %d", maxSize, q, err, want)
		}
	}
	sets, undo := fakeZFS(t)
	defer undo()
	var creates []string
	fake := zfsRun
	zfsRun = func(args ...string) (string, error) {
		if args[0] == "create" {
			creates = append(creates, strings.Join(args, " "))
		}
		return fake(args...)
	}
	dir := filepath.Join(t.TempDir(), "fetch", "1")
	remove, err := fetchStaging("pool/fetch/1", dir, 12345678, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	if len(creates) != 1 || !strings.Contains(creates[0], " -o refquota=12345678 ") || !strings.HasSuffix(creates[0], " pool/fetch/1") {
		t.Errorf("the pull's dataset was made with %q", creates)
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("control: the pull's directory: %v %v", st, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "blob"), []byte("x"), 0o600); err != nil {
		t.Errorf("control: the pull's directory can't be written: %v", err)
	}
	if err := remove(); err != nil {
		t.Fatal(err)
	}
	if _, ok := sets["pool/fetch/1"]; ok {
		t.Error("the pull's dataset is left")
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("the pull's directory is left")
	}
}

// The quota on a real pool, on the lab: FW_ZFS_DATASET names a dataset to make a child under, as
// root. The child's quota stops a write of incompressible data well before the pool's free space;
// the control, a write under the quota, lands.
func TestFetchStagingQuotaOnZFS(t *testing.T) {
	parent := os.Getenv("FW_ZFS_DATASET")
	if parent == "" || os.Geteuid() != 0 {
		t.Skip("needs root and FW_ZFS_DATASET")
	}
	q, err := fetchQuota(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	ds := parent + "/fetchquota-test"
	dir := filepath.Join(t.TempDir(), "fetch", "1")
	os.MkdirAll(filepath.Dir(dir), 0o755)
	remove, err := fetchStaging(ds, dir, q, 991, 991)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	write := func(name string, n int64) (int64, error) {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		if err != nil {
			return 0, err
		}
		defer f.Close()
		w, err := io.CopyN(f, rand.Reader, n)
		if err == nil {
			err = f.Sync()
		}
		return w, err
	}
	if n, err := write("small", 4<<20); err != nil {
		t.Fatalf("control: 4 MiB under a %d byte quota: %d %v", q, n, err)
	}
	n, err := write("big", 256<<20)
	if !errors.Is(err, syscall.EDQUOT) {
		t.Errorf("256 MiB under a %d byte quota: %d written, %v", q, n, err)
	}
	if n > q {
		t.Errorf("%d bytes written past a %d byte quota", n, q)
	}
	t.Logf("quota %d: the big write stopped at %d bytes with %v", q, n, err)
	if err := remove(); err != nil {
		t.Fatal(err)
	}
	if out, err := zfsRun("list", "-H", "-o", "name", ds); err == nil {
		t.Errorf("the dataset is left: %s", out)
	}
}

// A pull or load goes through the manager's two-slot gate (A-824). With both slots held, a third
// request is refused as still queued once its wait ends, and its status shows it queued meanwhile.
// The control: with the slots free the same request gets past the gate and fails on its own
// (a reference that isn't one), so the refusal above is the gate's and nothing else's.
func TestPullOpsQueueBehindTheGate(t *testing.T) {
	d := &daemon{m: manager.New(nil, time.Now)}
	args := map[string]any{"registry": map[string]any{"pull-timeout": int64(150 * time.Millisecond)}, "reference": "not a reference"}
	for _, op := range []string{"pull", "load"} {
		if _, err := d.extra(manager.Request{Op: op, Args: args}); err == nil || !strings.Contains(err.Error(), "E-CT-31") {
			t.Fatalf("control, %s with free slots: %v", op, err)
		}
	}
	hold := make(chan struct{})
	for i := 0; i < manager.MaxPulls; i++ {
		go d.m.Pulls.Do(context.Background(), 0, func() (any, error) { <-hold; return nil, nil })
	}
	defer close(hold)
	for r := 0; r < 200; r++ {
		if run, _ := d.m.Pulls.Counts(); run == manager.MaxPulls {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	for _, op := range []string{"pull", "load"} {
		done := make(chan error, 1)
		go func() { _, err := d.extra(manager.Request{Op: op, Args: args}); done <- err }()
		time.Sleep(50 * time.Millisecond)
		if _, q := d.m.Pulls.Counts(); q != 1 {
			t.Fatalf("%s: queued %d while waiting", op, q)
		}
		if err := <-done; err == nil || !strings.Contains(err.Error(), "still queued") {
			t.Fatalf("%s behind two held slots: %v", op, err)
		}
	}
	// A resolve (manifests only, nothing unpacked) and a test don't queue: they reach their own checks.
	if _, err := d.extra(manager.Request{Op: "resolve", Args: args}); err == nil || strings.Contains(err.Error(), "queued") {
		t.Fatalf("resolve: %v", err)
	}
}

// The manager's socket is private, and the umask doesn't outlast the Listen: a file written
// afterwards with 0644 (resolv.conf, hosts) and a directory made with 0755 (an image's rootfs) keep
// those modes, which a container's non-root user needs to read and traverse them.
func TestListenPrivateDoesNotLeaveAUmask(t *testing.T) {
	dir := t.TempDir()
	before := syscall.Umask(0o022)
	defer syscall.Umask(before)
	l, err := listenPrivate(filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if fi, err := os.Stat(filepath.Join(dir, "s")); err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the socket must be private (control): %v %v", fi, err)
	}
	f := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	d := filepath.Join(dir, "rootfs")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{f: 0o644, d: 0o755} {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != want {
			t.Errorf("%s is %v, want %v", filepath.Base(p), fi.Mode().Perm(), want)
		}
	}
	if got := syscall.Umask(0o022); got != 0o022 {
		t.Errorf("umask left at %04o", got)
	}
}

// Found in the lab: a pull of a digest whose record was left but whose dataset was gone reported
// success and fetched nothing. The store is the record and the ready snapshot: either alone is not
// stored, both are the control.
func TestStoredNeedsTheDatasetNotJustTheRecord(t *testing.T) {
	sets, undo := fakeZFS(t)
	defer undo()
	state := t.TempDir()
	os.MkdirAll(filepath.Join(state, "images"), 0o700)
	d := &daemon{p: host.Paths{Pool: "pool", State: state}}
	digest := "sha256:" + strings.Repeat("a", 64)
	if d.stored(digest) {
		t.Fatal("stored with no record and no dataset")
	}
	os.WriteFile(d.recordPath(digest), []byte("{}"), 0o600)
	if d.stored(digest) {
		t.Fatal("a record with no dataset reads as stored")
	}
	sets[d.p.ImageDS(digest)+"@ready"] = t.TempDir()
	if !d.stored(digest) {
		t.Fatal("control: a record and a ready dataset don't read as stored")
	}
	os.Remove(d.recordPath(digest))
	if d.stored(digest) {
		t.Fatal("a dataset with no record reads as stored")
	}
}

// Two pulls of one digest at once make one dataset, and the second takes the first's result
// instead of destroying the dataset from under it. The control: two different digests do not wait for
// each other.
func TestTwoPullsOfOneDigestMakeOneDataset(t *testing.T) {
	sets, undo := fakeZFS(t)
	defer undo()
	var mu sync.Mutex
	creates := 0
	var l digestLocks
	stored := func() bool { mu.Lock(); defer mu.Unlock(); _, ok := sets["pool/image/d1"]; return ok }
	inFill := make(chan struct{})
	release := make(chan struct{})
	var wg sync.WaitGroup
	made := make([]bool, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			dir := filepath.Join(t.TempDir(), "d1")
			m, err := l.once("d1", stored, func() error {
				return imageDataset("pool/image/d1", dir, 1<<20, func(*os.Root, string) error {
					mu.Lock()
					creates++
					mu.Unlock()
					select {
					case inFill <- struct{}{}:
					default:
					}
					<-release
					return nil
				})
			})
			if err != nil {
				t.Errorf("pull %d: %v", i, err)
			}
			made[i] = m
		}(i)
	}
	<-inFill
	time.Sleep(100 * time.Millisecond) // the second pull is at the lock, not in the dataset
	close(release)
	wg.Wait()
	if creates != 1 || (made[0] == made[1]) {
		t.Errorf("fills %d, made %v: the second pull should have found the image stored", creates, made)
	}
	// Control: another digest is not held up by one that is being made.
	hold := make(chan struct{})
	go l.once("slow", func() bool { return false }, func() error { <-hold; return nil })
	time.Sleep(50 * time.Millisecond)
	done := make(chan struct{})
	go func() { l.once("other", func() bool { return false }, func() error { return nil }); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("a pull of another digest waited")
	}
	close(hold)
	if len(l.m) > 1 {
		time.Sleep(100 * time.Millisecond)
	}
}

// The manager's info answers with the pool's space and each image's record, by what it finds: an
// image dataset with a record is ready, one with no record is being unpacked, and nothing is made up for a
// dataset that is not an image.
func TestInfoReadsThePoolAndTheStore(t *testing.T) {
	old := zfsRun
	defer func() { zfsRun = old }()
	zfsRun = func(args ...string) (string, error) {
		if args[0] == "list" && strings.Contains(strings.Join(args, " "), "name,used") {
			return "zroot/c\t5000\nzroot/c/image\t10\nzroot/c/image/" + strings.Repeat("a", 64) + "\t300\nzroot/c/image/" + strings.Repeat("b", 64) +
				"\t7\nzroot/c/ct/id1/root\t42\nzroot/c/ct/id1/vol/m1\t99\n", nil
		}
		return "", errors.New("unexpected " + strings.Join(args, " "))
	}
	state := t.TempDir()
	d := &daemon{p: host.Paths{Pool: "zroot/c", State: state}}
	os.MkdirAll(filepath.Join(state, "images"), 0o700)
	rec := `{"reference":"registry.example.org/apps/web:1","digest":"sha256:` + strings.Repeat("a", 64) + `","size":111,"unpacked-size":222,"signature-state":"verified","signed-by":"sha256:k1","config":{"Architecture":"amd64","Run":{"Cmd":["/bin/web"],"User":"1000"}}}`
	os.WriteFile(filepath.Join(state, "images", strings.Repeat("a", 64)+".json"), []byte(rec), 0o600)
	in := d.info()
	if in.PoolUsed != 5000 || in.Used["ct/id1/root"] != 42 || in.Used["ct/id1/vol/m1"] != 99 || in.Pool != "zroot/c" {
		t.Errorf("space: %+v", in)
	}
	a := in.Images["sha256:"+strings.Repeat("a", 64)]
	if a.State != "ready" || a.Size != 111 || a.Unpacked != 222 || a.Signature != "verified" || a.SignedBy != "sha256:k1" || a.Architecture != "amd64" || a.Config["user"] != "1000" {
		t.Errorf("an image with a record: %+v", a)
	}
	if b := in.Images["sha256:"+strings.Repeat("b", 64)]; b.State != "unpacking" || b.Size != 0 {
		t.Errorf("an image with no record: %+v", b)
	}
	if _, ok := in.Images["sha256:"]; ok || len(in.Images) != 2 {
		t.Errorf("a dataset that is not an image was listed: %v", in.Images)
	}
}
