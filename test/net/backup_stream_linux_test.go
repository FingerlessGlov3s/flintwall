package nettest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/backup/dataset"
	"flintwall.org/flintwall/internal/backup/remote"
	"flintwall.org/flintwall/internal/schema"
)

// TestContainerBackupStream is T-BACKUP-3 (A-2666, A-2710 to A-2714, A-2720): a container volume of
// 1 GiB, five times the old in-memory limit, goes into a streamed backup file piped from a real
// `zfs send`, is pushed to a real OpenSSH sftp-server and to MinIO over IPv4 and over IPv6, and is
// restored from each of them, and from the box's own copy, with a real `zfs receive`; each restore
// is compared with the data by its hash, after the volume was changed in between. A cut file
// restores nothing (the volume keeps its change), and a restore onto a box with no dataset for the
// volume makes it as the container host does and fills it. The heap is sampled throughout: the
// volume is never in memory.
//
// It needs ZFS, sshd and minio on the VM and no container manager: the product's own dataset, backup
// and remote packages are driven as the daemon drives them, on a pool of its own (a file), with the
// mount's container treated as stopped. The daemon's own path, the actions and the container manager,
// is TestContainerBackupDatasets on a container box.
func TestContainerBackupStream(t *testing.T) {
	if os.Getuid() != 0 {
		prereq(t, "needs root, for zfs and namespaces")
	}
	for _, tool := range []string{"zfs", "zpool", "/usr/sbin/sshd", "minio"} {
		if _, err := exec.LookPath(tool); err != nil {
			prereq(t, "no %s on this VM", tool)
		}
	}
	exec.Command("modprobe", "zfs").Run()
	const (
		pool   = "bkstream"
		ctID   = "01CT0000000000000000STREAM"
		mntID  = "01MNT000000000000000STREAM"
		size   = 1 << 30
		pass   = "a streamed backup passphrase"
		mntDir = "/run/bkstream/vol"
	)
	img := "/var/lib/bkstream.img"
	exec.Command("zpool", "destroy", "-f", pool).Run()
	run(t, "truncate", "-s", "6G", img)
	run(t, "zpool", "create", "-f", "-O", "canmount=off", "-O", "mountpoint=none", pool, img)
	t.Cleanup(func() {
		exec.Command("zpool", "destroy", "-f", pool).Run()
		os.Remove(img)
	})
	ds := pool + "/ct/" + ctID + "/vol/" + mntID
	run(t, "zfs", "create", "-o", "canmount=off", pool+"/ct")
	run(t, "zfs", "create", "-o", "canmount=off", pool+"/ct/"+ctID)
	run(t, "zfs", "create", "-p", "-o", "canmount=noauto", "-o", "mountpoint="+mntDir, "-o", "setuid=off", "-o", "devices=off", ds)
	run(t, "zfs", "set", "refquota=3G", ds) // the operator's own setting, which a restore keeps
	mount := func() {
		if out, _ := try("zfs", "get", "-H", "-o", "value", "mounted", ds); strings.TrimSpace(out) != "yes" {
			run(t, "zfs", "mount", ds)
		}
	}
	unmount := func() { exec.Command("zfs", "unmount", ds).Run() }
	mount()
	// Incompressible, so the stream is the size of the data.
	run(t, "sh", "-c", fmt.Sprintf("head -c %d /dev/urandom > %s/big && echo original > %s/marker && sync", size, mntDir, mntDir))
	hashOf := func() string {
		mount()
		out := run(t, "sh", "-c", "cat "+mntDir+"/marker; sha256sum "+mntDir+"/big | cut -d' ' -f1")
		unmount()
		return strings.TrimSpace(out)
	}
	want := hashOf()
	run(t, "zfs", "snapshot", ds+"@bk-a")

	// The servers, in a namespace of their own, reached from here over a cable of their own.
	l := newBakLab(t)
	run(t, "ip", "link", "add", "bks0", "type", "veth", "peer", "name", "bks1")
	t.Cleanup(func() { exec.Command("ip", "link", "del", "bks0").Run() })
	run(t, "ip", "link", "set", "bks1", "netns", l.srv.Name)
	run(t, "sysctl", "-qw", "net.ipv6.conf.bks0.accept_dad=0")
	run(t, "ip", "addr", "add", "203.0.113.245/30", "dev", "bks0")
	run(t, "ip", "addr", "add", "2001:db8:bf::1/64", "dev", "bks0", "nodad")
	run(t, "ip", "link", "set", "bks0", "up")
	l.srv.IP("addr", "add", "203.0.113.246/30", "dev", "bks1")
	l.srv.IP("addr", "add", "2001:db8:bf::2/64", "dev", "bks1", "nodad")
	l.srv.IP("link", "set", "bks1", "up")
	run(t, "ip", "route", "add", svc4+"/32", "via", "203.0.113.246")
	run(t, "ip", "-6", "route", "add", svc6+"/128", "via", "2001:db8:bf::2")
	t.Cleanup(func() {
		exec.Command("ip", "route", "del", svc4+"/32").Run()
		exec.Command("ip", "-6", "route", "del", svc6+"/128").Run()
	})
	l.startSSHD()
	l.startMinio()
	key, err := remote.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := remote.PublicKey(key)
	l.authorize(pub)
	// A directory each, as a name is never put twice in one place.
	for _, d := range []string{"v4", "v6"} {
		os.MkdirAll(filepath.Join(l.sftpDir(), d), 0o755)
	}
	ctx := context.Background()
	targets := map[string]func() (remote.Target, error){
		"sftp-IPv4": func() (remote.Target, error) {
			return remote.DialSFTP(ctx, remote.SFTPConfig{Address: net.JoinHostPort(svc4, "22"), User: "root", Key: key, HostKey: l.hostKey(), Path: filepath.Join(l.sftpDir(), "v4"), Timeout: 30 * time.Second})
		},
		"sftp-IPv6": func() (remote.Target, error) {
			return remote.DialSFTP(ctx, remote.SFTPConfig{Address: net.JoinHostPort(svc6, "22"), User: "root", Key: key, HostKey: l.hostKey(), Path: filepath.Join(l.sftpDir(), "v6"), Timeout: 30 * time.Second})
		},
		"s3-IPv4": func() (remote.Target, error) {
			return remote.NewS3(remote.S3Config{Endpoint: "http://" + svc4 + ":9000", Bucket: "flintwall", Prefix: "v4/", AccessKey: minioUser, SecretKey: minioPass, Timeout: 30 * time.Second})
		},
		"s3-IPv6": func() (remote.Target, error) {
			return remote.NewS3(remote.S3Config{Endpoint: "http://[" + svc6 + "]:9000", Bucket: "flintwall", Prefix: "v6/", AccessKey: minioUser, SecretKey: minioPass, Timeout: 30 * time.Second})
		},
	}

	// The heap, sampled from here to the end.
	var peak atomic.Uint64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > peak.Load() {
				peak.Store(m.HeapAlloc)
			}
		}
	}()
	var once sync.Once
	halt := func() { once.Do(func() { close(stop); wg.Wait() }) }
	defer halt()

	vol := dataset.Volume{MountID: mntID, MountName: "data", ContainerID: ctID, Container: "web", Dataset: ds, MountPoint: mntDir}
	host := &dataset.Host{Zfs: dataset.ExecZfs("zfs"), ZfsOut: dataset.ExecZfsOut("zfs"),
		Volume: func(_ *schema.Effective, id string) (dataset.Volume, error) {
			if id != mntID {
				return dataset.Volume{MountID: id}, errors.New("there is no such mount in the config")
			}
			return vol, nil
		}}

	// The backup, made as the box makes one: planned, then piped from zfs send into the file.
	imgs, infos, err := host.Plan(ctx, nil, []string{mntID})
	if err != nil || len(imgs) != 1 || infos[0].Bytes < size {
		t.Fatalf("plan: %v %+v", err, infos)
	}
	dir := t.TempDir()
	file := filepath.Join(dir, backup.Name("bkstream", 1, time.Now()))
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	w, hdr, err := backup.NewWriter(f, backup.Header{Box: "bkstream", Revision: 1, Time: time.Now()},
		backup.Payload{Config: []byte(`{"format":"flintwall-config","objects":{}}`), Datasets: imgs}, pass)
	if err != nil {
		t.Fatal(err)
	}
	n, err := w.Volume(func(o io.Writer) error { return host.Send(ctx, imgs[0], o) })
	if err == nil {
		err = w.Close()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(file)
	t.Logf("made a version %d file of %d bytes, %d of stream (zfs estimated %d), in %s", hdr.Version, st.Size(), n, infos[0].Bytes, time.Since(start).Round(time.Millisecond))
	if hdr.Version != backup.StreamVersion || n < size || st.Size() < n {
		t.Fatalf("the file: version %d, %d bytes of stream, %d of file", hdr.Version, n, st.Size())
	}

	// Pushed to every target from the file, as it is read.
	name := filepath.Base(file)
	for tn, open := range targets {
		tg, err := open()
		if err != nil {
			t.Fatalf("%s: %v", tn, err)
		}
		src, _ := os.Open(file)
		start := time.Now()
		err = tg.Put(ctx, name, src, st.Size())
		src.Close()
		if err != nil {
			t.Fatalf("%s: put: %v", tn, err)
		}
		list, err := tg.List(ctx)
		tg.Close()
		found := false
		for _, o := range list {
			found = found || (o.Name == name && o.Size == st.Size())
		}
		if err != nil || !found {
			t.Fatalf("%s: the file is not there at its size: %v %v", tn, list, err)
		}
		t.Logf("%s: pushed in %s", tn, time.Since(start).Round(time.Millisecond))
	}
	// What the SFTP server holds, read from its own disk: the file, byte for byte.
	for _, d := range []string{"v4", "v6"} {
		if a, b := fileHash(t, file), fileHash(t, filepath.Join(l.sftpDir(), d, name)); a != b {
			t.Fatalf("the file on the SFTP server's disk (%s) differs: %s, %s", d, a, b)
		}
	}
	if objs := l.objects("v6"); len(objs) != 1 || objs[0] != name {
		t.Fatalf("MinIO's disk under v6/: %v", objs)
	}

	restore := func(what string, r io.Reader) (map[string]any, error) {
		bf, err := backup.ReadFrom(r)
		if err != nil {
			return nil, err
		}
		p, err := bf.Unlock(pass)
		if err != nil {
			return nil, err
		}
		return host.Restore(ctx, nil, p.Datasets, bf)
	}
	change := func(marker string) {
		mount()
		run(t, "sh", "-c", "echo "+marker+" > "+mntDir+"/marker; head -c 1000 /dev/zero | dd of="+mntDir+"/big conv=notrunc 2>/dev/null; sync")
		unmount()
	}
	leftovers := func() string {
		out, _ := try("zfs", "list", "-H", "-o", "name", "-r", pool+"/ct/"+ctID)
		var bad []string
		for _, n := range strings.Fields(out) {
			if strings.Contains(n, "/restore-") || strings.Contains(n, "/replaced-") {
				bad = append(bad, n)
			}
		}
		return strings.Join(bad, " ")
	}
	from := map[string]func() (io.ReadCloser, error){"the box": func() (io.ReadCloser, error) { return os.Open(file) }}
	for tn, open := range targets {
		from[tn] = func() (io.ReadCloser, error) {
			tg, err := open()
			if err != nil {
				return nil, err
			}
			rc, err := tg.Get(ctx, name)
			if err != nil {
				tg.Close()
				return nil, err
			}
			return &closeBoth{rc, tg}, nil
		}
	}
	for _, src := range []string{"the box", "sftp-IPv4", "sftp-IPv6", "s3-IPv4", "s3-IPv6"} {
		change("changed-before-" + src)
		if got := hashOf(); got == want {
			t.Fatalf("the change before restoring from %s did not take", src)
		}
		rc, err := from[src]()
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		start := time.Now()
		res, err := restore(src, rc)
		rc.Close()
		if err != nil {
			t.Fatalf("restore from %s: %v %v", src, err, res)
		}
		if got := hashOf(); got != want {
			t.Fatalf("restored from %s, the volume reads %q, want %q", src, got, want)
		}
		if q, _ := try("zfs", "get", "-H", "-p", "-o", "value", "refquota", ds); strings.TrimSpace(q) != fmt.Sprint(3<<30) {
			t.Errorf("restored from %s, the volume's quota is %s", src, q)
		}
		if lo := leftovers(); lo != "" {
			t.Fatalf("restored from %s, left: %s", src, lo)
		}
		t.Logf("restored from %s in %s: %v", src, time.Since(start).Round(time.Millisecond), res["restored"])
	}

	// A cut file: its last bytes, the end frame's, are missing, so the whole stream reaches zfs and
	// is received, and is then thrown away. The volume keeps its change.
	change("changed-before-the-cut-file")
	before := hashOf()
	cut := filepath.Join(dir, "cut.fwbak")
	data, _ := os.Open(file)
	out, _ := os.Create(cut)
	io.CopyN(out, data, st.Size()-10)
	data.Close()
	out.Close()
	cf, _ := os.Open(cut)
	_, err = restore("a cut file", cf)
	cf.Close()
	if err == nil {
		t.Fatal("a cut file was restored")
	}
	if got := hashOf(); got != before {
		t.Fatalf("a refused restore changed the volume: %q, was %q", got, before)
	}
	if lo := leftovers(); lo != "" {
		t.Fatalf("a refused restore left %s", lo)
	}
	t.Logf("a cut file: %v", err)
	// A byte after the end: every stream is whole and received, and only the file's end says it is
	// not what was made. Nothing is swapped in.
	extra := filepath.Join(dir, "extra.fwbak")
	data, _ = os.Open(file)
	out, _ = os.Create(extra)
	io.Copy(out, data)
	out.Write([]byte{0})
	data.Close()
	out.Close()
	ef, _ := os.Open(extra)
	_, err = restore("a byte after the end", ef)
	ef.Close()
	if err == nil {
		t.Fatal("a file with a byte after its end was restored")
	}
	if got := hashOf(); got != before {
		t.Fatalf("a refused restore changed the volume: %q, was %q", got, before)
	}
	if lo := leftovers(); lo != "" {
		t.Fatalf("a refused restore left %s", lo)
	}
	t.Logf("a byte after the end: %v", err)
	// A wrong passphrase opens nothing.
	wf, _ := os.Open(file)
	if bf, err := backup.ReadFrom(wf); err != nil {
		t.Fatal(err)
	} else if _, err := bf.Unlock("not the passphrase at all"); !errors.Is(err, backup.ErrPassphrase) {
		t.Fatalf("a wrong passphrase: %v", err)
	}
	wf.Close()

	// A box with no dataset for the volume, nor for its container (A-2720): made as the host makes
	// them, from the IPv6 bucket, and filled.
	run(t, "zfs", "destroy", "-r", pool+"/ct/"+ctID)
	rc, err := from["s3-IPv6"]()
	if err != nil {
		t.Fatal(err)
	}
	res, err := restore("a fresh box", rc)
	rc.Close()
	if err != nil {
		t.Fatalf("restore onto a box with no dataset: %v %v", err, res)
	}
	for prop, wantv := range map[string]string{"canmount": "noauto", "mountpoint": mntDir, "setuid": "off", "devices": "off"} {
		if got, _ := try("zfs", "get", "-H", "-o", "value", prop, ds); strings.TrimSpace(got) != wantv {
			t.Errorf("the made volume's %s is %q, want %q", prop, strings.TrimSpace(got), wantv)
		}
	}
	if got, _ := try("zfs", "get", "-H", "-o", "value", "canmount", pool+"/ct/"+ctID); strings.TrimSpace(got) != "off" {
		t.Errorf("the made container dataset's canmount is %q", strings.TrimSpace(got))
	}
	if got := hashOf(); got != want {
		t.Fatalf("the made volume reads %q, want %q", got, want)
	}
	t.Logf("onto a box with no dataset: %v", res["restored"])

	halt()
	hwm := ""
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(ln, "VmHWM:") {
				hwm = strings.TrimSpace(strings.TrimPrefix(ln, "VmHWM:"))
			}
		}
	}
	t.Logf("memory: heap peak %.1f MiB across a 1 GiB volume made, pushed four times and restored six times; the process's peak resident set %s", float64(peak.Load())/(1<<20), hwm)
	// argon2id holds 64 MiB for each key it derives; an S3 part is 16 MiB; frames are 1 MiB.
	if peak.Load() > 192<<20 {
		t.Errorf("the heap reached %d bytes: the volume, or a good part of it, was in memory", peak.Load())
	}
}

// closeBoth closes a file read from a target, and the target.
type closeBoth struct {
	io.ReadCloser
	t remote.Target
}

func (c *closeBoth) Close() error {
	err := c.ReadCloser.Close()
	c.t.Close()
	return err
}

func fileHash(t *testing.T, p string) string {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil))
}
