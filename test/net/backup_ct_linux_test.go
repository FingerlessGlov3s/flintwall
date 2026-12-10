package nettest

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/backup"
)

// TestContainerBackupDatasets is T-BACKUP-2 (BACKUP-CT-1): a backup holds the volumes chosen in backup-datasets as
// zfs send streams, and restore-datasets puts them back into stopped containers. Two containers have
// a volume each and only the first is chosen. The file is opened with the product's own reader to see
// what is in it (the control: the second volume is not), the first container's data is changed after
// the backup and read back as it was after the restore, and the second container, restored never,
// keeps what it was given after. The volume's quota, set by hand before, comes back as it was.
func TestContainerBackupDatasets(t *testing.T) {
	l := newCTLab(t)
	rows := map[string]obj{
		"c1": l.toolRow("c1", obj{"address": "192.0.2.10", "address6": "2001:db8:1::10", "read-only-root": false}),
		"c2": l.toolRow("c2", obj{"address": "192.0.2.11", "address6": "2001:db8:1::11", "read-only-root": false}),
	}
	ids := l.up(rows, nil)
	x := l.b.Begin()
	m1 := x.Add("/container/mount", obj{"container": ids["c1"], "name": "data", "destination": "/data", "type": "dataset"})
	m2 := x.Add("/container/mount", obj{"container": ids["c2"], "name": "data", "destination": "/data", "type": "dataset"})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("mounts: %s %s", r.Status, r.raw)
	}
	for _, n := range []string{"c1", "c2"} {
		l.waitState(ids[n], "running", 120*time.Second)
	}
	sh := func(name, script string) string {
		t.Helper()
		out, err := l.exec(ids[name], "/bin/sh", "-c", script)
		if err != nil {
			t.Fatalf("%s: %s: %v %s", name, script, err, out)
		}
		return strings.TrimSpace(out)
	}
	ds1 := ctPool + "/ct/" + ids["c1"] + "/vol/" + m1
	zfsGet := func(prop, ds string) string {
		out, err := exec.Command("zfs", "get", "-H", "-p", "-o", "value", prop, ds).CombinedOutput()
		if err != nil {
			t.Fatalf("zfs get %s %s: %v %s", prop, ds, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	// The operator's own setting on the volume, which must survive a restore.
	x = l.b.Begin()
	x.Set("/container/mount", m1, obj{"quota": 2 << 30})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("quota: %s %s", r.Status, r.raw)
	}
	quota := zfsGet("refquota", ds1)
	if quota != fmt.Sprint(2<<30) {
		t.Fatalf("the volume's quota is %s", quota)
	}
	mountpoint := zfsGet("mountpoint", ds1)

	for _, n := range []string{"c1", "c2"} {
		sh(n, "echo original-"+n+" > /data/f; mkdir -p /data/d; echo deep > /data/d/g; sync")
	}
	// A snapshot of both, as the schedule takes them: the backup sends the newest.
	if code, out := l.b.runAction("/rest/system/snapshot/action/add", obj{"dataset": "container:c1,container:c2", "name": "bk-a"}); code != 200 {
		t.Fatalf("snapshot: %d %v", code, out)
	}
	act := func(name string, args obj) (int, obj) {
		return l.b.runAction("/rest/system/backup/action/"+name, args)
	}
	x = l.b.Begin()
	x.Set("/system/backup", "", obj{"passphrase": bakPass, "backup-datasets": []string{m1}})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("backup settings: %s %s", r.Status, r.raw)
	}
	// The size is shown before any backup is made.
	st := l.b.Status("/system/backup", "")
	sizes := fmt.Sprint(st["dataset-sizes"])
	if !strings.Contains(sizes, "c1/data") || !strings.Contains(sizes, "bk-a") || strings.Contains(sizes, "c2/") {
		t.Fatalf("dataset-sizes before a backup: %v", st["dataset-sizes"])
	}
	est, _ := exec.Command("zfs", "send", "-nP", ds1+"@bk-a").CombinedOutput()
	var want string
	for _, ln := range strings.Split(string(est), "\n") {
		if strings.HasPrefix(ln, "size\t") {
			want = strings.TrimPrefix(ln, "size\t")
		}
	}
	if want == "" || !strings.Contains(sizes, want+" bytes") {
		t.Errorf("status says %v, zfs says the stream is %q bytes", sizes, want)
	}
	if code, out := act("create", obj{"include-secrets": false}); code != 200 || num(out["datasets"]) != 1 {
		t.Fatalf("create: %d %v", code, out)
	} else {
		t.Logf("create answered %v", out)
	}
	files := l.b.Status("/system/backup", "")["backups"]
	name := strings.Fields(fmt.Sprint(files))[0]
	name = strings.TrimPrefix(name, "[")
	code, dl := act("download", obj{"file": name})
	if code != 200 {
		t.Fatalf("download: %d %v", code, dl)
	}
	data := l.b.FileOf(dl)
	var err error
	// What is inside, read with the product's own reader: the chosen volume and not the other.
	hdr, err := backup.ReadHeader(data)
	if err != nil || hdr.Datasets != 1 || hdr.Version != backup.StreamVersion {
		t.Fatalf("header %+v %v", hdr, err)
	}
	_, p, err := backup.Open(data, bakPass)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Datasets) != 1 || p.Datasets[0].Mount != m1 || p.Datasets[0].ContainerName != "c1" || !strings.HasSuffix(p.Datasets[0].Snapshot, "@bk-a") {
		t.Fatalf("the backup holds %+v", p.Datasets)
	}
	// The stream is a real zfs stream of the volume as it was: received by zfs itself into a scratch
	// dataset, it reads the file back.
	scratch := ctPool + "/bkscratch"
	cmd := exec.Command("zfs", "receive", "-u", "-o", "mountpoint=/tmp/bkscratch", scratch)
	cmd.Stdin = strings.NewReader(string(p.Datasets[0].Stream))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("zfs receive of the backup's stream: %v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("zfs", "destroy", "-r", scratch).Run() })
	if out, err := exec.Command("sh", "-c", "mkdir -p /tmp/bkscratch && zfs mount "+scratch+" && cat /tmp/bkscratch/f && umount /tmp/bkscratch").CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "original-c1" {
		t.Fatalf("the backup's stream holds %q (%v)", out, err)
	}

	// The data moves on; then a restore.
	for _, n := range []string{"c1", "c2"} {
		sh(n, "echo changed-"+n+" > /data/f; echo only-later > /data/later; rm -rf /data/d; sync")
	}
	pid := fmt.Sprint(l.cstatus(ids["c1"])["pid"])
	pid2 := fmt.Sprint(l.cstatus(ids["c2"])["pid"])
	if code, out := act("restore-datasets", obj{"file": name, "passphrase": "not the passphrase"}); code == 200 {
		t.Fatalf("a wrong passphrase restored volumes: %v", out)
	}
	if got := sh("c1", "cat /data/f"); got != "changed-c1" {
		t.Fatalf("a refused restore changed the volume: %q", got)
	}
	code, out := act("restore-datasets", obj{"file": name, "passphrase": bakPass})
	if code != 200 {
		t.Fatalf("restore-datasets: %d %v\n%s", code, out, l.b.Log())
	}
	t.Logf("restore-datasets answered %v", out)
	l.waitState(ids["c1"], "running", 120*time.Second)
	if now := fmt.Sprint(l.cstatus(ids["c1"])["pid"]); now == pid {
		t.Errorf("the container was not stopped for the restore: pid %s before and after", pid)
	}
	if got := sh("c1", "cat /data/f /data/d/g; ls /data | tr '\\n' ' '"); got != "original-c1\ndeep\nd f" {
		t.Errorf("restored volume reads %q, want the backup's data (original-c1, deep, only d and f)", got)
	}
	if got := sh("c2", "cat /data/f; ls /data | tr '\\n' ' '"); got != "changed-c2\nf later" {
		t.Errorf("control: the volume not in the backup reads %q", got)
	}
	if now := fmt.Sprint(l.cstatus(ids["c2"])["pid"]); now != pid2 {
		t.Errorf("control: the container with no volume in the backup was restarted (%s, %s)", pid2, now)
	}
	if got := zfsGet("refquota", ds1); got != quota {
		t.Errorf("the volume's quota is %s after the restore, was %s", got, quota)
	}
	if got := zfsGet("mountpoint", ds1); got != mountpoint {
		t.Errorf("the volume's mount point is %s after the restore, was %s", got, mountpoint)
	}
	left, _ := exec.Command("zfs", "list", "-H", "-o", "name", "-r", ctPool+"/ct/"+ids["c1"]).CombinedOutput()
	if strings.Contains(string(left), "restore-") || strings.Contains(string(left), "replaced-") {
		t.Errorf("datasets left over from the restore:\n%s", left)
	}

	// A container stopped by hand is restored and left stopped.
	sh("c1", "echo changed-again > /data/f; sync")
	l.b.runAction("/rest/container/"+ids["c1"]+"/action/stop", obj{})
	poll(30*time.Second, func() bool { return fmt.Sprint(l.cstatus(ids["c1"])["state"]) == "held" })
	if code, out := act("restore-datasets", obj{"file": name, "passphrase": bakPass}); code != 200 {
		t.Fatalf("restore of a stopped container's volume: %d %v", code, out)
	}
	time.Sleep(3 * time.Second)
	if s := fmt.Sprint(l.cstatus(ids["c1"])["state"]); s == "running" {
		t.Errorf("a container stopped by hand was started by the restore")
	}
	// A volume with no snapshot at all cannot go in, and the backup is refused: the control is the
	// create above, which worked with one.
	x = l.b.Begin()
	x.Set("/system/backup", "", obj{"backup-datasets": []string{m1, m2}})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("both: %s %s", r.Status, r.raw)
	}
	exec.Command("zfs", "destroy", ctPool+"/ct/"+ids["c2"]+"/vol/"+m2+"@bk-a").Run()
	if code, out := act("create", obj{}); code == 200 || !strings.Contains(fmt.Sprint(out), "no snapshot") {
		t.Errorf("a backup naming a volume with no snapshot: %d %v", code, out)
	}
}

func init() {
	coveredBy(map[string]string{"/system/backup backup-datasets": "a volume chosen and one not, the file opened with the product's reader, the data changed and read back as it was after restore-datasets, in TestContainerBackupDatasets"})
}
