//go:build linux

package dataset

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/container/restoremark"
	"flintwall.org/flintwall/internal/testclock"
)

// The lab's check of the newest-snapshot rule on a real pool (FW_LAB_ZPOOL names it) and the real clock: a snapshot taken while the
// clock was a day ahead, then one taken after it was put back. Listed by creation the first is the newest; by
// createtxg the second is, and the backup's choice is the second.
func TestLabNewestSnapshotIsTheLastTaken(t *testing.T) {
	pool := os.Getenv("FW_LAB_ZPOOL")
	if pool == "" {
		t.Skip("a real pool: FW_LAB_ZPOOL")
	}
	zfs := func(args ...string) string {
		out, err := exec.Command("zfs", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("zfs %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	ds := pool + "/r8clock-" + strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	zfs("create", ds)
	t.Cleanup(func() { exec.Command("zfs", "destroy", "-r", ds).Run() })
	restore := testclock.StepSystemClock(t, 24*time.Hour)
	zfs("snapshot", ds+"@ahead")
	restore()
	time.Sleep(1100 * time.Millisecond)
	zfs("snapshot", ds+"@later")
	last := func(sortBy string) string {
		f := strings.Fields(zfs("list", "-Hp", "-t", "snapshot", "-d", "1", "-s", sortBy, "-o", "name", ds))
		return f[len(f)-1]
	}
	if got := last("creation"); !strings.HasSuffix(got, "@ahead") {
		t.Fatalf("control: sorted by the stamp the newest is %s, not the one stamped ahead: the lab did not make the fault", got)
	}
	h := &Host{Zfs: ExecZfs("zfs")}
	snap, _, _, err := h.latest(context.Background(), ds)
	if err != nil {
		t.Fatal(err)
	}
	if snap != ds+"@later" {
		t.Errorf("the backup's newest is %s, want the one last taken", snap)
	}
}

// The lab's check of the restore cleanup on a real pool: a restore's leftover that carries this process's mark is cleaned up
// under a context that has ended (the real zfs is started under it, so one that used the job's would not run),
// and one that cannot be destroyed (a clone of its snapshot is elsewhere) is said, with the mark taken off so
// that it is no longer held for a restore that is over. Control: the mark is live before.
func TestLabRestoreCleanupAfterItsContextEnded(t *testing.T) {
	pool := os.Getenv("FW_LAB_ZPOOL")
	if pool == "" {
		t.Skip("a real pool: FW_LAB_ZPOOL")
	}
	zfs := func(args ...string) string {
		out, err := exec.Command("zfs", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("zfs %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	exists := func(ds string) bool { return exec.Command("zfs", "list", "-H", "-o", "name", ds).Run() == nil }
	base := pool + "/r8ct-" + strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	zfs("create", base)
	t.Cleanup(func() { exec.Command("zfs", "destroy", "-R", base).Run() })
	mark := restoremark.Mine()
	if !restoremark.Live(mark) {
		t.Fatalf("control: this process's mark is not live: %q", mark)
	}
	h := &Host{Zfs: ExecZfs("zfs")}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	// Cleaned up under an ended context.
	a := base + "/restore-a"
	zfs("create", "-o", restoremark.Prop+"="+mark, a)
	if err := h.discard(ended, a, true); err != nil || exists(a) {
		t.Errorf("a leftover under an ended context: err %v, still there %v", err, exists(a))
	}
	// One that cannot be destroyed: a clone of its snapshot lives elsewhere.
	b := base + "/restore-b"
	zfs("create", "-o", restoremark.Prop+"="+mark, b)
	zfs("snapshot", b+"@s")
	zfs("clone", b+"@s", base+"/elsewhere")
	err := h.discard(ended, b, true)
	if err == nil || !strings.Contains(err.Error(), "restore-b") {
		t.Errorf("a leftover that cannot be destroyed is not said: %v", err)
	}
	if !exists(b) {
		t.Fatal("the dataset with a clone was destroyed: the lab did not make the fault")
	}
	if got := zfs("get", "-H", "-o", "value,source", restoremark.Prop, b); !strings.HasPrefix(got, "-") {
		t.Errorf("the restore mark is still on the leftover: %q", got)
	}
}
