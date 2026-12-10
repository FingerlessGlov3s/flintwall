//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// The container fixes, on the real core, manager, crun and ZFS. Each check reads the
// pool's own listing and the files inside the container. Run on a net VM:
//
//	sh test/lab/run-net-tests.sh -test.run 'TestContainerP6' -test.v  (NET_ONLY=1 FW_CT_REG=/root/reg FW_CT_CRUN=/root/ctlab/crun)
//
// Nothing here is traffic, so nothing here is per address family.

// p6TwoWithVolumes runs two containers, each with a volume that is not kept on removal and a file in it and in
// its root, and returns their ids and the volume rows'.
func p6TwoWithVolumes(t *testing.T, l *ctLab, extra func(x *Tx)) (ids map[string]string, vols map[string]string) {
	t.Helper()
	ids = l.up(map[string]obj{"t1": l.toolRow("t1", obj{"read-only-root": false}), "t2": l.toolRow("t2", obj{"read-only-root": false})}, extra)
	vols = map[string]string{}
	x := l.b.Begin()
	for _, n := range []string{"t1", "t2"} {
		vols[n] = x.Add("/container/mount", obj{"container": ids[n], "name": "data", "destination": "/data", "keep-on-remove": false})
	}
	x.commitAcked()
	for _, n := range []string{"t1", "t2"} {
		id := ids[n]
		eventually(t, 90*time.Second, n+" running with its volume", func() bool {
			_, err := l.exec(id, "/bin/sh", "-c", "test -d /data")
			return err == nil && fmt.Sprint(l.cstatus(id)["state"]) == "running"
		})
		if out, err := l.exec(id, "/bin/sh", "-c", "echo vol-"+n+" > /data/f && echo root-"+n+" > /rootfile && sync"); err != nil {
			t.Fatalf("writing in %s: %v %s", n, err, out)
		}
	}
	return ids, vols
}

// p6Datasets is the pool's own listing of the containers' datasets.
func p6Datasets() string {
	out, _ := try("zfs", "list", "-H", "-o", "name", "-r", ctPool+"/ct")
	return out
}

// p6Intact says every container still has its root clone and its volume.
func p6Intact(t *testing.T, ids, vols map[string]string, when string) {
	t.Helper()
	p := p6Datasets()
	for n, id := range ids {
		if !strings.Contains(p, id+"/root") || !strings.Contains(p, "/vol/"+vols[n]) {
			t.Errorf("%s: %s lost its root or its volume:\n%s", when, n, p)
		}
	}
}

// Stopping every container because the component is switched off, and holding them closed after a
// containers operation failed in a reconcile pass, keep each container's root clone and its volume. Before the
// fix both sent the manager the empty set, which it took for every row gone. The control is a removed row, whose
// datasets do go (TestContainerP5RemovedContainerLeavesNothing says the same of the kept volume).
func TestContainerP6SwitchingOffKeepsTheData(t *testing.T) {
	l := newCTLab(t)
	ids, vols := p6TwoWithVolumes(t, l, nil)
	x := l.b.Begin()
	x.Set("/container/settings", "", obj{"disabled": true})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("switching off: %s %s", r.Status, r.raw)
	}
	eventually(t, 120*time.Second, "the manager is gone", func() bool {
		out, _ := try("sh", "-c", "pidof flintwall-ctr")
		return strings.TrimSpace(out) == ""
	})
	p6Intact(t, ids, vols, "switched off")
	x = l.b.Begin()
	x.Set("/container/settings", "", obj{"disabled": false})
	x.commitAcked()
	for n, id := range ids {
		l.waitState(id, "running", 120*time.Second)
		if out, err := l.exec(id, "cat", "/data/f"); err != nil || strings.TrimSpace(out) != "vol-"+n {
			t.Errorf("%s's volume after switching on: %v %q", n, err, out)
		}
		if out, err := l.exec(id, "cat", "/rootfile"); err != nil || strings.TrimSpace(out) != "root-"+n {
			t.Errorf("%s's root after switching on: %v %q", n, err, out)
		}
	}
	// Control: a removed row's datasets do go.
	x = l.b.Begin()
	x.Del("/container/mount", vols["t2"])
	x.Del("/container", ids["t2"])
	x.commitAcked()
	eventually(t, 120*time.Second, "the removed container's datasets are gone", func() bool {
		return !strings.Contains(p6Datasets(), ids["t2"]+"/root")
	})
	if !strings.Contains(p6Datasets(), ids["t1"]+"/root") {
		t.Errorf("control: the other container lost its root:\n%s", p6Datasets())
	}
}

// The reported trigger: a reconcile pass whose containers operation fails with the manager up holds the
// component closed. A quota that cannot be put back (a child dataset reserves more than it) is the failing
// operation. The pool's listing after the held-closed alarm still has every root and volume.
func TestContainerP6HeldClosedKeepsTheData(t *testing.T) {
	l := newCTLab(t)
	ids, vols := p6TwoWithVolumes(t, l, nil)
	x := l.b.Begin()
	x.Set("/container/settings", "", obj{"total-quota": "1G"})
	x.commitAcked()
	eventually(t, 60*time.Second, "the quota is on the pool's dataset", func() bool {
		out, _ := try("zfs", "get", "-H", "-o", "value", "quota", ctPool)
		return strings.TrimSpace(out) == "1G"
	})
	t.Cleanup(func() { try("zfs", "set", "reservation=none", ctPool+"/image") })
	run(t, "zfs", "set", "quota=none", ctPool)
	run(t, "zfs", "set", "reservation=3G", ctPool+"/image")
	eventually(t, 180*time.Second, "the pass that cannot put the quota back holds the containers closed", func() bool {
		return len(alarmsOf(l.b, "held-closed:containers")) > 0
	})
	p6Intact(t, ids, vols, "held closed")
	for n, id := range ids {
		if st := fmt.Sprint(l.cstatus(id)["state"]); st == "running" {
			t.Errorf("%s still runs under a component held closed", n)
		}
	}
	// Whatever stopped it has gone: the next pass starts them again, with their data.
	run(t, "zfs", "set", "reservation=none", ctPool+"/image")
	eventually(t, 180*time.Second, "the alarm clears and both run again", func() bool {
		return len(alarmsOf(l.b, "held-closed:containers")) == 0 &&
			fmt.Sprint(l.cstatus(ids["t1"])["state"]) == "running" && fmt.Sprint(l.cstatus(ids["t2"])["state"]) == "running"
	})
	for n, id := range ids {
		if out, err := l.exec(id, "cat", "/data/f"); err != nil || strings.TrimSpace(out) != "vol-"+n {
			t.Errorf("%s's volume after the hold: %v %q", n, err, out)
		}
		if out, err := l.exec(id, "cat", "/rootfile"); err != nil || strings.TrimSpace(out) != "root-"+n {
			t.Errorf("%s's root after the hold: %v %q", n, err, out)
		}
	}
}

// A container removed under a commit with a confirm timer is stopped and keeps its data until the
// commit is confirmed; one that lapses brings it back with the file in its volume. Confirmed, the datasets go.
func TestContainerP6RemovalWaitsForTheConfirm(t *testing.T) {
	l := newCTLab(t)
	ids, vols := p6TwoWithVolumes(t, l, nil)
	remove := func(confirm string) *Report {
		x := l.b.Begin()
		x.Del("/container/mount", vols["t2"])
		x.Del("/container", ids["t2"])
		r := x.commitBody(nil, confirm)
		if r.Status == "needs-ack" {
			var ack []string
			for _, p := range r.Problems {
				ack = append(ack, p.Code)
			}
			r = x.commitBody(ack, confirm)
		}
		return r
	}
	if r := remove("20s"); r.Status != "applied" {
		t.Fatalf("removal under confirm: %s %s", r.Status, r.raw)
	}
	eventually(t, 60*time.Second, "the removed container has stopped", func() bool {
		return len(shimPIDs(ids["t2"])) == 0
	})
	time.Sleep(10 * time.Second) // well past the manager's own retry of a removal
	if !strings.Contains(p6Datasets(), ids["t2"]+"/root") || !strings.Contains(p6Datasets(), "/vol/"+vols["t2"]) {
		t.Fatalf("destroyed before the commit was confirmed:\n%s", p6Datasets())
	}
	// Let the confirm lapse: the row comes back, and with it its data.
	eventually(t, 120*time.Second, "the lapsed confirm brought the container back", func() bool {
		return len(l.b.Rows("/rest/container")) == 2 && fmt.Sprint(l.cstatus(ids["t2"])["state"]) == "running"
	})
	if out, err := l.exec(ids["t2"], "cat", "/data/f"); err != nil || strings.TrimSpace(out) != "vol-t2" {
		t.Errorf("the volume after a lapsed confirm: %v %q", err, out)
	}
	if out, err := l.exec(ids["t2"], "cat", "/rootfile"); err != nil || strings.TrimSpace(out) != "root-t2" {
		t.Errorf("the root after a lapsed confirm: %v %q", err, out)
	}
	// Control: the same removal, confirmed, destroys the datasets.
	if r := remove("10m"); r.Status != "applied" {
		t.Fatalf("second removal: %s %s", r.Status, r.raw)
	}
	time.Sleep(5 * time.Second)
	if !strings.Contains(p6Datasets(), ids["t2"]+"/root") {
		t.Errorf("destroyed while the confirm was pending:\n%s", p6Datasets())
	}
	if code, data := l.b.do("POST", "/rest/commit/confirm", "", obj{}); code != 200 {
		t.Fatalf("confirm: %d %s", code, data)
	}
	eventually(t, 120*time.Second, "the confirmed removal's datasets are gone", func() bool {
		p := p6Datasets()
		return !strings.Contains(p, ids["t2"]+"/root") && !strings.Contains(p, "/vol/"+vols["t2"])
	})
}
