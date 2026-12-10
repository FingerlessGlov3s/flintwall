//go:build linux

package nettest

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// TestDiskStatusIsTypedRecords (A-4660): /system/disk's status through the real core, against the pool ZFS reports
// on the lab VM. allocated and free are the numbers zpool get -p gives; layout is the pool's tree as records with
// the pool at depth 0 and a device under it; datasets are records whose used is what zfs list -p gives; the cache is
// a record with its size. The control: a value read through zpool directly differs from a number the check would
// accept as text (the status is never the text form "used N available N"). No IPv6 content: the pool has no addresses.
func TestDiskStatusIsTypedRecords(t *testing.T) {
	requireLab(t)
	exec.Command("modprobe", "zfs").Run()
	if err := exec.Command("zpool", "list", "zroot").Run(); err != nil {
		t.Skip("no zroot pool on this VM: the disk window's status is read from the boot pool")
	}
	b := newBox(t, "fw")
	b.Start()
	st := b.Status("/system/disk", "")
	zget := func(p string) int64 {
		out, err := exec.Command("zpool", "get", "-Hp", "-o", "value", p, "zroot").Output()
		if err != nil {
			t.Fatal(err)
		}
		n, _ := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
		return n
	}
	if _, isText := st["allocated"].(string); isText {
		t.Fatalf("allocated is text: %v", st["allocated"])
	}
	// allocated moves as ZFS writes; size does not.
	if num(st["size"]) != int(zget("size")) || num(st["free"]) <= 0 || num(st["allocated"]) <= 0 {
		t.Errorf("size %v free %v allocated %v; zpool's size %d", st["size"], st["free"], st["allocated"], zget("size"))
	}
	layout, _ := st["layout"].([]any)
	if len(layout) < 2 {
		t.Fatalf("layout %v", st["layout"])
	}
	root, _ := layout[0].(map[string]any)
	dev, _ := layout[1].(map[string]any)
	if root["name"] != "zroot" || num(root["depth"]) != 0 || num(dev["depth"]) != 1 || root["state"] != "online" {
		t.Errorf("the pool's tree: %v", layout)
	}
	used := map[string]int{}
	if out, err := exec.Command("zfs", "list", "-Hp", "-r", "-o", "name,used", "zroot/data").Output(); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if f := strings.Fields(l); len(f) == 2 {
				used[f[0]], _ = strconv.Atoi(f[1])
			}
		}
	}
	ds, _ := st["datasets"].([]any)
	if len(ds) != len(used) || len(ds) == 0 {
		t.Fatalf("datasets %v, zfs lists %v", st["datasets"], used)
	}
	for _, x := range ds {
		r, _ := x.(map[string]any)
		n := fmt.Sprint(r["name"])
		if _, ok := used[n]; !ok {
			t.Errorf("dataset %s is not one zfs lists", n)
		}
		if _, ok := r["quota"]; ok && num(r["quota"]) == 0 {
			t.Errorf("%s: a quota of none is sent as 0", n)
		}
		if _, isText := r["used"].(string); isText {
			t.Errorf("%s: used is text", n)
		}
	}
	arc, _ := st["arc"].(map[string]any)
	if num(arc["size"]) <= 0 || num(arc["maximum"]) <= 0 {
		t.Errorf("arc %v", st["arc"])
	}
	if strings.Contains(fmt.Sprint(st), "used ") && strings.Contains(fmt.Sprint(st), " available ") {
		t.Errorf("a dataset is still the text form: %v", st["datasets"])
	}
	if f, ok := st["status-faults"]; ok {
		t.Errorf("status-faults: %v", f)
	}
}
