package disk

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/platform"
)

// layoutLines writes the status's typed layout as the text lines it once was, so the tests that read a disk's
// serial and counts by its line read the records the same way.
func layoutLines(st map[string]any) []string {
	var out []string
	recs, _ := st["layout"].([]map[string]any)
	for _, r := range recs {
		l := fmt.Sprintf("%v %v read %v write %v checksum %v", r["name"], r["state"], r["read-errors"], r["write-errors"], r["checksum-errors"])
		if s, ok := r["serial"]; ok {
			l += fmt.Sprintf(" serial %v", s)
		}
		if tr, ok := r["trim"]; ok {
			l += fmt.Sprintf(", trim %v", tr)
		}
		if n, _ := r["slow-ios"].(int64); n > 0 {
			l += fmt.Sprintf(", %d slow I/Os", n)
		}
		out = append(out, l)
	}
	return out
}

// checkTyped holds every value of a status answer to its declared type, as the view's check does on the product
// path: after the normalising, a value that does not fit is a fault.
func checkTyped(t *testing.T, st map[string]any) {
	t.Helper()
	for _, f := range platform.Disk.Status {
		v, ok := st[f.Name]
		if !ok {
			continue
		}
		n, keep := schema.NormalizeStatusValue(f.Type, v)
		if !keep {
			continue
		}
		if err := schema.CheckStatusValue(f.Type, n); err != nil {
			t.Errorf("%s does not fit its declared type: %v (%v)", f.Name, err, v)
		}
	}
	for k := range st {
		found := false
		for _, f := range platform.Disk.Status {
			found = found || f.Name == k
		}
		if !found {
			t.Errorf("status has %s, which the schema does not declare", k)
		}
	}
}

// The pool's tree, its datasets, its cache and its scan are records with typed parts (A-4660): sizes are numbers of
// bytes, a quota of none is left out, the tree's depth comes from zpool's nesting, and a text field with nothing in
// it is left out rather than sent empty. The control: the old text forms' values are all there, as numbers.
func TestStatusIsTyped(t *testing.T) {
	z := &zfake{status: poolJSON("ONLINE", "SCRUB", "SCANNING", 0, 0, `"error_count":0,`),
		props: map[string]string{"size": "126701535232", "allocated": "261783552", "free": "126439751680", "fragmentation": "3%", "guid": "14341044533266616112", "ashift": "12"},
		used: "zroot/data\t52695040\t121977692160\t0\t1.31x\t0\nzroot/data/log\t258048\t6334818713\t6335076761\t4.85x\t344064\nzroot/data/odd\t-\t-\t-\t-\t-\n"}
	p, _ := newPool(t, z)
	arc := filepath.Join(t.TempDir(), "arcstats")
	os.WriteFile(arc, []byte("name type data\nhits 4 990\nmisses 4 10\nsize 4 157300008\nc 4 251197184\nc_max 4 443800576\n"), 0o644)
	p.o.ArcStats = arc
	p.d.readings["AAA"] = Reading{Serial: "AAA", Device: "/dev/sdb"}
	st, err := p.Status(context.Background(), schema.EffRow{})
	if err != nil {
		t.Fatal(err)
	}
	checkTyped(t, st)
	if st["allocated"] != int64(261783552) || st["free"] != int64(126439751680) || st["fragmentation"] != int64(3) || st["ashift"] != int64(12) {
		t.Errorf("sizes are not numbers: allocated %v free %v fragmentation %v ashift %v", st["allocated"], st["free"], st["fragmentation"], st["ashift"])
	}
	if st["guid"] != "14341044533266616112" {
		t.Errorf("the guid, too big for a client's number, must stay text: %v", st["guid"])
	}
	for _, k := range []string{"data-errors", "busy", "last-trim", "resilver-progress", "esp-checked"} {
		if v, ok := st[k]; ok {
			t.Errorf("%s is %q: a value with nothing in it is left out", k, v)
		}
	}
	ds := st["datasets"].([]map[string]any)
	if len(ds) != 3 || ds[0]["name"] != "zroot/data" || ds[0]["used"] != int64(52695040) || ds[0]["compression-ratio"] != 1.31 {
		t.Fatalf("datasets %v", ds)
	}
	if _, ok := ds[0]["quota"]; ok {
		t.Errorf("a quota of 0 is none and is left out: %v", ds[0])
	}
	if ds[1]["quota"] != int64(6335076761) || ds[1]["snapshot-space"] != int64(344064) {
		t.Errorf("control: the log dataset's quota and snapshots: %v", ds[1])
	}
	if len(ds[2]) != 1 {
		t.Errorf("a column zfs gives as - is left out: %v", ds[2])
	}
	a := st["arc"].(map[string]any)
	if a["size"] != int64(157300008) || a["target"] != int64(251197184) || a["maximum"] != int64(443800576) || a["hit-ratio"] != int64(99) {
		t.Errorf("arc %v", a)
	}
	lay := st["layout"].([]map[string]any)
	depth := map[string]any{}
	for _, r := range lay {
		depth[fmt.Sprint(r["name"])] = r["depth"]
	}
	if depth["zroot"] != 0 || depth["sdb2"] == 0 || depth["sdb2"] == nil {
		t.Errorf("the tree's depth: %v", depth)
	}
	sc, _ := st["scan"].(map[string]any)
	if sc["function"] != "scrub" || sc["state"] != "scanning" || sc["ended"] != nil {
		t.Errorf("a running scrub's scan: %v", sc)
	}
	if !strings.Contains(fmt.Sprint(layoutLines(st)), "sdb2 offline") {
		t.Errorf("layout lines %v", layoutLines(st))
	}
	// The control for the check itself: a size sent as text is refused.
	bad := map[string]any{"allocated": "261783552 bytes and more"}
	n, _ := schema.NormalizeStatusValue(schema.Gauge("bytes"), bad["allocated"])
	if schema.CheckStatusValue(schema.Gauge("bytes"), n) == nil {
		t.Error("the check takes text for a size, so it proves nothing")
	}
}

// A finished scrub's record has its end, its repairs and its errors, and no running percent past 100.
func TestScanRecord(t *testing.T) {
	r := ScanRecord(Scan{Function: "SCRUB", State: "FINISHED", Start: 1764000000, End: 1764003600, Repaired: 4096, Errors: 2, Examined: 300, Total: 200})
	if r["state"] != "finished" || r["ended"] != "2025-11-24T17:00:00Z" || r["repaired"] != int64(4096) || r["errors"] != int64(2) || r["percent"] != int64(100) {
		t.Errorf("%v", r)
	}
	if ScanRecord(Scan{Function: "NONE"}) != nil {
		t.Error("a pool with no scan has no record")
	}
}

// A finished scrub is 100 per cent whatever it examined of what it meant to read (the pool's own tool says "repaired
// 0B with 0 errors"), a running one is the share it has read (the control), and one cancelled keeps the share it reached.
func TestScanRecordFinishedIsWhole(t *testing.T) {
	for _, c := range []struct {
		state string
		want  int64
	}{{"FINISHED", 100}, {"SCANNING", 98}, {"CANCELED", 98}} {
		r := ScanRecord(Scan{Function: "SCRUB", State: c.state, Start: 1764000000, End: 1764000001, Examined: 212369408, Total: 214663168})
		if r["percent"] != c.want {
			t.Errorf("%s: percent %v, want %d", c.state, r["percent"], c.want)
		}
	}
}
