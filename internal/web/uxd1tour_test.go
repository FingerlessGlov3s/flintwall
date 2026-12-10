package web_test

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/platform"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// The part of the tour box (ui/e2e/uxd1.mjs, A-4660 to A-4670): the disk window's and the
// processor window's status as the real producers type it, with values the checks know, and an alias with enough
// entries to page through, of both families. The values are made up: a serial of the documentation's form, sizes of a
// small pool.

func uxd1TourObjects() []*schema.Object { return []*schema.Object{&platform.Disk} }

type uxd1StandIn struct{}

func (uxd1StandIn) Name() string                                      { return "uxd1-tour" }
func (uxd1StandIn) DependsOn() []string                               { return nil }
func (uxd1StandIn) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (uxd1StandIn) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (uxd1StandIn) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (uxd1StandIn) Check(context.Context, []recon.Op) error           { return nil }
func (uxd1StandIn) Apply(context.Context, []recon.Op) error           { return nil }
func (uxd1StandIn) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (uxd1StandIn) StatusPaths() []string                             { return []string{platform.DiskPath} }

func (uxd1StandIn) Status(context.Context, schema.EffRow) (map[string]any, error) {
	return uxd1Disk(), nil
}

// uxd1Disk is a mirror of two disks with a scrub running, three datasets (one with a quota and snapshots), the cache
// and the boot partitions, one of them out of step.
func uxd1Disk() map[string]any {
	return map[string]any{
		"state": "online", "size": int64(126701535232), "allocated": int64(261783552), "free": int64(126439751680), "fragmentation": int64(3),
		"guid": "14341044533266616112", "ashift": int64(12), "compatibility": "openzfs-2.3-linux",
		"layout": []map[string]any{
			{"name": "zroot", "type": "root", "depth": 0, "state": "online", "read-errors": 0, "write-errors": 0, "checksum-errors": 0, "slow-ios": 0},
			{"name": "mirror-0", "type": "mirror", "depth": 1, "state": "online", "read-errors": 0, "write-errors": 0, "checksum-errors": 0, "slow-ios": 0},
			{"name": "sda2", "type": "disk", "depth": 2, "state": "online", "read-errors": 0, "write-errors": 0, "checksum-errors": 0, "slow-ios": 0, "serial": "EX0001", "trim": "untrimmed"},
			{"name": "sdb2", "type": "disk", "depth": 2, "state": "online", "read-errors": 2, "write-errors": 0, "checksum-errors": 1, "slow-ios": 3, "serial": "EX0002", "trim": "complete", "trimmed": int64(1 << 30)},
		},
		"scan":       map[string]any{"function": "scrub", "state": "scanning", "started": "2026-12-01T03:00:00Z", "examined": int64(104857600), "total": int64(261783552), "percent": int64(40), "repaired": int64(0), "errors": int64(0)},
		"next-scrub": "2026-12-05T03:00:00Z", "next-trim": "2026-12-06T04:00:00Z", "scrub-progress": "40% (104857600 of 261783552 bytes)",
		"datasets": []map[string]any{
			{"name": "zroot/data", "used": int64(52695040), "available": int64(121977692160), "compression-ratio": 1.31, "snapshot-space": int64(0)},
			{"name": "zroot/data/log", "used": int64(258048), "available": int64(6334818713), "quota": int64(6335076761), "compression-ratio": 4.85, "snapshot-space": int64(344064)},
			{"name": "zroot/data/metrics", "used": int64(618496), "available": int64(536252416), "quota": int64(536870912), "compression-ratio": 4.14, "snapshot-space": int64(0)},
		},
		"arc": map[string]any{"size": int64(157300008), "target": int64(251197184), "maximum": int64(443800576), "hit-ratio": int64(99), "hits": int64(990), "misses": int64(10)},
		"esp": []map[string]any{
			{"disk": "/dev/sda", "present": true, "in-step": true, "boot-entry": true},
			{"disk": "/dev/sdb", "present": true, "in-step": false, "boot-entry": true, "detail": "EFI/ZBM/vmlinuz.EFI differs"},
		},
		"esp-checked": "2026-12-01T20:58:11Z",
	}
}

// uxd1Sys is a /sys with a processor of four cores for the tour box's platform subsystem, so /system/cpu's status
// is the real producer's, read and pushed by the real core, as a box with cpufreq answers it: intel_pstate,
// powersave, 400 MHz to 2.4 GHz, and clocks of 599976 kHz (no whole megahertz: the clock the real box showed in kHz),
// 599990, 1612122 and 1896245 kHz. The rest of /sys is empty, as it is on the PC the tour runs on.
func uxd1Sys(t testing.TB) string {
	t.Helper()
	sys := t.TempDir()
	cpu := filepath.Join(sys, "devices", "system", "cpu")
	put := func(path, v string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for n, khz := range []string{"599976", "599990", "1612122", "1896245"} {
		d := filepath.Join(cpu, fmt.Sprintf("cpu%d", n), "cpufreq")
		for f, v := range map[string]string{"scaling_driver": "intel_pstate", "scaling_available_governors": "performance powersave", "scaling_governor": "powersave",
			"cpuinfo_min_freq": "400000", "cpuinfo_max_freq": "2400000", "scaling_min_freq": "400000", "scaling_max_freq": "2400000", "scaling_cur_freq": khz,
			"energy_performance_available_preferences": "default performance balance_performance balance_power power", "energy_performance_preference": "balance_performance", "base_frequency": "2400000"} {
			put(filepath.Join(d, f), v)
		}
	}
	put(filepath.Join(cpu, "intel_pstate", "no_turbo"), "0")
	put(filepath.Join(cpu, "cpuidle", "current_driver"), "intel_idle")
	put(filepath.Join(cpu, "cpuidle", "current_governor"), "menu")
	return sys
}

// uxd1Entries is an alias's show-entries over 1,500 IPv4 and 1,000 IPv6 entries, paged and filtered as the core does:
// offset and limit, a filter that is an address keeps the entries that hold it, other text the entries whose text
// holds it, and total counts what the filter leaves.
func uxd1Entries(args map[string]any) map[string]any {
	var all []string
	for i := 0; i < 1500; i++ {
		all = append(all, fmt.Sprintf("198.51.%d.%d-198.51.%d.%d", 100+i/125, i%125*2, 100+i/125, i%125*2+1))
	}
	for i := 0; i < 1000; i++ {
		all = append(all, fmt.Sprintf("2001:db8:%x::/48", 0x100+i))
	}
	if f, _ := args["filter"].(string); f != "" {
		var keep []string
		a, err := netip.ParseAddr(f)
		for _, e := range all {
			if err == nil {
				if inEntry(e, a) {
					keep = append(keep, e)
				}
			} else if strings.Contains(e, strings.ToLower(f)) {
				keep = append(keep, e)
			}
		}
		all = keep
	}
	num := func(k string, d int) int {
		switch v := args[k].(type) {
		case float64:
			return int(v)
		case int:
			return v
		case int64:
			return int(v)
		case interface{ Int64() (int64, error) }:
			n, _ := v.Int64()
			return int(n)
		}
		return d
	}
	off, lim := num("offset", 0), num("limit", 1000)
	out := []any{}
	for i := off; i < len(all) && len(out) < lim; i++ {
		out = append(out, all[i])
	}
	return map[string]any{"total": len(all), "entries": out}
}

func inEntry(e string, a netip.Addr) bool {
	if p, err := netip.ParsePrefix(e); err == nil {
		return p.Contains(a)
	}
	lo, hi, ok := strings.Cut(e, "-")
	if !ok {
		return false
	}
	l, err1 := netip.ParseAddr(lo)
	h, err2 := netip.ParseAddr(hi)
	return err1 == nil && err2 == nil && l.Compare(a) <= 0 && a.Compare(h) <= 0
}

// The stand-in's values fit what the schema declares, as the core's check holds a real producer to: the tour's
// windows are checked against what a box can send. The control: a value of the wrong kind is refused.
func TestTourUXD1StandIn(t *testing.T) {
	cpuBox := testbox.NewWith(t, testbox.With{PlatformSys: uxd1Sys(t)})
	cpuBox.Restart()
	cpuSt, err := cpuBox.Engine.RowStatus(context.Background(), testbox.Admin("root"), system.CPUPath, "")
	if err != nil {
		t.Fatal(err)
	}
	cores, _ := cpuSt["cpu"].([]any)
	if len(cores) != 4 || fmt.Sprint(cores[0].(map[string]any)["frequency"]) != "599976000" || cpuSt["status-faults"] != nil {
		t.Errorf("the processor the tour shows, through the real producer and the core's check: %v", cpuSt)
	}
	for path, st := range map[string]map[string]any{platform.DiskPath: uxd1Disk(), system.CPUPath: cpuSt} {
		obj := &platform.Disk
		if path == system.CPUPath {
			obj = &system.CPU
		}
		for k, v := range st {
			var f *schema.StatusField
			for i := range obj.Status {
				if obj.Status[i].Name == k {
					f = &obj.Status[i]
				}
			}
			if f == nil {
				t.Errorf("%s %s is not declared", path, k)
				continue
			}
			n, _ := schema.NormalizeStatusValue(f.Type, v)
			if err := schema.CheckStatusValue(f.Type, n); err != nil {
				t.Errorf("%s %s: %v", path, k, err)
			}
		}
	}
	var size schema.Type
	for _, f := range platform.Disk.Status {
		if f.Name == "allocated" {
			size = f.Type
		}
	}
	if schema.CheckStatusValue(size, "about 250 MiB") == nil {
		t.Error("control: a size as text is taken")
	}
	// Paging: the pages are the whole list once, the filter by address finds one entry of each family.
	seen := 0
	for off := 0; ; off += 1000 {
		p := uxd1Entries(map[string]any{"offset": off, "limit": 1000})
		seen += len(p["entries"].([]any))
		if p["total"] != 2500 {
			t.Fatalf("total %v", p["total"])
		}
		if len(p["entries"].([]any)) < 1000 {
			break
		}
	}
	if seen != 2500 {
		t.Errorf("paged %d entries, want 2500", seen)
	}
	for _, f := range []string{"198.51.101.7", "2001:db8:1ff::1"} {
		if p := uxd1Entries(map[string]any{"filter": f}); p["total"] != 1 {
			t.Errorf("filter %s: %v", f, p)
		}
	}
	if p := uxd1Entries(map[string]any{"filter": "203.0.113.1"}); p["total"] != 0 {
		t.Errorf("control: an address in no entry: %v", p)
	}
}
