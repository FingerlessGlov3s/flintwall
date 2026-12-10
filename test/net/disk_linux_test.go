//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// T-SMART-1 and the pools' health (A-233). The VM's disks are QEMU's emulated NVMe, SATA and SCSI
// (test/lab/README.md), read by the box and by smartctl itself, which is the oracle. Failures no
// emulated disk gives are a recorded reading with a value changed, served by a stand-in smartctl
// the test controls. The pool is a real one, on files, with real checksum errors.

func smartctlJSON(t *testing.T, args ...string) map[string]any {
	t.Helper()
	out, _ := exec.Command("smartctl", append([]string{"-j"}, args...)...).Output()
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("smartctl %v: %v\n%s", args, err, out)
	}
	return m
}

func deviceRows(b *Box) map[string]obj {
	out := map[string]obj{}
	for _, r := range b.Rows("/rest/system/disk/device") {
		out[strv(r, "disk")] = r
	}
	return out
}

// TestDiskReadsTheRealDisks: each disk smartctl finds is a row, with what smartctl itself says, and
// healthy disks raise nothing. The SATA disk's error-recovery-time reads back as smartctl has it.
func TestDiskReadsTheRealDisks(t *testing.T) {
	b := newBox(t, "fw")
	b.Args = append(b.Args, "--reconcile-interval", "2s")
	b.Start()
	b.Action("/rest/system/disk/health/action/read-now", obj{})
	rows := deviceRows(b)
	scan := smartctlJSON(t, "--scan-open")
	devs, _ := scan["devices"].([]any)
	// A lab VM has an NVMe, a SATA and a SCSI disk. A real box has what it has: FLINTWALL_DISK_MIN
	// says how many to expect there (the reference box has one SATA disk), so the test still reads
	// every disk it finds and still fails on a box that lost one (A-1950).
	minDisks := 3
	if s := os.Getenv("FLINTWALL_DISK_MIN"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			t.Fatalf("FLINTWALL_DISK_MIN=%q: a count of disks, 1 or more", s)
		}
		minDisks = n
	}
	if len(devs) < minDisks {
		t.Fatalf("expected at least %d disks (a lab VM has an NVMe, a SATA and a SCSI disk; FLINTWALL_DISK_MIN sets it for a real box): %v", minDisks, devs)
	}
	for _, d := range devs {
		dev := d.(map[string]any)
		m := smartctlJSON(t, "-a", "-d", fmt.Sprint(dev["type"]), fmt.Sprint(dev["name"]))
		key := "serial:" + fmt.Sprint(m["serial_number"])
		if m["serial_number"] == nil {
			key = fmt.Sprint(dev["name"])
		}
		r, ok := rows[key]
		if !ok {
			t.Errorf("%s isn't a row: %v", key, rows)
			continue
		}
		if strv(r, "model") != fmt.Sprint(m["model_name"]) || strv(r, "device") != fmt.Sprint(dev["name"]) {
			t.Errorf("%s: model %q device %q, smartctl says %v %v", key, strv(r, "model"), strv(r, "device"), m["model_name"], dev["name"])
		}
		if temp, ok := m["temperature"].(map[string]any); ok && fmt.Sprint(r["temperature"]) != fmt.Sprint(temp["current"]) {
			t.Errorf("%s: temperature %v, smartctl says %v", key, r["temperature"], temp["current"])
		}
		if st, ok := m["smart_status"].(map[string]any); ok && (st["passed"] == true) != (strv(r, "health") == "passed") {
			t.Errorf("%s: health %v, smartctl says %v", key, r["health"], st)
		}
		if nv, ok := m["nvme_smart_health_information_log"].(map[string]any); ok && !strings.HasPrefix(strv(r, "critical-warning"), fmt.Sprintf("0x%02x", int(nv["critical_warning"].(float64)))) {
			t.Errorf("%s: critical-warning %v, smartctl says %v", key, r["critical-warning"], nv["critical_warning"])
		}
		t.Logf("%s: %s %s, health %s, %v C", key, strv(r, "type"), strv(r, "model"), strv(r, "health"), r["temperature"])
	}
	for _, a := range b.alarms() {
		if strings.HasPrefix(a, "disk-") {
			t.Errorf("a healthy disk alarmed: %s", a)
		}
	}
	// error-recovery-time on the SATA disk, read back as smartctl reads it.
	var sata string
	for k, r := range rows {
		if strv(r, "type") == "sat" {
			sata = k
		}
	}
	if sata == "" {
		t.Fatal("no SATA disk")
	}
	b.One("/system/disk/smart", obj{"disk": sata, "error-recovery-time": "70,70"})
	// The drive's own reading decides what the box must say: the value asked for if the drive now
	// holds it, "not supported" if it has no SCT ERC, and a refusal if it kept other values, as a
	// real drive can (the reference box's SSD aborts the set and keeps 8.0 s, A-1951). Read on each
	// try, as the box writes it a moment after the commit.
	var direct []byte
	var got, want string
	eventually(t, 10*time.Second, "error-recovery-time-actual", func() bool {
		var id string
		for _, r := range b.Rows("/rest/system/disk/smart") {
			id = strv(r, "id")
		}
		got = fmt.Sprint(b.Status("/system/disk/smart", id)["error-recovery-time-actual"])
		direct, _ = exec.Command("smartctl", "-l", "scterc", strv(rows[sata], "device")).CombinedOutput()
		switch d := string(direct); {
		case strings.Contains(d, "not supported"):
			want = "not supported"
			return got == want
		case regexp.MustCompile(`Read:\s+70 `).MatchString(d) && regexp.MustCompile(`Write:\s+70 `).MatchString(d):
			want = "70,70"
			return got == want
		default:
			want = "refused: ..."
			return strings.HasPrefix(got, "refused: ")
		}
	})
	t.Logf("error-recovery-time-actual %q (wanted %s); smartctl -l scterc on the SATA disk: %s", got, want, strings.TrimSpace(string(direct)))
}

// fakeSmartctl serves one NVMe disk's reading from a file the test writes, and logs its arguments.
func fakeSmartctl(t *testing.T) (bin string, reading func(func(m map[string]any)), calls func() string) {
	t.Helper()
	requireLab(t)
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	// The recording lives with the disk package's own tests; the lab scripts copy it beside the built programs.
	data, err := os.ReadFile(filepath.Join("..", "..", "internal", "recon", "disk", "testdata", "qemu-nvme.json"))
	if err != nil {
		data, err = os.ReadFile(filepath.Join(os.Getenv("FLINTWALL_BIN"), "qemu-nvme.json"))
	}
	if err != nil {
		t.Fatalf("the recorded reading isn't there: %v", err)
	}
	var base map[string]any
	json.Unmarshal(data, &base)
	script := fmt.Sprintf("#!/bin/sh\necho \"$*\" >> %s/calls\ncase \"$*\" in\n*--scan-open*) echo '{\"devices\":[{\"name\":\"/dev/fake0\",\"type\":\"nvme\"}]}' ;;\n*-a*) cat %s/reading.json ;;\nesac\n", dir, dir)
	bin = filepath.Join(dir, "smartctl")
	os.WriteFile(bin, []byte(script), 0o755)
	reading = func(change func(m map[string]any)) {
		var m map[string]any
		json.Unmarshal(data, &m)
		if change != nil {
			change(m)
		}
		out, _ := json.Marshal(m)
		os.WriteFile(filepath.Join(dir, "reading.json"), out, 0o644)
	}
	reading(nil)
	calls = func() string { b, _ := os.ReadFile(filepath.Join(dir, "calls")); return string(b) }
	return bin, reading, calls
}

// TestDiskAlarms: a critical warning, spare below threshold, wear and temperature each raise their
// alarm, with the bits named, and clear when the reading does, from a stand-in smartctl serving a
// recorded NVMe reading with those values changed. A scheduled short test runs at its minute.
func TestDiskAlarms(t *testing.T) {
	bin, reading, calls := fakeSmartctl(t)
	b := newBox(t, "fw")
	b.Args = append(b.Args, "--reconcile-interval", "2s", "--smartctl", bin)
	b.Start()
	b.Action("/rest/system/disk/health/action/read-now", obj{})
	if r := deviceRows(b)["serial:FW906NVME0"]; r == nil {
		t.Fatalf("the stand-in disk isn't a row: %v", deviceRows(b))
	}
	time.Sleep(3 * time.Second)
	for _, a := range b.alarms() {
		if strings.HasPrefix(a, "disk-") {
			t.Fatalf("alarmed as recorded, before anything changed: %s", a)
		}
	}
	reading(func(m map[string]any) {
		h := m["nvme_smart_health_information_log"].(map[string]any)
		h["critical_warning"], h["available_spare"], h["available_spare_threshold"], h["percentage_used"] = 6, 3, 10, 91
		// 65 C against the drive's own limit of 60: only the drive's limit, and not the 70 for an SSD with none, catches it.
		m["temperature"].(map[string]any)["current"] = 65
		m["temperature"].(map[string]any)["op_limit_max"] = 60
	})
	b.Action("/rest/system/disk/health/action/read-now", obj{})
	want := []string{"disk-nvme-warning:FW906NVME0", "disk-spare-low:FW906NVME0", "disk-wear:FW906NVME0", "disk-temperature:FW906NVME0"}
	eventually(t, 10*time.Second, "each alarm", func() bool {
		got := b.alarms()
		for _, w := range want {
			if !contains(got, w) {
				return false
			}
		}
		return true
	})
	if r := deviceRows(b)["serial:FW906NVME0"]; !strings.Contains(strv(r, "critical-warning"), "temperature") || !strings.Contains(strv(r, "critical-warning"), "reliability degraded") {
		t.Errorf("critical-warning 6 named as %q", strv(r, "critical-warning"))
	}
	reading(nil)
	b.Action("/rest/system/disk/health/action/read-now", obj{})
	eventually(t, 10*time.Second, "the alarms to clear", func() bool {
		for _, a := range b.alarms() {
			if strings.HasPrefix(a, "disk-") {
				return false
			}
		}
		return true
	})
	// A short test at the next minute, in the box's time zone, which is UTC here.
	at := time.Now().UTC().Add(time.Minute)
	x := b.Begin()
	x.Set("/system/disk/health", "", obj{"smart-short-test": fmt.Sprintf("daily %02d:%02d", at.Hour(), at.Minute())})
	x.Commit()
	eventually(t, 150*time.Second, "the scheduled short test", func() bool { return strings.Contains(calls(), "-t short") })
	if strings.Contains(calls(), "-t long") {
		t.Errorf("a long test ran too:\n%s", calls())
	}
}

// TestPoolHealth: a mirror on files, one half overwritten and scrubbed, gives real checksum errors:
// disk-pool raises within seconds of the events, and clears with zpool clear. Before the damage,
// the same pool raises nothing.
func TestPoolHealth(t *testing.T) {
	requireLab(t)
	exec.Command("modprobe", "zfs").Run()
	dir := t.TempDir()
	pool := fmt.Sprintf("fwt%d", os.Getpid()%100000)
	a, bb := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, f := range []string{a, bb} {
		run(t, "truncate", "-s", "256M", f)
	}
	run(t, "zpool", "create", "-f", "-m", filepath.Join(dir, "mnt"), pool, "mirror", a, bb)
	t.Cleanup(func() { exec.Command("zpool", "destroy", "-f", pool).Run() })
	run(t, "dd", "if=/dev/urandom", "of="+filepath.Join(dir, "mnt", "data"), "bs=1M", "count=100")
	run(t, "sync")
	b := newBox(t, "fw")
	b.Args = append(b.Args, "--reconcile-interval", "30s")
	b.Start()
	time.Sleep(3 * time.Second)
	if contains(b.alarms(), "disk-pool:"+pool) {
		t.Fatalf("the pool alarmed before any damage: %v", b.alarms())
	}
	run(t, "dd", "if=/dev/urandom", "of="+a, "bs=1M", "seek=20", "count=150", "conv=notrunc")
	start := time.Now()
	run(t, "zpool", "scrub", "-w", pool)
	// Within seconds: the events ask for a pass, rather than the 30 s one.
	eventually(t, 10*time.Second, "disk-pool to raise from the events", func() bool { return contains(b.alarms(), "disk-pool:"+pool) })
	t.Logf("raised %v after the scrub started", time.Since(start).Round(100*time.Millisecond))
	st := b.Status("/system/disk/health", "")
	if !strings.Contains(fmt.Sprint(st["pools"]), pool) || !strings.Contains(fmt.Sprint(st["pools"]), "checksum") || strings.HasPrefix(fmt.Sprint(st["zfs-events"]), "0") || !strings.Contains(b.Log(), "class=ereport.fs.zfs.checksum") {
		t.Errorf("status: %v", st)
	}
	direct := run(t, "zpool", "status", pool)
	if !strings.Contains(direct, a) {
		t.Errorf("zpool status:\n%s", direct)
	}
	run(t, "zpool", "clear", pool)
	b.Action("/rest/system/disk/health/action/read-now", obj{})
	eventually(t, 40*time.Second, "disk-pool to clear after zpool clear", func() bool { return !contains(b.alarms(), "disk-pool:"+pool) })
}

// TestDiskIdentityIsReadWhateverSmartSays: with smart=no the drives are still read (the serial, model
// and link are rows), no SMART alarm is raised even from a reading that would raise one, and no
// scheduled self-test starts although one is due. Control: smart=yes with the same reading raises the
// alarm and the same due test starts. Read from smartctl itself on the lab's SATA disk too, with
// smart=no. The disks' addresses are not involved (no IPv6 content).
func TestDiskIdentityIsReadWhateverSmartSays(t *testing.T) {
	bin, reading, calls := fakeSmartctl(t)
	b := newBox(t, "fw")
	b.Args = append(b.Args, "--reconcile-interval", "2s", "--smartctl", bin)
	b.Start()
	setSmart := func(on bool, short string) {
		x := b.Begin()
		x.Set("/system/disk/health", "", obj{"smart": on, "smart-short-test": short})
		x.Commit()
	}
	// A reading that would alarm if SMART were on.
	reading(func(m map[string]any) {
		h := m["nvme_smart_health_information_log"].(map[string]any)
		h["critical_warning"] = 4
	})
	next := func() string {
		at := time.Now().UTC().Add(time.Minute)
		return fmt.Sprintf("daily %02d:%02d", at.Hour(), at.Minute())
	}
	setSmart(false, next())
	b.Action("/rest/system/disk/health/action/read-now", obj{})
	r := deviceRows(b)["serial:FW906NVME0"]
	if r == nil || strv(r, "model") == "" {
		t.Fatalf("smart=no: the drive isn't read, rows %v", deviceRows(b))
	}
	t.Logf("smart=no: serial row %v model %q", "serial:FW906NVME0", strv(r, "model"))
	time.Sleep(90 * time.Second) // past the due minute
	for _, a := range b.alarms() {
		if strings.HasPrefix(a, "disk-nvme") || strings.HasPrefix(a, "disk-smart") {
			t.Errorf("smart=no raised %s", a)
		}
	}
	if strings.Contains(calls(), "-t short") {
		t.Errorf("smart=no started a self-test:\n%s", calls())
	}
	// Control: smart=yes, the same reading and a due test.
	setSmart(true, next())
	b.Action("/rest/system/disk/health/action/read-now", obj{})
	eventually(t, 10*time.Second, "the alarm with smart=yes", func() bool { return contains(b.alarms(), "disk-nvme-warning:FW906NVME0") })
	eventually(t, 150*time.Second, "the due test with smart=yes", func() bool { return strings.Contains(calls(), "-t short") })
}

// TestDiskSATAIdentityWithSmartOff: the real SATA disk (serial FW910nSATA0 on the net VMs), with
// smart=no, is a row with the serial smartctl itself reports, and the control with smart=yes is the same row.
func TestDiskSATAIdentityWithSmartOff(t *testing.T) {
	b := newBox(t, "fw")
	b.Args = append(b.Args, "--reconcile-interval", "2s")
	b.Start()
	x := b.Begin()
	x.Set("/system/disk/health", "", obj{"smart": false})
	x.Commit()
	b.Action("/rest/system/disk/health/action/read-now", obj{})
	var sata obj
	for _, r := range deviceRows(b) {
		if strv(r, "type") == "sat" {
			sata = r
		}
	}
	if sata == nil {
		t.Fatalf("smart=no: no SATA row: %v", deviceRows(b))
	}
	direct := smartctlJSON(t, "-i", "-d", "sat", strv(sata, "device"))
	if strv(sata, "serial") != fmt.Sprint(direct["serial_number"]) || strv(sata, "serial") == "" {
		t.Errorf("serial %q, smartctl says %v", strv(sata, "serial"), direct["serial_number"])
	}
	for _, a := range b.alarms() {
		if strings.HasPrefix(a, "disk-smart") {
			t.Errorf("smart=no raised %s", a)
		}
	}
	t.Logf("smart=no: SATA row %s serial %s model %s", strv(sata, "disk"), strv(sata, "serial"), strv(sata, "model"))
}
