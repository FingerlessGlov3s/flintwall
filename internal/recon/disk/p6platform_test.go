package disk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// Platform disk fixes: the member's number as zpool
// writes it, an NVMe drive tied to its member, a reused name, the list of lost drives.

// realPool is testdata/zpool-status.json, the answer a real zpool gave with -j --json-int, made into the
// pool this package's actions name: the same text, with its guids as bare 20-digit integers, only the
// names, paths and the second member's state changed. A fixture rebuilt from a map would write the guids
// as quoted strings, which is the form the first test of this fix used and which zpool never prints.
func realPool(t *testing.T, bState string) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/zpool-status.json")
	if err != nil {
		t.Fatal(err)
	}
	js := string(raw)
	for _, r := range [][2]string{
		{"fwtry", "zroot"}, {"/tmp/zt/a", "/dev/sda2"}, {"/tmp/zt/b", "/dev/sdb2"}, {`"vdev_type":"file"`, `"vdev_type":"disk"`},
		{`"guid":7848260090953743814,"path":"/dev/sdb2","class":"normal","state":"ONLINE"`, `"guid":7848260090953743814,"path":"/dev/sdb2","class":"normal","state":"` + bState + `"`},
	} {
		if !strings.Contains(js, r[0]) {
			t.Fatalf("the fixture has no %q: it was changed", r[0])
		}
		js = strings.ReplaceAll(js, r[0], r[1])
	}
	return js
}

const (
	deadGuid  = "7848260090953743814"
	mirrGuid  = "17356800428071318213"
	deadBlank = "serial:SERX"
)

func TestTheMembersNumberIsReadWholeFromZpoolsOwnJSON(t *testing.T) {
	js := realPool(t, "UNAVAIL")
	// The control for the fixture itself: the guid is a bare integer in it, as zpool prints it.
	if !regexp.MustCompile(`"guid":7848260090953743814[,}]`).MatchString(js) {
		t.Fatal("the fixture does not hold the guid as a bare integer")
	}
	det, err := ParseDetail([]byte(js), "zroot")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, d := range det.Devices {
		got[d.Name] = d.Guid
	}
	for name, want := range map[string]string{"/dev/sdb2": deadGuid, "mirror-0": mirrGuid, "/dev/sda2": "16092965758237040464"} {
		if got[name] != want {
			t.Errorf("%s: guid %q, want %q", name, got[name], want)
		}
		if !guidName.MatchString(got[name]) {
			t.Errorf("%s: %q does not read as a member's number", name, got[name])
		}
	}
	// parsePools reads the same text (the pool list of the health alarms): the numbers around it still count.
	pools, err := parsePools([]byte(js))
	if err != nil || len(pools) != 1 || len(pools[0].Down) != 1 || !strings.Contains(pools[0].Down[0], "UNAVAIL") {
		t.Errorf("parsePools: %+v %v", pools, err)
	}
	// An error count, a plain number among the big ones, is still a number.
	if det.Devices[0].Checksum+det.Devices[1].Checksum+det.Devices[2].Checksum != 599 {
		t.Errorf("the checksum errors of the fixture (599) were read as %+v", det.Devices)
	}
}

// realFixture is goneFixture with zpool's own JSON in place of the hand-made one.
func realFixture(t *testing.T) (*PoolSub, *zfake) {
	z := &zfake{status: realPool(t, "UNAVAIL")}
	p, _ := newPool(t, z)
	p.o.FWPlatform = "/x/fw-platform"
	p.d.mu.Lock()
	p.d.readings = map[string]Reading{"SERA": {Serial: "SERA", Device: "/dev/sda", Model: "M"}}
	p.d.lost = map[string]lostDisk{"SERB": {r: Reading{Serial: "SERB", Device: "/dev/sdb", Model: "M"}, since: time.Unix(1772000000, 0)}}
	p.d.mu.Unlock()
	return p, z
}

// With the real JSON, a new disk that took the dead member's name is told from it, by the member's
// whole number. The control is the same call with no other drive on the name: the member by its name.
func TestReplaceByTheSerialOfADeadDriveWhoseNameIsReusedWithZpoolsRealJSON(t *testing.T) {
	ctx := context.Background()
	p, z := realFixture(t)
	p.d.readings["SERX"] = Reading{Serial: "SERX", Device: "/dev/sdb", Model: "M"}
	if _, err := p.Action(ctx, "", "replace", nil, "", map[string]any{"old": "serial:SERB", "new": deadBlank}); err != nil {
		t.Fatalf("replace by the dead drive's serial with a new disk on its name: %v", err)
	}
	if got := strings.Join(fwCall(z), " "); got != "disk-replace "+deadGuid+" "+deadBlank {
		t.Errorf("fw-platform was asked %q, want the member's whole number", got)
	}
	if !strings.Contains(strings.Join(fwCall(z), " "), "7848260090953743814") || strings.Contains(strings.Join(fwCall(z), " "), "e+") {
		t.Error("the number was written as a float")
	}
	// Detach goes the same way.
	p, z = realFixture(t)
	p.d.readings["SERX"] = Reading{Serial: "SERX", Device: "/dev/sdb", Model: "M"}
	if _, err := p.Action(ctx, "", "detach", nil, "", map[string]any{"disk": "serial:SERB"}); err != nil {
		t.Fatalf("detach: %v", err)
	}
	if got := strings.Join(fwCall(z), " "); got != "disk-detach "+deadGuid {
		t.Errorf("detach: %q", got)
	}
	// Control: no other drive on the name, so the member is named by its disk, as before.
	p, z = realFixture(t)
	if _, err := p.Action(ctx, "", "replace", nil, "", map[string]any{"old": "serial:SERB", "new": deadBlank}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fwCall(z), " "); got != "disk-replace /dev/sdb "+deadBlank {
		t.Errorf("control: %q", got)
	}
	// Control: a member that is online is refused whatever the number reads as.
	p, z = realFixture(t)
	z.status = realPool(t, "ONLINE")
	p.d.readings["SERX"] = Reading{Serial: "SERX", Device: "/dev/sdb", Model: "M"}
	if _, err := p.Action(ctx, "", "replace", nil, "", map[string]any{"old": "serial:SERB", "new": deadBlank}); err == nil || fwCall(z) != nil {
		t.Errorf("an online member was replaced by a serial that is gone: %v", err)
	}
}

// The dead member's line in the layout does not carry the serial of the new drive on its name. The
// control is the member that is online, and the same member once it is online on its own drive.
func TestTheLayoutTiesNoSerialToAMemberZpoolCannotOpen(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		state      string
		wantSerial bool
	}{{"UNAVAIL", false}, {"REMOVED", false}, {"ONLINE", true}, {"DEGRADED", true}, {"OFFLINE", true}} {
		z := &zfake{status: realPool(t, c.state)}
		p, _ := newPool(t, z)
		p.d.mu.Lock()
		p.d.readings = map[string]Reading{"SERA": {Serial: "SERA", Device: "/dev/sda"}, "SERX": {Serial: "SERX", Device: "/dev/sdb"}}
		p.d.mu.Unlock()
		st, err := p.Status(ctx, schema.EffRow{})
		if err != nil {
			t.Fatal(err)
		}
		var line string
		for _, l := range layoutLines(st) {
			if strings.HasPrefix(l, "/dev/sdb2 ") {
				line = l
			}
		}
		if line == "" {
			t.Fatalf("%s: no line for /dev/sdb2 in %v", c.state, st["layout"])
		}
		if has := strings.Contains(line, "serial SERX"); has != c.wantSerial {
			t.Errorf("%s: %q, serial shown %v, want %v", c.state, line, has, c.wantSerial)
		}
		// Control: the other member keeps its serial whatever the first one's state.
		var a string
		for _, l := range layoutLines(st) {
			if strings.HasPrefix(l, "/dev/sda2 ") {
				a = l
			}
		}
		if !strings.Contains(a, "serial SERA") {
			t.Errorf("%s: the member on sda lost its serial: %q", c.state, a)
		}
	}
}

// Smartctl names an NVMe drive by its controller, the pool names the namespace. The drive's
// namespaces are read from the kernel when it is read, and the pool member is tied to it through them. The
// control is a second controller whose name is a prefix of another's.
func TestAnNVMeDriveIsTiedToItsPoolMember(t *testing.T) {
	ctx := context.Background()
	sys := t.TempDir()
	mk := func(path string) {
		if err := os.MkdirAll(filepath.Join(sys, path), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mk("class/nvme/nvme0/nvme0n1")
	mk("class/nvme/nvme1/nvme1n1")
	mk("class/nvme/nvme10/nvme10n1")
	s := New(Options{Dir: t.TempDir(), SysDir: sys})
	if got := s.nvmeNamespaces("/dev/nvme1"); strings.Join(got, " ") != "/dev/nvme1n1" {
		t.Errorf("nvme1's namespaces: %v", got)
	}
	if got := s.nvmeNamespaces("/dev/nvme0"); strings.Join(got, " ") != "/dev/nvme0n1" {
		t.Errorf("nvme0's namespaces: %v", got)
	}
	if got := s.nvmeNamespaces("/dev/sda"); got != nil {
		t.Errorf("a SATA drive has namespaces: %v", got)
	}
	// The block device whose device link leads to the controller, as a multipath subsystem has it.
	mk("block/nvme3n1")
	mk("class/nvme/nvme3")
	if err := os.Symlink("../../class/nvme/nvme3", filepath.Join(sys, "block", "nvme3n1", "device")); err != nil {
		t.Skip("no symlinks here: " + err.Error())
	}
	if got := s.nvmeNamespaces("/dev/nvme3"); strings.Join(got, " ") != "/dev/nvme3n1" {
		t.Errorf("by the device link: %v", got)
	}

	// The pool: a mirror of an NVMe drive (namespace nvme0n1) and a SATA one.
	js := strings.NewReplacer("/dev/sda2", "/dev/nvme0n1p2", `"sda2"`, `"nvme0n1p2"`).Replace(poolJSON("DEGRADED", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`))
	js = strings.Replace(js, `"state":"OFFLINE"`, `"state":"UNAVAIL"`, 1)
	z := &zfake{status: js}
	p, _ := newPool(t, z)
	p.o.FWPlatform = "/x/fw-platform"
	p.d.mu.Lock()
	p.d.readings = map[string]Reading{
		"NVA":  {Serial: "NVA", Device: "/dev/nvme0", Namespaces: []string{"/dev/nvme0n1"}},
		"SERC": {Serial: "SERC", Device: "/dev/sdc"},
	}
	p.d.mu.Unlock()
	st, err := p.Status(ctx, schema.EffRow{})
	if err != nil {
		t.Fatal(err)
	}
	var line string
	for _, l := range layoutLines(st) {
		if strings.HasPrefix(l, "nvme0n1p2 ") {
			line = l
		}
	}
	if !strings.Contains(line, "serial NVA") {
		t.Errorf("the NVMe member's line has no serial: %q", line)
	}
	// offline by the serial reaches the namespace's partition.
	if _, err := p.Action(ctx, "", "offline", nil, "", map[string]any{"disk": "serial:NVA"}); err != nil {
		t.Fatalf("offline by an NVMe drive's serial: %v", err)
	}
	if !z.sawZpool("offline", "zroot", "/dev/nvme0n1p2") {
		t.Errorf("zpool was not asked to offline /dev/nvme0n1p2: %v", z.calls)
	}
	// Control: a serial no drive has is still refused.
	if _, err := p.Action(ctx, "", "offline", nil, "", map[string]any{"disk": "serial:NOBODY"}); err == nil {
		t.Error("control: a serial nobody has was taken")
	}

	// A dead NVMe member by its serial, once the drive is lost: the member on its namespace.
	p.d.mu.Lock()
	delete(p.d.readings, "NVA")
	p.d.lost = map[string]lostDisk{"NVA": {r: Reading{Serial: "NVA", Device: "/dev/nvme0", Namespaces: []string{"/dev/nvme0n1"}}, since: time.Unix(1772000000, 0)}}
	p.d.mu.Unlock()
	z.status = strings.Replace(js, `"path":"/dev/nvme0n1p2","state":"ONLINE"`, `"path":"/dev/nvme0n1p2","state":"UNAVAIL"`, 1)
	if !strings.Contains(z.status, `"path":"/dev/nvme0n1p2","state":"UNAVAIL"`) {
		t.Fatal("the pool fixture was not changed")
	}
	z.mu.Lock()
	z.calls = nil
	z.mu.Unlock()
	if _, err := p.Action(ctx, "", "detach", nil, "", map[string]any{"disk": "serial:NVA"}); err != nil {
		t.Fatalf("detach of a dead NVMe member by its serial: %v", err)
	}
	if got := strings.Join(fwCall(z), " "); got != "disk-detach /dev/nvme0n1" {
		t.Errorf("fw-platform was asked %q", got)
	}
}

func (z *zfake) sawZpool(args ...string) bool {
	z.mu.Lock()
	defer z.mu.Unlock()
	for _, c := range z.calls {
		if len(c) == len(args)+1 && c[0] == "zpool" && strings.Join(c[1:], " ") == strings.Join(args, " ") {
			return true
		}
	}
	return false
}

// A scripted smartctl in front of the zpool fake: the drives it finds, by device name and serial.
type smartFake struct {
	z      *zfake
	drives map[string]string // device -> serial
	asleep map[string]bool   // devices that answer as in standby: the identity is not read
}

func (f *smartFake) exec(ctx context.Context, name string, args ...string) ([]byte, error) {
	if !strings.HasSuffix(name, "smartctl") {
		return f.z.exec(ctx, name, args...)
	}
	if len(args) > 0 && args[0] == "--scan-open" {
		var devs []map[string]string
		for d := range f.drives {
			devs = append(devs, map[string]string{"name": d, "type": "sat"})
		}
		return json.Marshal(map[string]any{"devices": devs})
	}
	dev := args[len(args)-1]
	ser, ok := f.drives[dev]
	if !ok {
		return nil, fmt.Errorf("exit status 2")
	}
	if f.asleep[dev] {
		// smartctl -n standby on a sleeping drive: the device and the message, with no serial.
		return []byte(`{"smartctl":{"exit_status":2,"messages":[{"string":"Device is in STANDBY mode, exit(2)","severity":"information"}]},"device":{"name":"` + dev + `","type":"sat"}}`), fmt.Errorf("exit status 2")
	}
	raw, err := os.ReadFile("testdata/qemu-sat.json")
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	m["device"].(map[string]any)["name"] = dev
	m["serial_number"] = ser
	return json.Marshal(m)
}

// DISK-GONE-STALE-1: a lost drive that was put back is still on the list until the next reading, and its serial
// was refused as naming a member that is online. The serial that is only on the list is looked at afresh.
// The controls: a drive that is not there stays refused as missing and its member goes through, and nothing
// is read for a serial that was never lost.
func TestASerialOnTheLostListIsReadAgainBeforeItIsJudged(t *testing.T) {
	ctx := context.Background()
	mk := func(online bool, back bool) (*PoolSub, *zfake, *smartFake) {
		state := "UNAVAIL"
		if online {
			state = "ONLINE"
		}
		z := &zfake{status: realPool(t, state)}
		sf := &smartFake{z: z, drives: map[string]string{"/dev/sda": "SERA"}}
		if back {
			sf.drives["/dev/sdb"] = "SERB"
		}
		dir := t.TempDir()
		d := New(Options{Dir: dir, Zpool: "zpool", Smartctl: "/x/smartctl", Exec: sf.exec, Now: func() time.Time { return time.Unix(1772100000, 0) }})
		p := NewPool(d, PoolOptions{Zfs: "zfs"})
		p.o.FWPlatform = "/x/fw-platform"
		d.mu.Lock()
		d.readings = map[string]Reading{"SERA": {Serial: "SERA", Device: "/dev/sda"}}
		d.lost = map[string]lostDisk{"SERB": {r: Reading{Serial: "SERB", Device: "/dev/sdb"}, since: time.Unix(1772000000, 0)}}
		d.mu.Unlock()
		return p, z, sf
	}
	args := map[string]any{"old": "serial:SERB", "new": deadBlank}
	// B is back and its member is online: the serial names a disk that is there, and passes through to fw-platform.
	p, z, _ := mk(true, true)
	if _, err := p.Action(ctx, "", "replace", nil, "", args); err != nil {
		t.Fatalf("a drive that is back, named before the next reading: %v", err)
	}
	if got := strings.Join(fwCall(z), " "); got != "disk-replace serial:SERB "+deadBlank {
		t.Errorf("fw-platform was asked %q", got)
	}
	// Control: B is not back; its member is missing and goes through by its disk.
	p, z, _ = mk(false, false)
	if _, err := p.Action(ctx, "", "replace", nil, "", args); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fwCall(z), " "); got != "disk-replace /dev/sdb "+deadBlank {
		t.Errorf("control: %q", got)
	}
	// Control: B is not back and its member is online (the pool still has it): refused, nothing runs.
	p, z, _ = mk(true, false)
	if _, err := p.Action(ctx, "", "replace", nil, "", args); err == nil || !strings.Contains(err.Error(), "not missing") || fwCall(z) != nil {
		t.Errorf("control: a member that is online was replaced by a serial that is gone: %v", err)
	}
	// Control: a serial that was never lost reads nothing.
	p, z, _ = mk(false, false)
	p.Action(ctx, "", "detach", nil, "", map[string]any{"disk": "serial:NOBODY"})
	if z.ran("zpool", "status") > 1 { // CheckLastDisk's one look
		t.Errorf("a serial that was never lost cost %d zpool status reads", z.ran("zpool", "status"))
	}
}

// A drive whose member has been replaced or detached is dropped from the list of lost drives and
// from the file that keeps it, so the next dead member with no path is tied to its drive. The control is a
// lost drive that is another's: it stays.
func TestAReplacedDrivesRecordIsDropped(t *testing.T) {
	ctx := context.Background()
	for _, arg := range []string{"serial:SERB", "/dev/sdb", deadGuid} {
		p, z := realFixture(t)
		p.d.mu.Lock()
		p.d.lost["SERZ"] = lostDisk{r: Reading{Serial: "SERZ", Device: "/dev/sdz"}, since: time.Unix(1771000000, 0)}
		p.d.saveLost()
		p.d.mu.Unlock()
		if _, err := p.Action(ctx, "", "replace", nil, "", map[string]any{"old": arg, "new": deadBlank}); err != nil {
			t.Fatalf("%s: %v", arg, err)
		}
		if fwCall(z) == nil {
			t.Fatalf("%s: fw-platform did not run", arg)
		}
		p.d.mu.Lock()
		_, still := p.d.lost["SERB"]
		_, other := p.d.lost["SERZ"]
		p.d.mu.Unlock()
		if still {
			t.Errorf("%s: the replaced drive is still on the list of lost drives", arg)
		}
		if !other {
			t.Errorf("%s: another lost drive was dropped with it", arg)
		}
		data, _ := os.ReadFile(filepath.Join(p.d.o.Dir, lostFile))
		if strings.Contains(string(data), "SERB") || !strings.Contains(string(data), "SERZ") {
			t.Errorf("%s: the kept file reads %s", arg, data)
		}
	}
	// A refused action drops nothing.
	p, z := realFixture(t)
	z.status = realPool(t, "ONLINE")
	p.Action(ctx, "", "replace", nil, "", map[string]any{"old": "serial:SERB", "new": deadBlank})
	p.d.mu.Lock()
	_, still := p.d.lost["SERB"]
	p.d.mu.Unlock()
	if !still {
		t.Error("control: a refused replace dropped the lost drive")
	}
	// The rule it serves: with the first dead drive's record gone, a later member with no path is tied to its drive.
	p, z = realFixture(t)
	if _, err := p.Action(ctx, "", "replace", nil, "", map[string]any{"old": "serial:SERB", "new": deadBlank}); err != nil {
		t.Fatal(err)
	}
	z.status = strings.Replace(realPool(t, "UNAVAIL"), `"/dev/sdb2":{"name":"/dev/sdb2","vdev_type":"disk","guid":7848260090953743814,"path":"/dev/sdb2",`, `"7848260090953743814":{"name":"7848260090953743814","vdev_type":"disk","guid":7848260090953743814,`, 1)
	p.d.mu.Lock()
	p.d.lost["SERC"] = lostDisk{r: Reading{Serial: "SERC", Device: "/dev/sdc"}, since: time.Unix(1772001000, 0)}
	p.d.mu.Unlock()
	z.mu.Lock()
	z.calls = nil
	z.mu.Unlock()
	if _, err := p.Action(ctx, "", "replace", nil, "", map[string]any{"old": "serial:SERC", "new": deadBlank}); err != nil {
		t.Fatalf("the next dead member with no path, after one was replaced: %v", err)
	}
	if got := strings.Join(fwCall(z), " "); got != "disk-replace "+deadGuid+" "+deadBlank {
		t.Errorf("fw-platform was asked %q", got)
	}
}

// A-4055: a drive that is asleep is read with -n standby and answers with its device and no
// serial. Its earlier reading, stored by serial, was looked up by the device and missed, so the drive left
// the list for that pass and went on the lost list: gone from the device list, refused by serial, and its
// alarm said it was not there. Now the earlier reading is kept. Controls: a drive that is awake is read as
// before, a drive that is not in the scan goes to the lost list, and a sleeping drive never read before is
// not made up.
func TestASleepingDriveKeepsItsLastReading(t *testing.T) {
	ctx := context.Background()
	z := &zfake{status: realPool(t, "ONLINE")}
	sf := &smartFake{z: z, drives: map[string]string{"/dev/sda": "SERA", "/dev/sdb": "SERB"}, asleep: map[string]bool{}}
	d := New(Options{Dir: t.TempDir(), Zpool: "zpool", Smartctl: "/x/smartctl", Exec: sf.exec, Now: func() time.Time { return time.Unix(1772100000, 0) }})
	d.read(ctx)
	if len(d.readings) != 2 || len(d.lost) != 0 {
		t.Fatalf("the first reading: %d readings, %d lost", len(d.readings), len(d.lost))
	}
	sf.asleep["/dev/sdb"] = true
	d.read(ctx)
	if _, ok := d.readings["SERB"]; !ok || len(d.lost) != 0 {
		t.Errorf("a sleeping drive left the list: readings %v, lost %v", keys(d.readings), d.lost)
	}
	if _, ok := d.readings["SERA"]; !ok {
		t.Errorf("an awake drive was lost: %v", keys(d.readings))
	}
	// Control: a drive that is not in the scan at all is lost.
	delete(sf.drives, "/dev/sdb")
	d.read(ctx)
	if _, ok := d.lost["SERB"]; !ok {
		t.Errorf("control: a drive that left the scan is not on the lost list: %v", d.lost)
	}
	// Control: a sleeping drive nothing was read from before is not made up.
	sf2 := &smartFake{z: z, drives: map[string]string{"/dev/sdc": "SERC"}, asleep: map[string]bool{"/dev/sdc": true}}
	d2 := New(Options{Dir: t.TempDir(), Zpool: "zpool", Smartctl: "/x/smartctl", Exec: sf2.exec, Now: time.Now})
	d2.read(ctx)
	if len(d2.readings) != 0 {
		t.Errorf("control: a reading was made up for a drive never read: %v", keys(d2.readings))
	}
}

func keys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// A-4056: the follower of zfs events used to end for good, with nothing said, when one start of
// `zpool events` failed (and never started when the tool was not there). Now it logs, tries again after its
// wait, and says so in disk-events-down when it stays down. Controls: a follower that starts is not down, and
// the alarm waits a minute, so one failed start that the next mends says nothing.
func TestTheFollowerOfEventsStartsAgainAndSaysWhenItIsDown(t *testing.T) {
	old := followRetry
	followRetry = 5 * time.Millisecond
	defer func() { followRetry = old }()
	now := time.Unix(1772100000, 0)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	d := New(Options{Dir: t.TempDir(), Zpool: "zpool", Smartctl: "/x/smartctl", Now: clock})
	calls := make(chan struct{}, 100)
	fail := true
	d.startEvents = func(ctx context.Context) (io.Reader, func(), error) {
		calls <- struct{}{}
		mu.Lock()
		f := fail
		mu.Unlock()
		if f {
			return nil, nil, errors.New("fork failed")
		}
		return strings.NewReader(strings.Join([]string{"Nov 28 2026 10:00:00.000000000\tereport.fs.zfs.io", "\tpool = \"zroot\"", "", ""}, "\n")), func() {}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.follow(ctx, nil)
	for i := 0; i < 3; i++ { // it tries again, and again
		select {
		case <-calls:
		case <-time.After(5 * time.Second):
			t.Fatalf("the follower did not try again (%d starts)", i)
		}
	}
	if d.followDownWas() != "fork failed" {
		t.Errorf("not said to be down: %q", d.followDownWas())
	}
	if as := d.Alerts(ctx, Settings{}); hasKind(as, "disk-events-down") {
		t.Error("the alarm was raised at once, before it had stayed down")
	}
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()
	as := d.Alerts(ctx, Settings{})
	if !hasKind(as, "disk-events-down") {
		t.Fatalf("no alarm for a follower that stayed down: %+v", as)
	}
	d.mu.Lock()
	st := d.eventsStatusLocked()
	d.mu.Unlock()
	if !strings.Contains(st, "not followed") {
		t.Errorf("zfs-events does not say it: %v", st)
	}
	// Control: it starts, the alarm goes and the status is the count again.
	mu.Lock()
	fail = false
	mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for d.followDownWas() != "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if d.followDownWas() != "" {
		t.Fatal("it never started again")
	}
	if as := d.Alerts(ctx, Settings{}); hasKind(as, "disk-events-down") {
		t.Errorf("control: the alarm stayed after it started: %+v", as)
	}
	d.mu.Lock()
	st = d.eventsStatusLocked()
	d.mu.Unlock()
	if strings.Contains(st, "not followed") {
		t.Errorf("control: still said to be down: %v", st)
	}
}

func hasKind(as []recon.Alert, kind string) bool {
	for _, a := range as {
		if a.Kind == kind {
			return true
		}
	}
	return false
}

// byDevice finds the earlier reading of a drive by its device, and only when one reading has it.
func TestByDeviceNeedsOneReading(t *testing.T) {
	rs := map[string]Reading{"A": {Serial: "A", Device: "/dev/sda"}, "B": {Serial: "B", Device: "/dev/sdb"}}
	if r, ok := byDevice(rs, "/dev/sdb"); !ok || r.Serial != "B" {
		t.Errorf("control: %+v %v", r, ok)
	}
	if _, ok := byDevice(rs, "/dev/sdz"); ok {
		t.Error("a device with no reading was found")
	}
	if _, ok := byDevice(rs, ""); ok {
		t.Error("an empty device was found")
	}
	rs["B2"] = Reading{Serial: "B2", Device: "/dev/sdb"}
	if _, ok := byDevice(rs, "/dev/sdb"); ok {
		t.Error("two readings on one device were taken for one")
	}
}
