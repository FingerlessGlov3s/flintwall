package box

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/testenv"
	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/efi"
	"flintwall.org/flintwall/internal/update/fetch"
	"flintwall.org/flintwall/internal/update/index"
	"flintwall.org/flintwall/internal/update/payload"
	"flintwall.org/flintwall/internal/update/preflight"
	"flintwall.org/flintwall/internal/update/release"
	"flintwall.org/flintwall/internal/update/sign"
	"flintwall.org/flintwall/internal/update/trial"
	"flintwall.org/flintwall/internal/update/trust"
)

type fakeCore struct {
	rev       int
	down      bool
	noListing bool              // /firewall/listener fails, the rest answers
	listeners []map[string]any  // /firewall/listener's rows
	addons    map[string]string // /system/addon's rows and their state
	confirm   bool              // a commit waits for /confirm
}

func lrow(proto, addr string, port int, exposure string, zones ...string) map[string]any {
	ap := netip.AddrPortFrom(netip.MustParseAddr(addr), uint16(port))
	zs := []any{}
	for _, z := range zones {
		zs = append(zs, z)
	}
	return map[string]any{"name": proto + " " + ap.String(), "protocol": proto, "exposure": exposure, "exposed-to": zs}
}

func (c *fakeCore) Status(context.Context) (CoreStatus, error) {
	if c.down {
		return CoreStatus{}, errors.New("connection refused")
	}
	cs := CoreStatus{Running: c.rev, Head: c.rev}
	if c.confirm {
		cs.Confirm = map[string]any{"in": 60}
	}
	return cs, nil
}
func (c *fakeCore) Rows(_ context.Context, path string) ([]map[string]any, error) {
	if path == "/routing/check" {
		return []map[string]any{{"id": "r1", "name": "isp-gw"}}, nil
	}
	if path == "/system/addon" {
		var rows []map[string]any
		for n := range c.addons {
			rows = append(rows, map[string]any{"id": n, "name": n})
		}
		return rows, nil
	}
	if path == ListenerPath {
		if c.down || c.noListing {
			return nil, errors.New("connection refused")
		}
		return c.listeners, nil
	}
	return nil, nil
}
func (c *fakeCore) RowStatus(_ context.Context, path, row string) (map[string]any, error) {
	if path == "/system/addon" {
		return map[string]any{"state": c.addons[row]}, nil
	}
	return map[string]any{"state": "up"}, nil
}

type fakeSys struct {
	t                *testing.T
	esp              string
	reboots          int
	facts            preflight.Facts
	migrated         int
	failMig          bool
	onFacts          func() // runs as preflight reads the facts, after the file is checked
	beDir            string // MountBE gives this
	mounts, unmounts int
	released         int
	onRelease        func(verify bool)
}

func (s *fakeSys) ESPs() ([]ESPDev, error) {
	return []ESPDev{{Disk: "/dev/sda", Device: "/dev/sda1", Part: 1}}, nil
}
func (s *fakeSys) MountESP(string) (string, func() error, error) {
	return s.esp, func() error { return nil }, nil
}
func (s *fakeSys) Extract(r io.Reader, beDir, releaseDir string, limit int64) error {
	_ = os.RemoveAll(beDir)
	if err := os.MkdirAll(beDir, 0o755); err != nil {
		return err
	}
	_, err := payload.Extract(r, &payload.DirTarget{Root: beDir, ReleaseTo: releaseDir, Chown: testenv.Lchown}, limit)
	return err
}
func (s *fakeSys) Migrate(be, ds string) ([]preflight.DaemonCheck, error) {
	s.migrated++
	if s.failMig {
		return nil, errors.New("migration 3 to 4: /firewall/rule row 7: no automatic way")
	}
	return []preflight.DaemonCheck{{Name: "sshd", OK: true}}, nil
}
func (s *fakeSys) Facts(context.Context) (preflight.Facts, error) {
	if s.onFacts != nil {
		s.onFacts()
	}
	return s.facts, nil
}

// MountBE hands back the directory a test put the tree in.
func (s *fakeSys) MountBE(ds string) (string, func() error, error) {
	if s.beDir == "" {
		return "", nil, errors.New("no tree to mount")
	}
	s.mounts++
	return s.beDir, func() error { s.unmounts++; return nil }, nil
}
func (s *fakeSys) ReleaseMounts(verify bool) error {
	s.released++
	if s.onRelease != nil {
		s.onRelease(verify)
	}
	return nil
}
func (s *fakeSys) Reboot() error   { s.reboots++; return nil }
func (s *fakeSys) BoardID() string { return "0123456789abcdef" }
func (s *fakeSys) BaseChains(context.Context) []string {
	return []string{"inet flintwall input: type filter hook input priority filter policy drop"}
}

type fakeWD struct{ opened, feeds, handed int }

func (w *fakeWD) Open(int) (string, error) { w.opened++; return "i6300esb, 120 s", nil }
func (w *fakeWD) Feed() error              { w.feeds++; return nil }
func (w *fakeWD) Handover() error          { w.handed++; return nil }

type fakeProbe struct {
	read func(trial.Before) trial.Readings
}

func (p fakeProbe) Readings(_ context.Context, b trial.Before) trial.Readings { return p.read(b) }
func (p fakeProbe) Seal() (string, error)                                     { return "sealed, 80 modules", nil }

func healthyFor(b trial.Before) trial.Readings {
	r := trial.Readings{Pool: "healthy", Mounted: map[string]bool{}, Core: trial.Core{Answered: true, Running: b.Revision, Head: b.Revision},
		FirewallTable: true, BaseChains: b.BaseChains, Forwarding4: b.Forwarding4, Forwarding6: b.Forwarding6, Interfaces: map[string]bool{},
		Listening: map[string]bool{}, Answers: map[string]bool{}, Items: map[string]string{}}
	for _, m := range trial.Mounts {
		r.Mounted[m] = true
	}
	for _, i := range b.Interfaces {
		r.Interfaces[i] = true
	}
	for _, a := range b.Management {
		r.Listening[a], r.Answers[a] = true, true
	}
	for _, it := range b.Up {
		r.Items[it.String()] = it.Want
	}
	r.ListenersRead, r.Listeners, r.ListenerIDs = true, b.Listeners, map[string]string{}
	for _, id := range b.ListenerIDs {
		r.ListenerIDs[id] = "exposed"
	}
	return r
}

func fakePE(text string) []byte {
	size := 1024
	b := make([]byte, 0x200+size)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[0x3c:], 0x40)
	copy(b[0x40:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(b[0x44:], 0x8664)
	binary.LittleEndian.PutUint16(b[0x46:], 1)
	sec := b[0x44+20:]
	copy(sec[0:8], ".cmdline")
	binary.LittleEndian.PutUint32(sec[8:], uint32(size))
	binary.LittleEndian.PutUint32(sec[12:], 0x1000)
	binary.LittleEndian.PutUint32(sec[16:], uint32(size))
	binary.LittleEndian.PutUint32(sec[20:], 0x200)
	copy(b[0x200:], text+strings.Repeat(" ", size-len(text)))
	return b
}

type rig struct {
	u     *Updater
	z     *bootenv.FakeZFS
	fw    *efi.FakeFirmware
	sys   *fakeSys
	core  *fakeCore
	key   sign.SecretKey
	dir   string
	clock time.Time
}

const normalLine = "zbm.timeout=5 flintwall.pool=123 i6300esb.heartbeat=120"

func newRig(t *testing.T) *rig {
	t.Helper()
	d := t.TempDir()
	p := Defaults
	p.State, p.Run, p.Staging = filepath.Join(d, "state"), filepath.Join(d, "run"), filepath.Join(d, "staging")
	p.ImageKeys, p.ImageChain, p.Manifest = filepath.Join(d, "keys"), filepath.Join(d, "chain"), filepath.Join(d, "manifest")
	p.Efivars, p.Cmdline, p.Mounts = filepath.Join(d, "efivars"), filepath.Join(d, "cmdline"), filepath.Join(d, "mounts")
	p.SysNet, p.SysWDT, p.ProcNet, p.ProcSys, p.BootRun = filepath.Join(d, "net"), filepath.Join(d, "wdt"), filepath.Join(d, "procnet"), filepath.Join(d, "procsys"), filepath.Join(d, "boot-running")
	for _, x := range []string{p.State, p.Run, p.Staging, p.Efivars, filepath.Join(d, "esp", "EFI", "ZBM")} {
		_ = os.MkdirAll(x, 0o755)
	}
	k, _ := sign.Generate()
	_ = os.WriteFile(p.ImageKeys, []byte(trust.Key{Public: k.Public(), Roles: trust.AllRoles, Channels: []string{"testing"}}.String()+"\n"), 0o644)
	_ = os.WriteFile(p.Manifest, []byte("version=1.0.0\nalpine=v3.23\n"), 0o644)
	_ = os.WriteFile(filepath.Join(d, "esp", filepath.FromSlash(efi.MenuFile)), fakePE(normalLine), 0o644)
	z := bootenv.NewFakeZFS(bootenv.Pool, bootenv.Root, bootenv.Data, bootenv.Data+"/state", bootenv.Dataset("fw-1.0.0"), bootenv.Config("fw-1.0.0"))
	_ = z.SetBootfs(bootenv.Dataset("fw-1.0.0"))
	fw := &efi.FakeFirmware{B: efi.Boot{Entries: []efi.BootEntry{{Num: "0001", Label: "Flintwall"}}, Order: []string{"0001"}}}
	r := &rig{z: z, fw: fw, key: k, dir: d, clock: time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC), core: &fakeCore{rev: 7}}
	r.sys = &fakeSys{t: t, esp: filepath.Join(d, "esp"), facts: preflight.Facts{Arch: "x86_64", RunningVersion: "1.0.0", RunningSchema: 1,
		PoolState: "ONLINE", PoolFree: 10 << 30, PoolCompat: "openzfs-2.3-linux", ESPs: []preflight.ESP{{Device: "/dev/sda1", Whole: true, Free: 300 << 20}},
		RAM: 4 << 30, ClockSynced: true, Watchdog: "i6300esb"}}
	r.u = &Updater{P: p, ZFS: z, FW: fw, Core: r.core, Now: func() time.Time { return r.clock }, Arch: "x86_64", Sys: r.sys}
	r.boot("fw-1.0.0", "0001")
	return r
}

// boot is the box starting: / from a boot environment, and BootCurrent.
func (r *rig) boot(be, entry string) {
	_ = os.WriteFile(r.u.P.Mounts, []byte(bootenv.Dataset(be)+" / zfs ro 0 0\n"), 0o644)
	raw := []byte{7, 0, 0, 0, 0, 0}
	var n uint16
	for _, c := range entry {
		n = n*16 + uint16(strings.IndexRune("0123456789ABCDEF", c))
	}
	binary.LittleEndian.PutUint16(raw[4:], n)
	_ = os.WriteFile(filepath.Join(r.u.P.Efivars, "BootCurrent-"+efi.GlobalGUID), raw, 0o644)
}

// relOpts change what a test release carries: its security floor and severity, and its init.
type relOpts struct {
	floor, severity string
	init            []byte
	zbm             []byte // a boot menu in the release (zfsbootmenu.efi), with its hash in the manifest
}

func (r *rig) release(t *testing.T, version string, counter int) string {
	t.Helper()
	return r.releaseWith(t, version, counter, relOpts{})
}

// payloadOf is a payload with init holding the bytes given.
func payloadOf(t *testing.T, init []byte, zbm []byte) ([]byte, int64) {
	t.Helper()
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	for _, h := range []tar.Header{
		{Name: "sbin/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: time.Unix(1700000000, 0)},
		{Name: "sbin/init", Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(init)), ModTime: time.Unix(1700000000, 0)},
		{Name: "config/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: time.Unix(1700000000, 0)},
	} {
		_ = tw.WriteHeader(&h)
		if h.Size > 0 {
			_, _ = tw.Write(init)
		}
	}
	_ = tw.Close()
	var pl bytes.Buffer
	var extras []payload.Extra
	if zbm != nil {
		extras = append(extras, payload.Extra{Name: "zfsbootmenu.efi", Data: zbm})
	}
	_, size, err := payload.Build(&pl, bytes.NewReader(tb.Bytes()), extras, 1700000000)
	if err != nil {
		t.Fatal(err)
	}
	return pl.Bytes(), size
}

func (r *rig) releaseWith(t *testing.T, version string, counter int, o relOpts) string {
	t.Helper()
	if o.init == nil {
		o.init = []byte("init")
	}
	if o.severity == "" {
		o.severity = "bugfix"
	}
	pl, size := payloadOf(t, o.init, o.zbm)
	m := &release.Manifest{Product: "flintwall", Arch: "x86_64", Version: version, Channel: "testing", Counter: counter,
		Released: r.clock, Severity: o.severity, SecurityFloor: o.floor, Alpine: "v3.24", Kernel: "6.18.60-0-lts", ZFS: "2.4.4", ZBMSHA256: strings.Repeat("a", 64),
		PoolCompat: []string{"openzfs-2.3-linux"}, Schema: 1, ExtractedSize: size, ESPBytes: 1 << 20}
	if o.zbm != nil {
		m.ZBMIncluded, m.ZBMSHA256 = true, efi.SHA256(o.zbm)
	}
	path := filepath.Join(r.dir, "flintwall-"+version+".fwi")
	f, _ := os.Create(path)
	defer f.Close()
	if err := release.Pack(f, m, nil, bytes.NewReader(pl), []sign.SecretKey{r.key}); err != nil {
		t.Fatal(err)
	}
	return path
}

func (r *rig) install(t *testing.T, version string, counter int) *trial.Record {
	t.Helper()
	if _, err := r.u.Install(context.Background(), r.release(t, version, counter), Options{By: "admin", How: "file", NoReboot: true}); err != nil {
		t.Fatalf("install: %v", err)
	}
	rec, err := r.u.store().Load()
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func (r *rig) runTrial(t *testing.T, probe fakeProbe) (trial.Decision, *fakeWD, error) {
	wd := &fakeWD{}
	d, err := r.u.Trial(context.Background(), wd, probe, func(d time.Duration) { r.clock = r.clock.Add(d) })
	return d, wd, err
}

// T-UPD-1 and T-UPD-4's logic end to end, on fakes: an update that commits, and one whose core
// never answers, which reverts and is reported by the old version.
func TestUpdateCommits(t *testing.T) {
	r := newRig(t)
	if _, err := r.u.Install(context.Background(), r.releaseWith(t, "1.1.0", 2, relOpts{floor: "1.0.5"}), Options{By: "admin", How: "file", NoReboot: true}); err != nil {
		t.Fatalf("install: %v", err)
	}
	rec, _ := r.u.store().Load()
	if f, err := r.u.P.Floor(); f != "" || err != nil {
		t.Errorf("armed, not committed, and the floor is %q %v", f, err)
	}
	if st, _ := r.z.Get(bootenv.Dataset("fw-1.1.0"), bootenv.PropTrial); st != bootenv.Pending {
		t.Fatalf("state %q", st)
	}
	if r.fw.B.Next != rec.Entry || r.fw.B.InOrder(rec.Entry) || rec.Last().Name != trial.StageArmed {
		t.Fatalf("armed: %+v %+v", r.fw.B, rec)
	}
	trialEFI, _ := os.ReadFile(filepath.Join(r.sys.esp, filepath.FromSlash(efi.TrialFile)))
	line, _ := efi.Cmdline(trialEFI)
	if !strings.Contains(line, "zbm.prefer=zroot/ROOT/fw-1.1.0!") || !strings.Contains(line, "flintwall.pool=123") || !strings.Contains(line, "watchdog.stop_on_reboot=0") {
		t.Errorf("TRIAL.EFI: %q", line)
	}
	if len(rec.Before.Up) != 1 || rec.Before.Up[0].Name != "isp-gw" || rec.Before.Revision != 7 {
		t.Errorf("before: %+v", rec.Before)
	}
	// The reboot: firmware takes BootNext and, like the real box, puts the entry in BootOrder.
	r.fw.AddToOrder = true
	r.boot("fw-1.1.0", r.fw.Boot())
	d, wd, err := r.runTrial(t, fakeProbe{read: healthyFor})
	if err != nil || d.Action != trial.ActCommit {
		t.Fatalf("%+v %v", d, err)
	}
	if b, _ := r.z.Bootfs(); b != bootenv.Dataset("fw-1.1.0") {
		t.Errorf("bootfs %s", b)
	}
	if r.fw.B.InOrder(rec.Entry) {
		t.Error("the trial entry is still in BootOrder after the commit")
	}
	if wd.opened != 1 || wd.feeds == 0 || wd.handed != 1 {
		t.Errorf("watchdog %+v", wd)
	}
	// A-810: the committed release's floor is kept once it commits, and not before.
	if f, err := r.u.P.Floor(); f != "1.0.5" || err != nil {
		t.Errorf("committed, and the floor is %q %v", f, err)
	}
	back, _ := os.ReadFile(filepath.Join(r.sys.esp, filepath.FromSlash(efi.TrialFile)))
	if l, _ := efi.Cmdline(back); l != normalLine {
		t.Errorf("TRIAL.EFI after the commit boots %q, not the normal menu", l)
	}
	if _, err := r.u.store().Load(); !errors.Is(err, trial.ErrNoRecord) {
		t.Errorf("the record wasn't closed: %v", err)
	}
	h, _ := r.u.store().History()
	if len(h) != 1 || h[0].Result != trial.ResultCommitted || !h[0].Has(trial.StageChecksFull) {
		t.Errorf("history %+v", h)
	}
	if r.sys.reboots != 0 {
		t.Error("it rebooted")
	}
}

func TestUpdateRevertsAndIsReported(t *testing.T) {
	r := newRig(t)
	path := r.releaseWith(t, "1.1.0", 2, relOpts{floor: "1.1.0", severity: "security"})
	if _, err := r.u.Install(context.Background(), path, Options{NoReboot: true}); err != nil {
		t.Fatal(err)
	}
	rec, _ := r.u.store().Load()
	r.boot("fw-1.1.0", r.fw.Boot())
	noCore := func(b trial.Before) trial.Readings {
		x := healthyFor(b)
		x.Core = trial.Core{Err: "connection refused"}
		return x
	}
	d, wd, err := r.runTrial(t, fakeProbe{read: noCore})
	if err != nil || d.Action != trial.ActFail || !strings.Contains(d.Reason, "core") {
		t.Fatalf("%+v %v", d, err)
	}
	if r.sys.reboots != 1 || wd.handed != 0 {
		t.Errorf("reboots %d, handed %d", r.sys.reboots, wd.handed)
	}
	if st, _ := r.z.Get(bootenv.Dataset("fw-1.1.0"), bootenv.PropTrial); st != bootenv.Failed {
		t.Errorf("state %q", st)
	}
	// The firmware follows BootOrder: the old version, which reports.
	r.fw.AddToOrder = true
	cur := r.fw.Boot()
	r.boot("fw-1.0.0", cur)
	o, err := r.u.BootReport(context.Background())
	if err != nil || o.None || o.Result != trial.ResultFailed || !strings.Contains(o.Reason, "core") {
		t.Fatalf("%+v %v", o, err)
	}
	alarms, _ := r.u.P.Alarms()
	if len(alarms) != 1 || alarms[0].Kind != "update-trial" || alarms[0].Severity != "error" {
		t.Errorf("alarms %+v", alarms)
	}
	if r.fw.B.InOrder(rec.Entry) || r.fw.B.Next != "" {
		t.Errorf("the trial entry: %+v", r.fw.B)
	}
	if b, _ := r.z.Bootfs(); b != bootenv.Dataset("fw-1.0.0") {
		t.Errorf("bootfs moved: %s", b)
	}
	if f, err := r.u.P.Floor(); f != "" || err != nil {
		t.Errorf("a failed trial raised the floor to %q %v", f, err)
	}
	// A second report says nothing more.
	if o, _ := r.u.BootReport(context.Background()); !o.None {
		t.Errorf("reported twice: %+v", o)
	}
}

// A hang in the trial: the old version finds a record with no result, and says so.
func TestHangIsReported(t *testing.T) {
	r := newRig(t)
	r.install(t, "1.1.0", 2)
	_ = r.u.Reboot()
	r.boot("fw-1.0.0", r.fw.Boot())
	_ = os.WriteFile(r.u.P.BootRun, []byte("1 1700000000\n"), 0o644)
	o, err := r.u.BootReport(context.Background())
	if err != nil || o.Result != trial.ResultFailed || !strings.Contains(o.Reason, "no shutdown") {
		t.Fatalf("%+v %v", o, err)
	}
	if st, _ := r.z.Get(bootenv.Dataset("fw-1.1.0"), bootenv.PropTrial); st != bootenv.Failed {
		t.Errorf("state %q", st)
	}
}

func TestBootThroughTheMenuIsNotATrial(t *testing.T) {
	r := newRig(t)
	r.install(t, "1.1.0", 2)
	r.fw.B.Next = ""
	r.boot("fw-1.1.0", "0001")
	if _, _, err := r.runTrial(t, fakeProbe{read: healthyFor}); !errors.Is(err, ErrNotThroughTrial) {
		t.Errorf("%v", err)
	}
	if b, _ := r.z.Bootfs(); b != bootenv.Dataset("fw-1.0.0") {
		t.Error("a boot from the menu was committed")
	}
}

func TestRefusals(t *testing.T) {
	r := newRig(t)
	path := r.release(t, "1.1.0", 2)
	data, _ := os.ReadFile(path)
	data[len(data)-3] ^= 1
	_ = os.WriteFile(path, data, 0o644)
	if _, err := r.u.Install(context.Background(), path, Options{NoReboot: true}); err == nil || !strings.Contains(err.Error(), "E-UPDATE-PAYLOAD") {
		t.Errorf("tampered: %v", err)
	}
	if names, _ := (&bootenv.Manager{ZFS: r.z}).Names(); len(names) != 1 {
		t.Errorf("a refused file left %v", names)
	}
	// No proved watchdog, not acknowledged: refused, then acknowledged once and kept (A-344).
	r.sys.facts.Watchdog = ""
	_, err := r.u.Install(context.Background(), r.release(t, "1.2.0", 2), Options{NoReboot: true})
	var ref *Refusal
	if !errors.As(err, &ref) || ref.Blocking[0].Ack != preflight.AckNoWatchdog {
		t.Fatalf("no watchdog: %v", err)
	}
	if _, err := r.u.Install(context.Background(), r.release(t, "1.2.1", 2), Options{NoReboot: true, Acks: []string{preflight.AckNoWatchdog}}); err != nil {
		t.Fatalf("acknowledged: %v", err)
	}
	if acked := r.u.P.Acked(); len(acked) != 1 || acked[0] != preflight.AckNoWatchdog {
		t.Errorf("acks %v", acked)
	}
	// While one is armed, another is refused.
	if _, err := r.u.Install(context.Background(), r.release(t, "1.3.0", 3), Options{NoReboot: true}); !errors.As(err, &ref) || ref.Blocking[0].Code != "E-UPDATE-BUSY" {
		t.Errorf("busy: %v", err)
	}
}

func TestFailedMigrationLeavesNothing(t *testing.T) {
	r := newRig(t)
	r.sys.failMig = true
	_, err := r.u.Install(context.Background(), r.release(t, "1.1.0", 2), Options{NoReboot: true})
	if err == nil || !strings.Contains(err.Error(), "E-UPDATE-MIGRATION") || !strings.Contains(err.Error(), "row 7") {
		t.Fatalf("%v", err)
	}
	for _, d := range []string{bootenv.Dataset("fw-1.1.0"), bootenv.Config("fw-1.1.0"), bootenv.Config("fw-1.0.0") + "@update-fw-1.1.0"} {
		if r.z.Exists(d) {
			t.Errorf("%s left behind", d)
		}
	}
	if r.fw.B.Next != "" {
		t.Error("BootNext set")
	}
}

func TestCancelAndPrepareThenArm(t *testing.T) {
	r := newRig(t)
	r.install(t, "1.1.0", 2)
	if err := r.u.Cancel(); err != nil {
		t.Fatal(err)
	}
	if r.z.Exists(bootenv.Dataset("fw-1.1.0")) || r.fw.B.Next != "" {
		t.Errorf("after cancel: %v, next %q", r.z.Exists(bootenv.Dataset("fw-1.1.0")), r.fw.B.Next)
	}
	h, _ := r.u.store().History()
	if len(h) != 1 || h[0].Result != trial.ResultCancelled {
		t.Errorf("%+v", h)
	}
	// Prepare, a commit in between, then arm: the clone is made again, and migrated again.
	if _, err := r.u.Install(context.Background(), r.release(t, "1.2.0", 3), Options{Prepare: true}); err != nil {
		t.Fatal(err)
	}
	before := r.sys.migrated
	r.core.rev = 8
	if err := r.u.Arm(context.Background(), Options{NoReboot: true}); err != nil {
		t.Fatal(err)
	}
	if v, _ := r.z.Get(bootenv.Config("fw-1.2.0"), bootenv.PropConfigRev); v != "8" || r.sys.migrated != before+1 {
		t.Errorf("revision %s, migrations %d", v, r.sys.migrated-before)
	}
}

// Follow-up: an install that fails, or is killed, leaves nothing in staging. The staging
// dataset has a 1 GiB quota, so leftovers of an extracted release made the next install fail with
// "disk quota exceeded" (seen in OS test 15 after interrupted installs).
func TestFailedInstallLeavesNothingInStaging(t *testing.T) {
	r := newRig(t)
	r.sys.failMig = true
	_, err := r.u.Install(context.Background(), r.release(t, "1.1.0", 2), Options{NoReboot: true})
	if err == nil {
		t.Fatal("the migration should have failed")
	}
	ents, _ := os.ReadDir(r.u.P.Staging)
	for _, e := range ents {
		if e.IsDir() {
			t.Errorf("a failed install left the directory %s in staging", e.Name())
		}
	}
}

func TestInstallSweepsWhatAKilledInstallLeftInStaging(t *testing.T) {
	r := newRig(t)
	// A killed install: its directory is in staging, and its boot environment is gone or was never made.
	left := filepath.Join(r.u.P.Staging, "fw-1.1.0")
	if err := os.MkdirAll(left, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(left, "big"), []byte("leftover"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A partial download, in the updater's own directory, is not a killed install's and stays.
	dl := filepath.Join(r.u.P.Staging, DownloadDirName)
	if err := os.MkdirAll(dl, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dl, "x.part"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The staged release file itself is not a directory and stays: the next install reads it.
	file := r.release(t, "1.1.0", 2)
	if _, err := r.u.Install(context.Background(), file, Options{NoReboot: true, Prepare: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(left, "big")); err == nil {
		t.Error("the killed install's leftover is still in staging")
	}
	if _, err := os.Stat(file); err != nil {
		t.Errorf("the release file itself was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dl, "x.part")); err != nil {
		t.Errorf("the partial download was swept: %v", err)
	}
}

// UPD-LISTEN-1 end to end on fakes: arming records the exposed listeners, IPv4 and IPv6, from what the
// core says, and the trial after the reboot fails on a new exposed one. The controls: the same set,
// a new one only management reaches, and a new loopback one, each commit.
func TestTrialFailsOnANewExposedListener(t *testing.T) {
	base := []map[string]any{
		lrow("tcp", "0.0.0.0", 22, "management"),
		lrow("tcp", "::", 22, "management"),
		lrow("tcp", "0.0.0.0", 8080, "exposed", "LAN"),
		lrow("tcp", "::", 8080, "exposed", "LAN"),
		lrow("udp", "0.0.0.0", 40000, "exposed", "LAN"),
	}
	base[4]["ephemeral"] = true
	cases := []struct {
		name   string
		extra  []map[string]any
		commit bool
		reason string
	}{
		{"the same set", nil, true, ""},
		{"new, management only, IPv4", []map[string]any{lrow("tcp", "0.0.0.0", 2222, "management")}, true, ""},
		{"new, loopback, IPv6", []map[string]any{lrow("tcp", "::1", 9000, "none")}, true, ""},
		{"new, loopback, IPv4", []map[string]any{lrow("tcp", "127.0.0.1", 9000, "none")}, true, ""},
		{"a new client UDP port in the ephemeral range", []map[string]any{func() map[string]any {
			x := lrow("udp", "0.0.0.0", 40001, "exposed", "LAN")
			x["ephemeral"] = true
			return x
		}()}, true, ""},
		{"a new TCP port in the client range is a service", []map[string]any{func() map[string]any {
			x := lrow("tcp", "::", 40002, "exposed", "LAN")
			x["ephemeral"] = true
			return x
		}()}, false, "tcp [::]:40002 -> LAN"},
		{"new, exposed, IPv4", []map[string]any{lrow("tcp", "0.0.0.0", 9000, "exposed", "LAN")}, false, "tcp 0.0.0.0:9000 -> LAN"},
		{"new, exposed, IPv6", []map[string]any{lrow("tcp", "::", 9000, "exposed", "LAN", "WAN")}, false, "tcp [::]:9000 -> WAN"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			r.core.listeners = base
			if _, err := r.u.Install(context.Background(), r.releaseWith(t, "1.1.0", 2, relOpts{floor: "1.0.5"}), Options{By: "admin", How: "file", NoReboot: true}); err != nil {
				t.Fatalf("install: %v", err)
			}
			rec, _ := r.u.store().Load()
			if !rec.Before.ListenersRead || !slices.Equal(rec.Before.Listeners, []string{"tcp 0.0.0.0:8080 -> LAN", "tcp [::]:8080 -> LAN"}) ||
				!slices.Equal(rec.Before.ListenerIDs, []string{"tcp 0.0.0.0:22", "tcp 0.0.0.0:8080", "tcp [::]:22", "tcp [::]:8080"}) {
				t.Fatalf("recorded %+v", rec.Before)
			}
			r.fw.AddToOrder = true
			r.boot("fw-1.1.0", r.fw.Boot())
			r.core.listeners = append(slices.Clone(base), tc.extra...)
			// The probe reads the listeners as the box does, through the core.
			probe := fakeProbe{read: func(b trial.Before) trial.Readings {
				x := healthyFor(b)
				x.ListenersRead, x.Listeners, x.ListenerIDs = false, nil, nil
				ids, exposed, err := ReadListeners(context.Background(), r.core)
				if err != nil {
					x.ListenersErr = err.Error()
				} else {
					x.ListenersRead, x.Listeners, x.ListenerIDs = true, exposed, ids
				}
				return x
			}}
			d, _, err := r.runTrial(t, probe)
			if err != nil {
				t.Fatal(err)
			}
			if tc.commit && d.Action != trial.ActCommit || !tc.commit && (d.Action != trial.ActFail || !strings.Contains(d.Reason, "listeners") || !strings.Contains(d.Reason, tc.reason)) {
				t.Errorf("%+v", d)
			}
		})
	}
	// Fail closed: the core listing nothing because it can't answer fails the trial, never passes it.
	r := newRig(t)
	r.core.listeners = base
	if _, err := r.u.Install(context.Background(), r.releaseWith(t, "1.1.0", 2, relOpts{floor: "1.0.5"}), Options{By: "admin", How: "file", NoReboot: true}); err != nil {
		t.Fatal(err)
	}
	r.fw.AddToOrder = true
	r.boot("fw-1.1.0", r.fw.Boot())
	r.core.noListing = true
	d, _, err := r.runTrial(t, fakeProbe{read: func(b trial.Before) trial.Readings {
		x := healthyFor(b)
		x.ListenersRead, x.Listeners, x.ListenerIDs = false, nil, nil
		if _, _, err := ReadListeners(context.Background(), r.core); err != nil {
			x.ListenersErr = err.Error()
		}
		return x
	}})
	if err != nil || d.Action != trial.ActFail || !strings.Contains(d.Reason, "listeners") {
		t.Errorf("core down: %+v %v", d, err)
	}
}

// health-checks and health-include-addons reach the record the trial follows. The operator's route
// checks are recorded as they were named; an addon that was running before the reboot is watched
// only with health-include-addons, and one that was not running is never expected back. Controls:
// the same install without either watches neither.
func TestHealthChecksAndAddonsReachTheTrial(t *testing.T) {
	run := func(t *testing.T, s trial.Settings) (*rig, *trial.Record) {
		r := newRig(t)
		r.core.addons = map[string]string{"keys": "running", "dns": "stopped"}
		path := r.release(t, "1.1.0", 2)
		if _, err := r.u.Install(context.Background(), path, Options{By: "admin", How: "file", NoReboot: true, Settings: s}); err != nil {
			t.Fatal(err)
		}
		rec, err := r.u.store().Load()
		if err != nil {
			t.Fatal(err)
		}
		return r, rec
	}
	addonUp := func(rec *trial.Record) []string {
		var out []string
		for _, it := range rec.Before.Up {
			if it.Kind == "addon" {
				out = append(out, it.Name)
			}
		}
		return out
	}

	with := trial.Defaults
	with.HealthChecks, with.IncludeAddons = []string{"isp-gw", "wan-2"}, true
	r, rec := run(t, with)
	if !slices.Equal(rec.Before.HealthChecks, []string{"isp-gw", "wan-2"}) || !slices.Equal(rec.Settings.HealthChecks, []string{"isp-gw", "wan-2"}) || !rec.Settings.IncludeAddons {
		t.Errorf("the record: %+v", rec)
	}
	if got := addonUp(rec); !slices.Equal(got, []string{"keys"}) {
		t.Errorf("addons watched: %v, want only the one that was running", got)
	}

	// The trial reverts when the addon that was running is not, and when an operator's check is down.
	r.fw.AddToOrder = true
	r.boot("fw-1.1.0", r.fw.Boot())
	addonDown := func(b trial.Before) trial.Readings {
		x := healthyFor(b)
		for _, it := range b.Up {
			if it.Kind == "addon" {
				x.Items[it.String()] = "stopped"
			}
		}
		return x
	}
	d, _, err := r.runTrial(t, fakeProbe{read: addonDown})
	if err != nil || d.Action != trial.ActFail || !strings.Contains(d.Reason, "keys") {
		t.Errorf("an addon that did not come back: %+v %v", d, err)
	}

	// Control: the same readings pass when the addons are not counted.
	without := trial.Defaults
	r2, rec2 := run(t, without)
	if len(rec2.Before.HealthChecks) != 0 || len(addonUp(rec2)) != 0 {
		t.Errorf("control: watched %v and %v with neither setting", rec2.Before.HealthChecks, addonUp(rec2))
	}
	r2.fw.AddToOrder = true
	r2.boot("fw-1.1.0", r2.fw.Boot())
	if d, _, err := r2.runTrial(t, fakeProbe{read: addonDown}); err != nil || d.Action != trial.ActCommit {
		t.Errorf("control: addons not counted, yet %+v %v", d, err)
	}

	// An operator's check that is down fails the trial, even under core strictness.
	opCheck := trial.Defaults
	opCheck.HealthChecks, opCheck.Strictness = []string{"wan-2"}, "core"
	r3, rec3 := run(t, opCheck)
	if len(rec3.Before.HealthChecks) != 1 {
		t.Fatalf("%+v", rec3.Before)
	}
	r3.fw.AddToOrder = true
	r3.boot("fw-1.1.0", r3.fw.Boot())
	checkDown := func(b trial.Before) trial.Readings {
		x := healthyFor(b)
		x.Items[trial.Item{Kind: "route-check", Path: "/routing/check", Row: "wan-2", Field: "state", Want: "up"}.String()] = "down"
		return x
	}
	if d, _, err := r3.runTrial(t, fakeProbe{read: checkDown}); err != nil || d.Action != trial.ActFail || !strings.Contains(d.Reason, "wan-2") {
		t.Errorf("an operator's check that is down: %+v %v", d, err)
	}
}

// Status carries what the last check left: its record and the kept index, with expiry judged by
// this box's clock at the time of the reading, and a damaged record shown and never read as none.
func TestStatusShowsTheLastCheck(t *testing.T) {
	r := newRig(t)
	os.WriteFile(filepath.Join(r.u.P.Manifest), []byte("version=1.0.0\nalpine=v3.24\nalpine-eol=2028-06-01T00:00:00Z\nkernel=6.18.1\nzfs=2.4.4\n"), 0o644)
	st, err := r.u.Status(0, "board")
	if err != nil {
		t.Fatal(err)
	}
	if st.Check != nil || st.Index != nil || st.IndexError != "" {
		t.Errorf("before any check: %+v %+v %q", st.Check, st.Index, st.IndexError)
	}
	if st.AlpineEOL != "2028-06-01T00:00:00Z" {
		t.Errorf("alpine-eol %q", st.AlpineEOL)
	}
	store := fetch.Store{Dir: r.u.P.State}
	if err := store.SaveCheck(fetch.CheckRecord{Time: r.clock, OK: true, Version: 3, Channel: "testing",
		Available: []fetch.Offer{{Version: "1.1.0", Severity: "security", Status: "available"}}}); err != nil {
		t.Fatal(err)
	}
	x := index.Index{Format: index.Format, Version: 3, Issued: r.clock.Add(-time.Hour), Expires: r.clock.Add(time.Hour)}
	data, _ := json.Marshal(x)
	if err := store.Save(fetch.Last{Version: 3, Data: data, Source: "http://192.0.2.1/x", Saved: r.clock}); err != nil {
		t.Fatal(err)
	}
	st, _ = r.u.Status(0, "board")
	if st.Check == nil || !st.Check.OK || len(st.Check.Available) != 1 || st.Index == nil || st.Index.Version != 3 || st.Index.Expired || st.Index.Source != "http://192.0.2.1/x" {
		t.Errorf("after a check: %+v %+v", st.Check, st.Index)
	}
	// The same index, read later by a clock past its expiry.
	r.clock = r.clock.Add(2 * time.Hour)
	if st, _ = r.u.Status(0, "board"); st.Index == nil || !st.Index.Expired {
		t.Errorf("past its expiry: %+v", st.Index)
	}
	// Damaged records are an error shown, not an absence.
	os.WriteFile(filepath.Join(r.u.P.State, "index-state.json"), []byte("{broken"), 0o600)
	os.WriteFile(filepath.Join(r.u.P.State, "index-check.json"), []byte("{broken"), 0o600)
	st, _ = r.u.Status(0, "board")
	if st.Index != nil || st.Check != nil && st.Check.OK || !strings.Contains(st.IndexError, "index-state.json") || !strings.Contains(st.IndexError, "last check") {
		t.Errorf("damaged records: %+v %+v %q", st.Index, st.Check, st.IndexError)
	}
}

// retry arms a version that failed its trial again: it says why it failed, clones the config again
// whatever the revision, runs preflight again, and arms. The positive controls are the same retry of
// a version that did not fail (refused) and the first install (which has a record kept for it).
func TestRetryArmsAFailedVersionAgain(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	path := r.releaseWith(t, "1.1.0", 2, relOpts{})
	if _, err := r.u.Install(ctx, path, Options{NoReboot: true, By: "admin", Source: "f.fwi"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(r.u.P.state(filepath.Join(manifestDir, "fw-1.1.0"))); err != nil {
		t.Fatalf("no manifest kept for retry: %v", err)
	}
	// Control: a version that is armed, not failed, is not retried.
	if err := r.u.Retry(ctx, "fw-1.1.0", Options{NoReboot: true}, nil); err == nil || !strings.Contains(err.Error(), "not a version that failed its trial") {
		t.Fatalf("retry of an armed version: %v", err)
	}
	rec, _ := r.u.store().Load()
	r.boot("fw-1.1.0", r.fw.Boot())
	noCore := func(b trial.Before) trial.Readings {
		x := healthyFor(b)
		x.Core = trial.Core{Err: "connection refused"}
		return x
	}
	if _, _, err := r.runTrial(t, fakeProbe{read: noCore}); err != nil {
		t.Fatal(err)
	}
	r.fw.AddToOrder = true
	r.boot("fw-1.0.0", r.fw.Boot())
	if _, err := r.u.BootReport(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _ := r.z.Get(bootenv.Dataset("fw-1.1.0"), bootenv.PropTrial); st != bootenv.Failed {
		t.Fatalf("state %q", st)
	}
	_ = rec
	// The running config has not moved, so only a forced clone is made again.
	before := r.sys.migrated
	var said []string
	if err := r.u.Retry(ctx, "fw-1.1.0", Options{NoReboot: true, By: "admin"}, func(m string) { said = append(said, m) }); err != nil {
		t.Fatal(err)
	}
	if len(said) != 1 || !strings.Contains(said[0], "failed its trial") || !strings.Contains(said[0], "core") {
		t.Errorf("the reason was not said first: %q", said)
	}
	if r.sys.migrated != before+1 {
		t.Errorf("the config was not cloned and migrated again: %d", r.sys.migrated-before)
	}
	if st, _ := r.z.Get(bootenv.Dataset("fw-1.1.0"), bootenv.PropTrial); st != bootenv.Pending {
		t.Errorf("state after retry %q", st)
	}
	h, _ := r.u.store().Load()
	if h.How != "retry" || h.Source != "f.fwi" && h.Source != "" || h.ToVersion != "1.1.0" || len(h.Preflight) == 0 {
		t.Errorf("record %+v", h)
	}
}

// The trial report asks the timer recorded for this board whether it reset the box, and no other
// (A-2725). Controls: with the timer recorded, a reset by it is reported as the watchdog's doing; with
// none recorded the same boot status is not read as a reset.
func TestHangReportAsksTheRecordedTimer(t *testing.T) {
	for _, tc := range []struct {
		name, cmdline string
		want, wantNot string
	}{
		{"the recorded timer reset it", "flintwall.watchdog=i6300esb@0123456789abcdef\n", "the watchdog reset the box", ""},
		{"nothing is recorded", "quiet\n", "", "the watchdog reset the box"},
		{"another board's record", "flintwall.watchdog=i6300esb@ffffffffffffffff\n", "", "the watchdog reset the box"},
	} {
		r := newRig(t)
		r.install(t, "1.1.0", 2)
		_ = r.u.Reboot()
		r.boot("fw-1.0.0", r.fw.Boot())
		_ = os.WriteFile(r.u.P.BootRun, []byte("1 1700000000\n"), 0o644)
		_ = os.WriteFile(r.u.P.Cmdline, []byte(tc.cmdline), 0o644)
		resetStatus(t, r, true)
		o, err := r.u.BootReport(context.Background())
		if err != nil || o.Result != trial.ResultFailed {
			t.Fatalf("%s: %+v %v", tc.name, o, err)
		}
		if tc.want != "" && !strings.Contains(o.Reason, tc.want) {
			t.Errorf("%s: %q lacks %q", tc.name, o.Reason, tc.want)
		}
		if tc.wantNot != "" && strings.Contains(o.Reason, tc.wantNot) {
			t.Errorf("%s: %q has %q", tc.name, o.Reason, tc.wantNot)
		}
	}
}
