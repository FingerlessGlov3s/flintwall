package preflight

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/update/release"
)

func manifest() *release.Manifest {
	return &release.Manifest{Arch: "x86_64", Version: "1.2.0", Counter: 5, SecurityFloor: "1.1.5", Severity: "bugfix", Schema: 3, ExtractedSize: 160 << 20, ESPBytes: 70 << 20,
		MinRAM: 2 << 30, PoolCompat: []string{"openzfs-2.3-linux", "openzfs-2.4"}, AddonAPI: 2, AddonAPIMin: 1, MinPrevious: "1.0.0", SteppingStone: "1.0.5"}
}

func good() Facts {
	return Facts{Arch: "x86_64", RunningVersion: "1.1.0", RunningSchema: 3, Floor: "1.1.5", PoolState: "ONLINE", PoolFree: 10 << 30,
		DownloadBytes: 130 << 20, PoolCompat: "openzfs-2.3-linux", ESPs: []ESP{{Device: "/dev/sda1", Whole: true, Free: 300 << 20}},
		RAM: 4 << 30, ClockSynced: true, Watchdog: "it87_wdt", Addons: []Addon{{Name: "vpn-manager", API: 1}},
		HaveModules: true, ModulesNeeded: []string{"nf_tables", "wireguard"}, Allowlist: []string{"nf_tables", "wireguard", "bonding"},
		HaveDaemons: true, Daemons: []DaemonCheck{{Name: "sshd", OK: true}}}
}

func names(rows []Row) string {
	var s []string
	for _, r := range rows {
		s = append(s, r.Name+":"+r.Status)
	}
	return strings.Join(s, " ")
}

func TestEachCheckFailsAlone(t *testing.T) {
	rows := Run(manifest(), good())
	if b := Blocking(rows, nil); len(b) != 0 {
		t.Fatalf("the control is blocked: %s", names(b))
	}
	for _, r := range rows {
		if r.Status != Pass {
			t.Fatalf("the control has %s: %s", r.Name, r.Status)
		}
	}
	cases := []struct {
		name  string
		brk   func(*Facts, *release.Manifest)
		check string
		code  string
	}{
		{"arch", func(f *Facts, m *release.Manifest) { m.Arch = "aarch64" }, "arch", "E-UPDATE-ARCH"},
		{"below the security floor", func(f *Facts, m *release.Manifest) { f.Floor = "1.2.1" }, "security-floor", "E-UPDATE-FLOOR"},
		{"a pre-release below the floor", func(f *Facts, m *release.Manifest) { f.Floor = "1.2.0"; m.Version = "1.2.0-rc1" }, "security-floor", "E-UPDATE-FLOOR"},
		{"a floor that can't be read", func(f *Facts, m *release.Manifest) { f.FloorErr = "security-floor: \"x\" isn't a version" }, "security-floor", "E-UPDATE-FLOOR"},
		{"below min-previous", func(f *Facts, m *release.Manifest) { f.RunningVersion = "0.9.0" }, "version", "E-UPDATE-STEP"},
		{"older schema", func(f *Facts, m *release.Manifest) { m.Schema = 2 }, "config-schema", "E-UPDATE-MIGRATION"},
		{"space", func(f *Facts, m *release.Manifest) { f.PoolFree = 200 << 20 }, "space", "E-UPDATE-SPACE"},
		{"faulted", func(f *Facts, m *release.Manifest) { f.PoolState = "FAULTED" }, "pool", "E-UPDATE-POOL"},
		{"pool compat", func(f *Facts, m *release.Manifest) { f.PoolCompat = "openzfs-2.5-linux" }, "pool-compat", "E-UPDATE-POOL-COMPAT"},
		{"no ESP", func(f *Facts, m *release.Manifest) { f.ESPs = nil }, "esp", "E-UPDATE-ESP"},
		{"ESP not whole", func(f *Facts, m *release.Manifest) { f.ESPs[0].Whole = false }, "esp /dev/sda1", "E-UPDATE-ESP"},
		{"ESP full", func(f *Facts, m *release.Manifest) { f.ESPs[0].Free = 10 << 20 }, "esp /dev/sda1", "E-UPDATE-ESP"},
		{"memory", func(f *Facts, m *release.Manifest) { f.RAM = 1 << 30 }, "memory", "E-UPDATE-MEMORY"},
		{"safe mode", func(f *Facts, m *release.Manifest) { f.SafeMode = true }, "busy", "E-UPDATE-BUSY"},
		{"confirm", func(f *Facts, m *release.Manifest) { f.ConfirmPending = true }, "busy", "E-UPDATE-BUSY"},
		{"another update", func(f *Facts, m *release.Manifest) { f.Busy = "an update to 1.3.0 is being prepared" }, "busy", "E-UPDATE-BUSY"},
		{"BootNext", func(f *Facts, m *release.Manifest) { f.BootNextFails = true }, "boot-next", "E-UPDATE-NO-TRIAL"},
		{"modules", func(f *Facts, m *release.Manifest) { f.Allowlist = []string{"nf_tables"} }, "modules", "E-UPDATE-PREFLIGHT"},
		{"daemon", func(f *Facts, m *release.Manifest) {
			f.Daemons[0] = DaemonCheck{Name: "sshd", Output: "line 3: Bad option"}
		}, "daemon sshd", "E-UPDATE-PREFLIGHT"},
	}
	for _, c := range cases {
		f, m := good(), manifest()
		c.brk(&f, m)
		b := Blocking(Run(m, f), nil)
		if len(b) != 1 || b[0].Name != c.check || b[0].Code != c.code {
			t.Errorf("%s: blocked by %s", c.name, names(b))
		}
	}
}

// A-810: an ordinary downgrade, still at or above the floor, goes ahead with a warning; one below
// the floor is refused, and no acknowledgement gets it past, only the console's confirmation.
func TestSecurityFloor(t *testing.T) {
	all := []string{AckNoWatchdog, AckDegraded, AckAddons, AckEncrypted, "force", "below-floor"}
	// The control: running 1.4.0, an older 1.2.0 that is still at the floor 1.1.5.
	f, m := good(), manifest()
	f.RunningVersion = "1.4.0"
	rows := Run(m, f)
	if b := Blocking(rows, nil); len(b) != 0 {
		t.Fatalf("an ordinary downgrade is blocked: %s", names(b))
	}
	if !strings.Contains(names(rows), "version:warn") || !strings.Contains(names(rows), "security-floor:pass") {
		t.Errorf("the downgrade isn't shown: %s", names(rows))
	}
	// The same downgrade with the floor at 1.3.0: refused, whatever is acknowledged.
	f.Floor = "1.3.0"
	b := Blocking(Run(m, f), all)
	if len(b) != 1 || b[0].Code != "E-UPDATE-FLOOR" || !strings.Contains(b[0].Threshold, "1.3.0") {
		t.Fatalf("below the floor, with every ack: blocked by %s", names(b))
	}
	// With no floor kept yet, the first image's, nothing is refused for it.
	f.Floor = ""
	if b := Blocking(Run(m, f), nil); len(b) != 0 {
		t.Errorf("no floor yet: blocked by %s", names(b))
	}
}

func TestWarnings(t *testing.T) {
	cases := []struct {
		name string
		brk  func(*Facts, *release.Manifest)
		ack  string
	}{
		{"no proved watchdog (A-344)", func(f *Facts, m *release.Manifest) { f.Watchdog = "" }, AckNoWatchdog},
		{"degraded mirror", func(f *Facts, m *release.Manifest) { f.PoolState = "DEGRADED" }, AckDegraded},
		{"an addon disabled", func(f *Facts, m *release.Manifest) { f.Addons[0].API = 3 }, AckAddons},
		{"encrypted root", func(f *Facts, m *release.Manifest) { f.EncryptedRoot = true }, AckEncrypted},
	}
	for _, c := range cases {
		f, m := good(), manifest()
		c.brk(&f, m)
		rows := Run(m, f)
		b := Blocking(rows, nil)
		if len(b) != 1 || b[0].Ack != c.ack {
			t.Errorf("%s: without the acknowledgement, blocked by %s", c.name, names(b))
		}
		if b := Blocking(rows, []string{c.ack}); len(b) != 0 {
			t.Errorf("%s: acknowledged, still blocked by %s", c.name, names(b))
		}
	}
	// Warnings that need nothing: a scrub, a clock, a reinstall, and going below the floor as
	// confirmed at the local console.
	f, m := good(), manifest()
	f.Scrubbing, f.ClockSynced, f.RunningVersion = true, false, "1.2.0"
	f.Floor, f.BelowFloor = "1.3.0", true
	rows := Run(m, f)
	if b := Blocking(rows, nil); len(b) != 0 {
		t.Errorf("blocked by %s", names(b))
	}
	warns := 0
	for _, r := range rows {
		if r.Status == Warn {
			warns++
		}
	}
	if warns != 4 {
		t.Errorf("%d warnings: %s", warns, names(rows))
	}
	// The ESP's old trial copy counts as space.
	f = good()
	f.ESPs[0].Free, f.ESPs[0].TrialNow = 10<<20, 69<<20
	if b := Blocking(Run(manifest(), f), nil); len(b) != 0 {
		t.Errorf("the old TRIAL.EFI's space wasn't counted: %s", names(b))
	}
	// The stepping-stone is named.
	f = good()
	f.RunningVersion = "0.9.0"
	for _, r := range Run(manifest(), f) {
		if r.Name == "version" && !strings.Contains(r.Threshold, "install 1.0.5 first") {
			t.Errorf("%+v", r)
		}
	}
}

// A timer that restarted the box in the self-test but reports no cause is not proved: the install is
// held until the operator acknowledges, once, and the row says which timer and why (A-1745). A proved
// timer needs nothing, and one that was never seen to restart the box says only that none passed.
func TestAnUnflaggedWatchdogIsWarnedAndAcknowledgedOnce(t *testing.T) {
	f, m := good(), manifest()
	f.Watchdog, f.WatchdogUnflagged = "", "i6300esb"
	rows := Run(m, f)
	var row Row
	for _, r := range rows {
		if r.Name == "watchdog" {
			row = r
		}
	}
	if row.Status != Warn || row.Ack != AckNoWatchdog || !strings.Contains(row.Value, "i6300esb restarted the box") || !strings.Contains(row.Value, "reports no reset cause") {
		t.Fatalf("%+v", row)
	}
	if b := Blocking(rows, nil); len(b) != 1 {
		t.Errorf("without the acknowledgement: %s", names(b))
	}
	if b := Blocking(rows, []string{AckNoWatchdog}); len(b) != 0 {
		t.Errorf("acknowledged: %s", names(b))
	}
	// Controls: nothing seen, and a proved timer beside a stale unflagged one.
	f.WatchdogUnflagged = ""
	for _, r := range Run(m, f) {
		if r.Name == "watchdog" && !strings.Contains(r.Value, "no timer has passed") {
			t.Errorf("no unflagged timer: %+v", r)
		}
	}
	f.Watchdog, f.WatchdogUnflagged = "it87_wdt", "i6300esb"
	for _, r := range Run(m, f) {
		if r.Name == "watchdog" && r.Status != Pass {
			t.Errorf("a proved timer: %+v", r)
		}
	}
}

// A boot menu that waits for a key for ever is said at preflight, as a warning that does not
// block. Control: with a countdown there is no such row.
func TestABootMenuThatWaitsIsWarnedAbout(t *testing.T) {
	f, m := good(), manifest()
	if strings.Contains(names(Run(m, f)), "boot-menu-wait") {
		t.Fatal("control: the row is there with a countdown")
	}
	f.BootMenuWaits = true
	rows := Run(m, f)
	var row *Row
	for i := range rows {
		if rows[i].Name == "boot-menu-wait" {
			row = &rows[i]
		}
	}
	if row == nil || row.Status != Warn || row.Ack != "" {
		t.Fatalf("%s", names(rows))
	}
	if b := Blocking(rows, nil); len(b) != 0 {
		t.Errorf("it blocks: %s", names(b))
	}
}
