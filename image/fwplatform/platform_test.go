package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A key that decodes, as the core requires: its private half was thrown away.
const goodKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHEA3bwEl9oOQz+bI/W3p7I+ERfwXwCWSvIy7Ed60/YI operator@example"

// An answer always has a password (A-131), and these have a key as well.
const goodCreds = "admin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash

const goodHash = "$argon2id$v=19$m=65536,t=3,p=4$Y1AfVLqMg0Y1itFQEeoyGQ$Dl05YG17BHYF7VOGAbhCocs8X7ZGKORIA709Iu9ruZ0"

func answerText(lines ...string) string {
	base := []string{"answer-version=1", "action=dry-run", "disks=/dev/sda", goodCreds}
	return strings.Join(append(base, lines...), "\n") + "\n"
}

func TestAnswerAccepts(t *testing.T) {
	// The expected stored form is written out by hand from RFC 5952, not worked out by the code.
	cases := []struct {
		name  string
		lines []string
		check func(a Answer) string
	}{
		{"defaults", nil, func(a Answer) string {
			if a.Hostname != "flintwall" || a.Primary != "serial" || a.BootMenuTimeout != 5 || a.OnFailure != "stop" {
				return "defaults aren't the catalogue's"
			}
			return ""
		}},
		{"ipv4 static", []string{"mgmt-port=name:eth0", "mgmt-ipv4=192.0.2.10/24", "mgmt-gateway4=192.0.2.1"}, func(a Answer) string {
			if a.MgmtIPv4 != "192.0.2.10/24" || a.MgmtGateway4 != "192.0.2.1" {
				return a.MgmtIPv4
			}
			return ""
		}},
		{"ipv6 compressed", []string{"mgmt-port=name:eth0", "mgmt-ipv6=2001:db8::10/64", "mgmt-gateway6=2001:db8::1"}, func(a Answer) string {
			if a.MgmtIPv6 != "2001:db8::10/64" || a.MgmtGateway6 != "2001:db8::1" {
				return a.MgmtIPv6
			}
			return ""
		}},
		{"ipv6 mixed case and expanded", []string{"mgmt-port=name:eth0", "mgmt-ipv6=2001:0DB8:0000:0000:0000:0000:0000:00AB/64", "mgmt-gateway6=2001:DB8::1"}, func(a Answer) string {
			if a.MgmtIPv6 != "2001:db8::ab/64" || a.MgmtGateway6 != "2001:db8::1" {
				return a.MgmtIPv6 + " " + a.MgmtGateway6
			}
			return ""
		}},
		{"ipv6 with dotted tail", []string{"mgmt-port=name:eth0", "mgmt-ipv6=2001:db8::192.0.2.1/96"}, func(a Answer) string {
			if a.MgmtIPv6 != "2001:db8::c000:201/96" {
				return a.MgmtIPv6
			}
			return ""
		}},
		{"link-local gateway needs no zone", []string{"mgmt-port=name:eth0", "mgmt-ipv6=2001:db8::10/64", "mgmt-gateway6=FE80::1"}, func(a Answer) string {
			if a.MgmtGateway6 != "fe80::1" {
				return a.MgmtGateway6
			}
			return ""
		}},
		{"dhcp and auto", []string{"mgmt-port=name:eth0", "mgmt-ipv4=dhcp", "mgmt-ipv6=auto"}, func(a Answer) string {
			if a.MgmtIPv4 != "dhcp" || a.MgmtIPv6 != "auto" {
				return "wrong"
			}
			return ""
		}},
		{"ipv6 only, dhcp", []string{"mgmt-port=name:eth0", "mgmt-ipv6=dhcp"}, func(a Answer) string {
			if a.MgmtIPv4 != "none" {
				return a.MgmtIPv4
			}
			return ""
		}},
		{"mac in upper case", []string{"mgmt-port=mac:02:00:00:AA:BB:CC", "mgmt-ipv4=dhcp"}, func(a Answer) string {
			if a.MgmtPort != "mac:02:00:00:aa:bb:cc" {
				return a.MgmtPort
			}
			return ""
		}},
		{"dns both families", []string{"mgmt-port=name:eth0", "mgmt-ipv4=dhcp", "dns=192.0.2.53 2001:DB8::53"}, func(a Answer) string {
			if strings.Join(a.DNS, " ") != "192.0.2.53 2001:db8::53" {
				return strings.Join(a.DNS, " ")
			}
			return ""
		}},
		{"a CDC ACM serial port", []string{"serial=ttyACM0,115200n8"}, func(a Answer) string {
			if a.Serial != "ttyACM0,115200n8" {
				return a.Serial
			}
			return ""
		}},
		{"no serial makes the display primary", []string{"serial=none"}, func(a Answer) string {
			if a.Serial != "" || a.Primary != "display" {
				return a.Primary
			}
			return ""
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, err := ParseAnswer(strings.NewReader(answerText(c.lines...)))
			if err != nil {
				t.Fatal(err)
			}
			if msg := c.check(a); msg != "" {
				t.Fatal(msg)
			}
		})
	}
	// Whole files that change a base line.
	whole := map[string]string{
		"mirror":  "answer-version=1\naction=install\nwipe=yes\ndisks=/dev/sda /dev/sdb\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n",
		"nvme":    "answer-version=1\naction=install\nwipe=yes\ndisks=/dev/nvme0n1\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n",
		"hash":    "answer-version=1\naction=dry-run\ndisks=/dev/sda\nadmin-password-hash=$argon2id$v=19$m=65536,t=3,p=4$Y1AfVLqMg0Y1itFQEeoyGQ$Dl05YG17BHYF7VOGAbhCocs8X7ZGKORIA709Iu9ruZ0\n",
		"comment": "# a comment\n\nanswer-version=1\naction=dry-run\ndisks=/dev/sda\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n",
	}
	for name, text := range whole {
		if _, err := ParseAnswer(strings.NewReader(text)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAnswerRefuses(t *testing.T) {
	cases := map[string][]string{
		"unknown key":               {"disk=/dev/sdb"},
		"repeated key":              {"hostname=a", "hostname=b"},
		"bad host":                  {"hostname=not_a_label"},
		"bad serial":                {"serial=ttyS0,12345"},
		"bad serial port name":      {"serial=ttyACM,115200n8"},
		"serial port not a tty":     {"serial=acm0,115200n8"},
		"no consoles":               {"serial=none", "display=no"},
		"primary on nothing":        {"display=no", "primary=display"},
		"address with no port":      {"mgmt-ipv4=192.0.2.10/24"},
		"port with no address":      {"mgmt-port=name:eth0"},
		"bad port":                  {"mgmt-port=eth0", "mgmt-ipv4=dhcp"},
		"ipv4 without prefix":       {"mgmt-port=name:eth0", "mgmt-ipv4=192.0.2.10"},
		"ipv4 network address":      {"mgmt-port=name:eth0", "mgmt-ipv4=192.0.2.0/24"},
		"ipv4 broadcast":            {"mgmt-port=name:eth0", "mgmt-ipv4=192.0.2.255/24"},
		"ipv4 in the ipv6 field":    {"mgmt-port=name:eth0", "mgmt-ipv6=192.0.2.10/24"},
		"ipv6 in the ipv4 field":    {"mgmt-port=name:eth0", "mgmt-ipv4=2001:db8::1/64"},
		"ipv4-mapped address":       {"mgmt-port=name:eth0", "mgmt-ipv6=::ffff:192.0.2.10/120"},
		"zone in an address":        {"mgmt-port=name:eth0", "mgmt-ipv6=fe80::1%eth0/64"},
		"link-local address":        {"mgmt-port=name:eth0", "mgmt-ipv6=fe80::1/64"},
		"multicast address":         {"mgmt-port=name:eth0", "mgmt-ipv6=ff02::1/64"},
		"loopback":                  {"mgmt-port=name:eth0", "mgmt-ipv6=::1/128"},
		"unspecified":               {"mgmt-port=name:eth0", "mgmt-ipv6=::/64"},
		"gateway without a static":  {"mgmt-port=name:eth0", "mgmt-ipv4=dhcp", "mgmt-gateway4=192.0.2.1"},
		"gateway off the subnet":    {"mgmt-port=name:eth0", "mgmt-ipv4=192.0.2.10/24", "mgmt-gateway4=198.51.100.1"},
		"gateway is the box":        {"mgmt-port=name:eth0", "mgmt-ipv4=192.0.2.10/24", "mgmt-gateway4=192.0.2.10"},
		"v6 gateway off the subnet": {"mgmt-port=name:eth0", "mgmt-ipv6=2001:db8:1::10/64", "mgmt-gateway6=2001:db8:2::1"},
		"v6 gateway with a zone":    {"mgmt-port=name:eth0", "mgmt-ipv6=2001:db8::10/64", "mgmt-gateway6=fe80::1%eth0"},
		"v6 gateway mapped":         {"mgmt-port=name:eth0", "mgmt-ipv6=2001:db8::10/64", "mgmt-gateway6=::ffff:192.0.2.1"},
		"gateway wrong family":      {"mgmt-port=name:eth0", "mgmt-ipv4=192.0.2.10/24", "mgmt-gateway4=2001:db8::1"},
		"dns with a zone":           {"mgmt-port=name:eth0", "mgmt-ipv4=dhcp", "dns=fe80::1%eth0"},
		"dns mapped":                {"mgmt-port=name:eth0", "mgmt-ipv4=dhcp", "dns=::ffff:192.0.2.53"},
		"not yes or no":             {"display=maybe"},
		"bad on-failure":            {"on-failure=retry"},
		"line with no equals":       {"hostname"},
		"bad action":                {"action=format"},
		"ssh with no port":          {"installer-ssh=yes"},
	}
	for name, lines := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseAnswer(strings.NewReader(answerText(lines...))); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	whole := map[string]string{
		"no version":        "action=dry-run\ndisks=/dev/sda\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n",
		"future version":    "answer-version=2\naction=dry-run\ndisks=/dev/sda\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n",
		"install, no wipe":  "answer-version=1\naction=install\ndisks=/dev/sda\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n",
		"no disks":          "answer-version=1\naction=dry-run\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n",
		"same disk twice":   "answer-version=1\naction=dry-run\ndisks=/dev/sda /dev/sda\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n",
		"three disks":       "answer-version=1\naction=dry-run\ndisks=/dev/sda /dev/sdb /dev/sdc\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n",
		"a partition":       "answer-version=1\naction=dry-run\ndisks=/dev/sda1\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n",
		"path escape":       "answer-version=1\naction=dry-run\ndisks=/dev/../etc/passwd\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n",
		"no credential":     "answer-version=1\naction=dry-run\ndisks=/dev/sda\n",
		"key with newline":  "answer-version=1\naction=dry-run\ndisks=/dev/sda\nadmin-ssh-key=not a key\n",
		"plain password":    "answer-version=1\naction=dry-run\ndisks=/dev/sda\nadmin-password-hash=hunter2\n",
		"a crypt hash":      "answer-version=1\naction=dry-run\ndisks=/dev/sda\nadmin-password-hash=$6$abc$def.ghi/JKL\n",
		"hash with a colon": "answer-version=1\naction=dry-run\ndisks=/dev/sda\nadmin-password-hash=$6$abc:def\n",
	}
	for name, text := range whole {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseAnswer(strings.NewReader(text)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestBeside(t *testing.T) {
	base := "answer-version=1\naction=beside\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n"
	if _, err := ParseAnswer(strings.NewReader(base + "beside-pool=/dev/sda2\nbeside-esp=/dev/sda1\n")); err != nil {
		t.Fatalf("control: %v", err)
	}
	for name, extra := range map[string]string{
		"no pool":        "beside-esp=/dev/sda1\n",
		"no esp":         "beside-pool=/dev/sda2\n",
		"same partition": "beside-pool=/dev/sda1\nbeside-esp=/dev/sda1\n",
		"a whole disk":   "beside-pool=/dev/sda\nbeside-esp=/dev/sda1\n",
		"names disks":    "beside-pool=/dev/sda2\nbeside-esp=/dev/sda1\ndisks=/dev/sda\n",
		"asks to wipe":   "beside-pool=/dev/sda2\nbeside-esp=/dev/sda1\nwipe=yes\n",
	} {
		if _, err := ParseAnswer(strings.NewReader(base + extra)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A-100: by serial, with the partition's number last, so a colon in a serial still parses
	for _, extra := range []string{
		"beside-pool=serial:S3Z9NB0K123456X:3\nbeside-esp=serial:S3Z9NB0K123456X:1\n",
		"beside-pool=serial:AB:12:2\nbeside-esp=/dev/sda1\n",
	} {
		if _, err := ParseAnswer(strings.NewReader(base + extra)); err != nil {
			t.Errorf("%q: %v", extra, err)
		}
	}
	for _, extra := range []string{
		"beside-pool=serial:S3Z9NB0K123456X\nbeside-esp=/dev/sda1\n",
		"beside-pool=serial:S3Z9NB0K123456X:0\nbeside-esp=/dev/sda1\n",
		"beside-pool=serial::2\nbeside-esp=/dev/sda1\n",
		"beside-pool=serial:A B:2\nbeside-esp=/dev/sda1\n",
	} {
		if _, err := ParseAnswer(strings.NewReader(base + extra)); err == nil {
			t.Errorf("%q: accepted", extra)
		}
	}
	install := "answer-version=1\naction=install\nwipe=yes\ndisks=/dev/sda\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n"
	if _, err := ParseAnswer(strings.NewReader(install + "beside-pool=/dev/sda2\n")); err == nil {
		t.Error("an install with beside-pool was accepted")
	}
}

func TestNetConfHasOneStoredForm(t *testing.T) {
	a, err := ParseAnswer(strings.NewReader(answerText("mgmt-port=mac:02:00:00:00:00:01",
		"mgmt-ipv4=192.0.2.10/24", "mgmt-gateway4=192.0.2.1",
		"mgmt-ipv6=2001:0DB8::0010/64", "mgmt-gateway6=FE80::1", "dns=192.0.2.53 2001:0db8::53")))
	if err != nil {
		t.Fatal(err)
	}
	want := "MGMT_PORT=mac:02:00:00:00:00:01\nMGMT_IPV4=192.0.2.10/24\nMGMT_GATEWAY4=192.0.2.1\n" +
		"MGMT_IPV6=2001:db8::10/64\nMGMT_GATEWAY6=fe80::1\nDNS=192.0.2.53 2001:db8::53\n"
	if got := a.NetConf(); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestArcCap(t *testing.T) {
	const mib, gib = int64(1) << 20, int64(1) << 30
	p := Platform{ArcDivisor: 8, ArcMinMiB: 256, ArcMaxMiB: 1024}
	for _, c := range []struct{ ram, want int64 }{
		{1 * gib, 256 * mib},   // Floor
		{2 * gib, 256 * mib},   // Exactly the floor
		{4 * gib, 512 * mib},   // Between
		{8 * gib, 1024 * mib},  // Exactly the ceiling
		{64 * gib, 1024 * mib}, // Ceiling
	} {
		if got := p.ArcMaxBytes(c.ram); got != c.want {
			t.Errorf("%d GiB: got %d, want %d", c.ram/gib, got, c.want)
		}
	}
}

func TestLoadPlatformRefusesBadValues(t *testing.T) {
	dir := t.TempDir()
	good := "ARC_RAM_DIVISOR=8\nARC_MIN_MIB=256\nARC_MAX_MIB=1024\nESP_MIB=512\nRESERVED_MIB=512\nMETRICS_QUOTA_MIB=512\nDISK_MIN_GIB=8\nDISK_WARN_GIB=32\n"
	path := filepath.Join(dir, "p.conf")
	if err := os.WriteFile(path, []byte(good), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPlatform(path); err != nil {
		t.Fatalf("control: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(good, "ARC_RAM_DIVISOR=8\n", "", 1),
		strings.Replace(good, "ARC_MIN_MIB=256", "ARC_MIN_MIB=lots", 1),
		strings.Replace(good, "ARC_MIN_MIB=256", "ARC_MIN_MIB=2048", 1),
	} {
		if err := os.WriteFile(path, []byte(bad), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPlatform(path); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

func TestConsoleOrderDecidesTheMenu(t *testing.T) {
	cases := []struct {
		serial  string
		display bool
		primary string
		want    string
	}{
		{"ttyS0,115200n8", true, "serial", "console=tty0 console=ttyS0,115200n8"},
		{"ttyS0,115200n8", true, "display", "console=ttyS0,115200n8 console=tty0"},
		{"ttyS1,9600", false, "serial", "console=ttyS1,9600"},
		{"", true, "display", "console=tty0"},
	}
	for _, c := range cases {
		if got := strings.Join(ConsoleArgs(c.serial, c.display, c.primary), " "); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

func TestOnlyATrialKeepsTheWatchdogThroughKexec(t *testing.T) {
	line := ZBMCmdline([]string{"console=tty0"}, 5, "iTCO_wdt.heartbeat=60")
	if strings.Contains(line, "stop_on_reboot") {
		t.Fatalf("a normal boot's boot menu must let kexec stop the watchdog: %s", line)
	}
	if !strings.Contains(line, "zbm.timeout=5") || !strings.Contains(line, "iTCO_wdt.heartbeat=60") {
		t.Fatal(line)
	}
	os := OSCmdline([]string{"console=tty0"}, 123)
	for _, want := range []string{"watchdog.handle_boot_enabled=0", "panic=10", "zfs.zfs_arc_max=123", "module.sig_enforce=1", "init_on_free=1", "memhp_default_state=online"} {
		if !strings.Contains(os, want) {
			t.Errorf("%s is missing from %s", want, os)
		}
	}
}

// Captured from OVMF, and in the shape efibootmgr 18 prints for a real board.
const bootList = `BootCurrent: 0002
Timeout: 0 seconds
BootOrder: 0003,0001,0002,0000,0004,0005
Boot0000* UiApp	FvVol(7cb8bdc9-f8eb-4f34-aaea-3ee4af6516a1)/FvFile(462caa21-7614-4503-836e-8ab6f4662331)
Boot0001* UEFI Misc Device	PciRoot(0x0)/Pci(0x1,0x2)/Pci(0x0,0x0)
Boot0002* Old system	HD(1,GPT,6ad7e6b6-2a4f-4e8e-9f09-111111111111,0x800,0x100000)/\EFI\BOOT\BOOTX64.EFI
Boot0003* UEFI PXEv4 (MAC:BC2411000001)	PciRoot(0x0)/Pci(0x1c,0x0)/Pci(0x0,0x0)/MAC(bc2411000001,1)/IPv4(0.0.0.00.0.0.0,0,0)
Boot0004* UEFI PXEv6 (MAC:BC2411000001)	PciRoot(0x0)/Pci(0x1c,0x0)/Pci(0x0,0x0)/MAC(bc2411000001,1)/IPv6([::]:<->[::]:,0,0)
Boot0005* UEFI HTTPv4 (MAC:BC2411000001)	PciRoot(0x0)/Pci(0x1c,0x0)/Pci(0x0,0x0)/MAC(bc2411000001,1)/IPv4(0.0.0.00.0.0.0,0,0)/Uri()
`

func TestBootOrderDropsNetworkBoot(t *testing.T) {
	entries, order := ParseBootEntries(bootList)
	if len(entries) != 6 || len(order) != 6 {
		t.Fatalf("read %d entries and %d in order", len(entries), len(order))
	}
	// Written by hand: ours first, then the rest in the firmware's order, with the three
	// network entries gone.
	want := "0007,0008,0001,0002,0000"
	if got := strings.Join(PlanBootOrder([]string{"0007", "0008"}, entries, order), ","); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	// The firmware's own label alone is enough, for a board with a shorter path.
	if !IsNetworkBoot(BootEntry{Label: "Realtek PXE B02 D00", Path: "BBS(128,,0x0)"}) {
		t.Error("a PXE entry was not recognised")
	}
	if IsNetworkBoot(BootEntry{Label: "Flintwall", Path: `HD(1,GPT,x,0x800,0x100000)/\EFI\ZBM\ZFSBOOTMENU.EFI`}) {
		t.Error("our own entry was taken for network boot")
	}
}

func TestSetArg(t *testing.T) {
	line := "console=tty0 zbm.timeout=5"
	if got := SetArg(line, "flintwall.pool", "123"); got != "console=tty0 zbm.timeout=5 flintwall.pool=123" {
		t.Error(got)
	}
	if got := SetArg("a=1 flintwall.pool=123 b=2", "flintwall.pool", "456"); got != "a=1 b=2 flintwall.pool=456" {
		t.Error(got)
	}
	if got := SetArg("a=1 flintwall.pool=123", "flintwall.pool", ""); got != "a=1" {
		t.Error(got)
	}
	if got := SetArg("flintwall.pool2=1", "flintwall.pool", ""); got != "flintwall.pool2=1" {
		t.Error("a longer key was taken for this one: " + got)
	}
	if got := GetArg("a=1 flintwall.watchdog=it87_wdt@abc", "flintwall.watchdog"); got != "it87_wdt@abc" {
		t.Error(got)
	}
	if got := GetArg("a=1", "flintwall.watchdog"); got != "" {
		t.Error(got)
	}
}

// smt off is the bare nosmt word added, and on is it gone, with every other word kept in order.
// The expected lines are written by hand. The kernel reads nosmt=force and mitigations=auto,nosmt
// as SMT off too, and a word that only starts the same, nosmtx, isn't one.
func TestSMTOnTheCommandLine(t *testing.T) {
	base := "console=ttyS0,115200n8 loglevel=5 zfs.zfs_arc_max=123 flintwall.pool=42"
	for _, c := range []struct {
		line string
		off  bool
	}{
		{base, false}, {base + " nosmt", true}, {"nosmt " + base, true}, {base + " nosmt=force", true},
		{base + " mitigations=auto,nosmt", true}, {base + " mitigations=auto", false}, {base + " nosmtx", false}, {"", false},
	} {
		if got := SMTOff(c.line); got != c.off {
			t.Errorf("SMTOff(%q) = %v, want %v", c.line, got, c.off)
		}
	}
	for _, c := range []struct {
		line string
		on   bool
		want string
	}{
		{base, false, base + " nosmt"},
		{base + " nosmt", false, base + " nosmt"},             // already off: nothing added twice
		{base + " nosmt=force", false, base + " nosmt=force"}, // already off, by force
		{base + " nosmt", true, base},
		{"nosmt " + base, true, base},
		{base + " nosmt=force nosmt", true, base},
		{base, true, base},
		{base + " nosmtx", true, base + " nosmtx"},
	} {
		got, err := SetSMT(c.line, c.on)
		if err != nil || got != c.want {
			t.Errorf("SetSMT(%q, %v) = %q, %v, want %q", c.line, c.on, got, err, c.want)
		}
		if err == nil && SMTOff(got) == c.on {
			t.Errorf("SetSMT(%q, %v) gave %q, which SMTOff reads the other way", c.line, c.on, got)
		}
	}
	// Removing mitigations=auto,nosmt would change more than SMT, so on is refused. The control:
	// mitigations= without nosmt is left as it is.
	if got, err := SetSMT(base+" mitigations=auto,nosmt", true); err == nil {
		t.Errorf("mitigations=auto,nosmt was taken for on: %q", got)
	}
	if got, err := SetSMT(base+" mitigations=auto nosmt", true); err != nil || got != base+" mitigations=auto" {
		t.Errorf("mitigations=auto: %q, %v", got, err)
	}
}

// Rebuilding the OS's command line, as changing consoles does, keeps SMT off. The control: a line
// with SMT on stays on, and nothing is added twice.
func TestConsoleKeepsSMT(t *testing.T) {
	fresh := OSCmdline([]string{"console=tty0", "console=ttyS0,115200n8"}, 123)
	if SMTOff(fresh) {
		t.Fatalf("a fresh command line has SMT off: %s", fresh)
	}
	old := "console=tty0 loglevel=5 flintwall.pool=42 nosmt"
	if got := KeepSMT(old, fresh); got != fresh+" nosmt" {
		t.Errorf("SMT off was lost or changed: %q", got)
	}
	if got := KeepSMT("console=tty0 mitigations=auto,nosmt", fresh); got != fresh+" mitigations=auto,nosmt" {
		t.Errorf("mitigations=auto,nosmt was lost: %q", got)
	}
	if got := KeepSMT("console=tty0 loglevel=5", fresh); got != fresh {
		t.Errorf("SMT on came back off: %q", got)
	}
	if got := KeepSMT(old, fresh+" nosmt"); got != fresh+" nosmt" {
		t.Errorf("nosmt twice: %q", got)
	}
}

// The hash is the same bytes the shell versions hash: each file as it is, then "|" and a newline. The
// expected value comes from running the shell's version by hand on these contents.
func TestBoardID(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{"board_vendor": "ACME\n", "board_name": "Board\n", "board_serial": "1\n", "product_uuid": "u\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want := "0b2a8f7aad29eedc"
	if got := BoardID(dir); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	if err := os.WriteFile(filepath.Join(dir, "board_name"), []byte("Other\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if BoardID(dir) == want {
		t.Fatal("a different board gave the same id")
	}
	if len(BoardID(t.TempDir())) != 16 {
		t.Fatal("a box with no SMBIOS should still give an id")
	}
}

func TestPartitionNames(t *testing.T) {
	for disk, want := range map[string]string{"/dev/sda": "/dev/sda2", "/dev/vdb": "/dev/vdb2", "/dev/nvme0n1": "/dev/nvme0n1p2", "/dev/mmcblk0": "/dev/mmcblk0p2", "/dev/xvda": "/dev/xvda2"} {
		if got := PartDevice(disk, 2); got != want {
			t.Errorf("%s: got %s, want %s", disk, got, want)
		}
	}
}

func TestPoolDisks(t *testing.T) {
	out := "zroot\t15G\t1G\t14G\t-\t-\t0%\t6%\t1.00x\tONLINE\t-\n" +
		"  mirror-0\t15G\t1G\t14G\t-\t-\t0%\t6%\t-\tONLINE\n" +
		"    /dev/sda2\t15G\t-\t-\t-\t-\t-\t-\t-\tONLINE\n" +
		"    /dev/nvme0n1p2\t15G\t-\t-\t-\t-\t-\t-\t-\tONLINE\n"
	if got := strings.Join(poolDisks(out), " "); got != "/dev/sda /dev/nvme0n1" {
		t.Fatal(got)
	}
}

func TestShadow(t *testing.T) {
	tmpl := "root:!::0:::::\nchrony:!::0:::::\n"
	got, err := ShadowWithRoot(tmpl, "$6$abc$def")
	if err != nil || got != "root:$6$abc$def::0:::::\nchrony:!::0:::::\n" {
		t.Fatalf("%q %v", got, err)
	}
	got, err = ShadowWithRoot(tmpl, "")
	if err != nil || !strings.HasPrefix(got, "root:*:") {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := ShadowWithRoot("chrony:!::0:::::\n", ""); err == nil {
		t.Fatal("a shadow with no root line was accepted")
	}
}

// fakeEFI builds the smallest PE file debug/pe will read, with a .cmdline section.
func fakeEFI(t *testing.T, sectionSize int, text string) []byte {
	t.Helper()
	var b bytes.Buffer
	b.Write([]byte{'M', 'Z'})
	b.Write(make([]byte, 0x3a))
	_ = binary.Write(&b, binary.LittleEndian, uint32(0x40)) // PE header offset
	b.WriteString("PE\x00\x00")
	_ = binary.Write(&b, binary.LittleEndian, uint16(0x8664)) // Machine
	_ = binary.Write(&b, binary.LittleEndian, uint16(1))      // Sections
	b.Write(make([]byte, 12))                                 // Timestamp, symbols
	_ = binary.Write(&b, binary.LittleEndian, uint16(0))      // Optional header size
	_ = binary.Write(&b, binary.LittleEndian, uint16(0x2))    // Characteristics
	name := [8]byte{'.', 'c', 'm', 'd', 'l', 'i', 'n', 'e'}
	b.Write(name[:])
	offset := uint32(b.Len() + 32)
	_ = binary.Write(&b, binary.LittleEndian, uint32(sectionSize)) // VirtualSize
	_ = binary.Write(&b, binary.LittleEndian, uint32(0x1000))      // VirtualAddress
	_ = binary.Write(&b, binary.LittleEndian, uint32(sectionSize)) // SizeOfRawData
	_ = binary.Write(&b, binary.LittleEndian, offset)              // PointerToRawData
	b.Write(make([]byte, 16))
	section := make([]byte, sectionSize)
	copy(section, text+strings.Repeat(" ", sectionSize-len(text)))
	b.Write(section)
	b.WriteString("TRAILER")
	return b.Bytes()
}

func TestEFICmdlineRoundTrip(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "in.efi")
	out := filepath.Join(dir, "out.efi")
	orig := fakeEFI(t, 64, "old line")
	if err := os.WriteFile(in, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := EFICmdline(in); err != nil || got != "old line" {
		t.Fatalf("control: %q %v", got, err)
	}
	if err := SetEFICmdline(in, out, "new line zbm.timeout=5"); err != nil {
		t.Fatal(err)
	}
	if got, err := EFICmdline(out); err != nil || got != "new line zbm.timeout=5" {
		t.Fatalf("%q %v", got, err)
	}
	after, _ := os.ReadFile(out)
	if len(after) != len(orig) || !bytes.HasSuffix(after, []byte("TRAILER")) {
		t.Fatal("anything outside the section must stay as it was")
	}
	if err := SetEFICmdline(in, out, strings.Repeat("x", 65)); err == nil {
		t.Fatal("a command line longer than the section was accepted")
	}
	if err := os.WriteFile(in, []byte("not an EFI file"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := SetEFICmdline(in, out, "x"); err == nil {
		t.Fatal("a file that isn't an EFI was accepted")
	}
}

func TestWizardBuildsAValidAnswer(t *testing.T) {
	script := strings.Join([]string{
		"/dev/nope",            // Refused: no such disk
		"/dev/sda /dev/sda",    // Refused: same disk twice
		"/dev/sda /dev/sdb",    // Accepted
		"",                     // Default serial
		"display",              // Menu on the display
		"601",                  // Refused: out of range
		"-1",                   // Accepted: waits for a key for ever
		"blink eth1",           // Blinks, then asks again
		"eth9",                 // Refused: no such port
		"eth1",                 // Accepted
		"192.0.2.0/24",         // Refused: network address
		"192.0.2.10/24",        // Accepted
		"192.0.2.1",            // Gateway
		"::ffff:192.0.2.10/96", // Refused: mapped
		"2001:0DB8::10/64",     // Accepted, stored compressed
		"FE80::1",              // Gateway
		"192.0.2.53 2001:DB8::53",
		"",           // Refused: a password is required
		"one", "two", // Don't match
		"secret", "secret", // Match
		"not a key", // Refused
		goodKey,     // Accepted
		"ERASE",
	}, "\n") + "\n"
	var blinked string
	var out bytes.Buffer
	w := &Wizard{
		In: bufio.NewReader(strings.NewReader(script)), Out: &out,
		Disks: func() []DiskInfo {
			return []DiskInfo{{Dev: "/dev/sda", Serial: "AAA111", Model: "Lab disk", Bytes: 32 << 30}, {Dev: "/dev/sdb", Bytes: 32 << 30}}
		},
		MinBytes: 8 << 30,
		Ports: func() []Port {
			return []Port{{Name: "eth0", MAC: "02:00:00:00:00:00"}, {Name: "eth1", MAC: "02:00:00:00:00:01", Link: true}}
		},
		Blink:    func(n string) { blinked = n },
		HidePass: func(bool) {},
		HashPass: func(string) (string, error) { return goodHash, nil },
	}
	a, yes, err := w.Run()
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if !yes {
		t.Fatal("ERASE should go on")
	}
	if blinked != "eth1" {
		t.Errorf("blinked %q", blinked)
	}
	if strings.Join(a.Disks, " ") != "/dev/sda /dev/sdb" || a.Primary != "display" || a.Serial != "ttyS0,115200n8" {
		t.Errorf("%+v", a)
	}
	if a.MgmtPort != "mac:02:00:00:00:00:01" || a.MgmtIPv4 != "192.0.2.10/24" || a.MgmtGateway4 != "192.0.2.1" {
		t.Errorf("%+v", a)
	}
	if a.MgmtIPv6 != "2001:db8::10/64" || a.MgmtGateway6 != "fe80::1" {
		t.Errorf("%+v", a)
	}
	if strings.Join(a.DNS, " ") != "192.0.2.53 2001:db8::53" {
		t.Errorf("%v", a.DNS)
	}
	if a.PasswordHash != goodHash || len(a.SSHKeys) != 1 {
		t.Errorf("%+v", a)
	}
	if !strings.Contains(out.String(), "A password is required") {
		t.Errorf("a blank password wasn't refused:\n%s", out.String())
	}
}

// A-131: a password always, and a key is as well as, never instead of
func TestWizardAlwaysAsksForAPassword(t *testing.T) {
	script := "/dev/sda\nnone\n\nnone\n\n\nsecret\nsecret\nnone\nERASE\n"
	var out bytes.Buffer
	w := &Wizard{
		In: bufio.NewReader(strings.NewReader(script)), Out: &out,
		Disks: func() []DiskInfo { return []DiskInfo{{Dev: "/dev/sda", Bytes: 32 << 30}} }, MinBytes: 8 << 30, Ports: func() []Port { return nil },
		Blink: func(string) {}, HidePass: func(bool) {},
		HashPass: func(string) (string, error) { return goodHash, nil },
	}
	a, yes, err := w.Run()
	if err != nil || !yes {
		t.Fatalf("yes=%v err=%v\n%s", yes, err, out.String())
	}
	if strings.Count(out.String(), "A password is required") != 2 {
		t.Errorf("two blank passwords should be refused twice:\n%s", out.String())
	}
	if a.PasswordHash != goodHash || len(a.SSHKeys) != 0 {
		t.Errorf("a password and no key: %+v", a)
	}
}

func TestAnswerNeedsAPassword(t *testing.T) {
	keyOnly := "answer-version=1\naction=dry-run\ndisks=/dev/sda\nadmin-ssh-key=" + goodKey + "\n"
	_, err := ParseAnswer(strings.NewReader(keyOnly))
	if err == nil || !strings.Contains(err.Error(), "admin-password-hash is required") {
		t.Errorf("a key with no password: %v", err)
	}
	for _, action := range []string{"install\nwipe=yes", "dry-run"} {
		passOnly := "answer-version=1\naction=" + action + "\ndisks=/dev/sda\nadmin-password-hash=" + goodHash + "\n"
		if _, err := ParseAnswer(strings.NewReader(passOnly)); err != nil {
			t.Errorf("control: a password with no key: %v", err)
		}
	}
	beside := "answer-version=1\naction=beside\nbeside-pool=/dev/sda2\nbeside-esp=/dev/sda1\nadmin-ssh-key=" + goodKey + "\n"
	if _, err := ParseAnswer(strings.NewReader(beside)); err == nil {
		t.Error("beside, with a key and no password, was accepted")
	}
}

func TestWizardStopsWithoutTheWord(t *testing.T) {
	script := "/dev/sda\nnone\n\nnone\nsecret\nsecret\n" + goodKey + "\nyes\n"
	w := &Wizard{
		In: bufio.NewReader(strings.NewReader(script)), Out: &bytes.Buffer{},
		Disks: func() []DiskInfo { return []DiskInfo{{Dev: "/dev/sda", Bytes: 32 << 30}} }, MinBytes: 8 << 30, Ports: func() []Port { return nil },
		Blink: func(string) {}, HidePass: func(bool) {},
		HashPass: func(string) (string, error) { return goodHash, nil },
	}
	if _, yes, err := w.Run(); err != nil || yes {
		t.Fatalf("yes=%v err=%v: only the word ERASE goes on", yes, err)
	}
}

func TestBlkid(t *testing.T) {
	out := `/dev/sda1: LABEL="FLINTWALL" UUID="75A9-C023" TYPE="vfat"
/dev/sda2: LABEL="zroot" UUID="123" TYPE="zfs_member"
/dev/sr0: LABEL="FLINTWALL" TYPE="iso9660"
/dev/sdb:
`
	got := parseBlkid(out)
	want := []Volume{{"/dev/sda1", "vfat"}, {"/dev/sda2", "zfs_member"}, {"/dev/sr0", "iso9660"}}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%+v, want %+v", got[i], want[i])
		}
	}
}

// writeBlock makes one disk in a fake /sys/block.
func writeBlock(t *testing.T, sys, name string, files map[string]string) {
	t.Helper()
	for f, v := range files {
		p := filepath.Join(sys, name, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// Each way the kernel reports a serial, as a real file of that kind reads.
func TestReadDisks(t *testing.T) {
	sys := t.TempDir()
	// An ATA disk's page: the header, then the serial, padded with spaces.
	writeBlock(t, sys, "sda", map[string]string{"size": "67108864\n", "removable": "0\n", "ro": "0\n",
		"device/vpd_pg80": "\x00\x80\x00\x14    S3Z9NB0K123456X ", "device/model": "Lab SSD 32G      \n", "device/vendor": "ATA     \n"})
	writeBlock(t, sys, "nvme0n1", map[string]string{"size": "134217728\n", "removable": "0\n", "ro": "0\n",
		"device/serial": "NVME-SERIAL-1       \n", "device/model": "Lab NVMe\n"})
	writeBlock(t, sys, "vda", map[string]string{"size": "67108864\n", "removable": "0\n", "ro": "0\n", "serial": "virtio-one\n"})
	// Nothing to read at all
	writeBlock(t, sys, "sdb", map[string]string{"size": "67108864\n", "removable": "1\n", "ro": "0\n"})
	// Not printable, and an inner space: neither is one anyone could use
	writeBlock(t, sys, "sdc", map[string]string{"size": "67108864\n", "device/vpd_pg80": "\x00\x80\x00\x04\x01\x02\x03\x04"})
	writeBlock(t, sys, "sdd", map[string]string{"size": "67108864\n", "device/vpd_pg80": "\x00\x80\x00\x03a b"})
	// A header claiming more than the file holds, and a page that isn't 0x80
	writeBlock(t, sys, "sde", map[string]string{"size": "67108864\n", "device/vpd_pg80": "\x00\x80\x00\xffSHORT"})
	writeBlock(t, sys, "sdf", map[string]string{"size": "67108864\n", "device/vpd_pg80": "\x00\x83\x00\x03abc"})
	// Not disks
	writeBlock(t, sys, "ram0", map[string]string{"size": "8192\n"})
	writeBlock(t, sys, "sr0", map[string]string{"size": "8192\n"})
	got := map[string]DiskInfo{}
	for _, d := range readDisks(sys) {
		got[d.Dev] = d
	}
	if len(got) != 8 {
		t.Fatalf("expected 8 disks, got %v", got)
	}
	want := map[string]string{"/dev/sda": "S3Z9NB0K123456X", "/dev/nvme0n1": "NVME-SERIAL-1", "/dev/vda": "virtio-one", "/dev/sdb": "",
		"/dev/sdc": "", "/dev/sdd": "", "/dev/sde": "SHORT", "/dev/sdf": ""}
	for dev, serial := range want {
		if got[dev].Serial != serial {
			t.Errorf("%s: serial %q, expected %q", dev, got[dev].Serial, serial)
		}
	}
	if d := got["/dev/sda"]; d.Model != "Lab SSD 32G" || d.Bytes != 32<<30 || d.Removable {
		t.Errorf("sda: %+v", d)
	}
	if !got["/dev/sdb"].Removable {
		t.Error("sdb is removable")
	}
}

func TestResolveDisks(t *testing.T) {
	const min = 8 << 30
	a := DiskInfo{Dev: "/dev/sda", Serial: "AAA", Model: "Lab A", Bytes: 32 << 30}
	b := DiskInfo{Dev: "/dev/sdb", Serial: "BBB", Model: "Lab B", Bytes: 32 << 30}
	stick := DiskInfo{Dev: "/dev/sdc", Serial: "STICK", Model: "Stick", Bytes: 16 << 30, Removable: true}
	small := DiskInfo{Dev: "/dev/sdd", Serial: "SMALL", Model: "Small", Bytes: 1 << 30}
	noSerial := DiskInfo{Dev: "/dev/sde", Model: "Blank", Bytes: 32 << 30}
	twinA := DiskInfo{Dev: "/dev/sdf", Serial: "TWIN", Model: "Twin", Bytes: 32 << 30}
	twinB := DiskInfo{Dev: "/dev/sdg", Serial: "TWIN", Model: "Twin", Bytes: 32 << 30}
	ro := DiskInfo{Dev: "/dev/sdh", Serial: "RO", Bytes: 32 << 30, ReadOnly: true}

	good := []struct {
		name    string
		want    []string
		disks   []DiskInfo
		console bool
		got     []string
	}{
		{"by serial, among two", []string{"serial:BBB"}, []DiskInfo{a, b}, false, []string{"/dev/sdb"}},
		{"a mirror by serial", []string{"serial:BBB", "serial:AAA"}, []DiskInfo{a, b}, false, []string{"/dev/sdb", "/dev/sda"}},
		{"a name, with one eligible", []string{"/dev/sda"}, []DiskInfo{a}, false, []string{"/dev/sda"}},
		{"a name, with a stick and a small disk beside it", []string{"/dev/sda"}, []DiskInfo{a, stick, small, ro}, false, []string{"/dev/sda"}},
		{"a name for a disk with no serial, alone", []string{"/dev/sde"}, []DiskInfo{noSerial, stick}, false, []string{"/dev/sde"}},
		{"by serial, with a blank one beside it", []string{"serial:AAA"}, []DiskInfo{a, noSerial}, false, []string{"/dev/sda"}},
		{"by serial, with twins beside it", []string{"serial:AAA"}, []DiskInfo{a, twinA, twinB}, false, []string{"/dev/sda"}},
		{"at the console, a name among many", []string{"/dev/sde"}, []DiskInfo{a, b, noSerial}, true, []string{"/dev/sde"}},
		{"at the console, one twin by name", []string{"/dev/sdf"}, []DiskInfo{twinA, twinB}, true, []string{"/dev/sdf"}},
	}
	for _, c := range good {
		got, err := ResolveDisks(c.want, c.disks, min, c.console)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
		} else if !slices.Equal(got, c.got) {
			t.Errorf("%s: got %v, expected %v", c.name, got, c.got)
		}
	}
	bad := []struct {
		name    string
		want    []string
		disks   []DiskInfo
		console bool
		says    string
	}{
		{"a name, with two eligible", []string{"/dev/sda"}, []DiskInfo{a, b}, false, "kernel name"},
		{"a mirror by names", []string{"/dev/sda", "/dev/sdb"}, []DiskInfo{a, b}, false, "kernel name"},
		{"a name, with a blank one beside it", []string{"/dev/sda"}, []DiskInfo{a, noSerial}, false, "kernel name"},
		{"a blank disk by name, with another beside it", []string{"/dev/sde"}, []DiskInfo{a, noSerial}, false, "kernel name"},
		{"a name that isn't the only eligible one", []string{"/dev/sdc"}, []DiskInfo{a, stick}, false, "isn't the one disk"},
		{"a wrong serial", []string{"serial:ZZZ"}, []DiskInfo{a, b}, false, "no disk has the serial"},
		{"a name that isn't here", []string{"/dev/sdz"}, []DiskInfo{a}, false, "isn't on this machine"},
		{"two with one serial", []string{"serial:TWIN"}, []DiskInfo{twinA, twinB}, false, "2 disks report"},
		{"two with one serial, at the console", []string{"serial:TWIN"}, []DiskInfo{twinA, twinB}, true, "2 disks report"},
		{"a removable disk by serial", []string{"serial:STICK"}, []DiskInfo{a, stick}, false, "removable"},
		{"a small disk by serial", []string{"serial:SMALL"}, []DiskInfo{a, small}, false, "under the 8 GiB"},
		{"a read-only disk by serial", []string{"serial:RO"}, []DiskInfo{a, ro}, false, "read-only"},
		{"a removable disk at the console", []string{"/dev/sdc"}, []DiskInfo{a, stick}, true, "removable"},
		{"one disk named twice", []string{"serial:AAA", "/dev/sda"}, []DiskInfo{a}, false, "named twice"},
		{"no disks", []string{"serial:AAA"}, nil, false, "lists no disks"},
	}
	for _, c := range bad {
		got, err := ResolveDisks(c.want, c.disks, min, c.console)
		if err == nil {
			t.Errorf("%s: chose %v", c.name, got)
			continue
		}
		if !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %q doesn't say %q", c.name, err, c.says)
		}
		// Each refusal lists every disk's serial, model and size, so the answer file can be put right from it.
		for _, d := range c.disks {
			for _, part := range []string{d.Dev, d.Serial, d.Model, fmt.Sprintf("%d GiB", d.Bytes>>30)} {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("%s: the refusal doesn't list %q: %s", c.name, part, err)
				}
			}
		}
	}
}

// A disk the kernel finds late must count, or the rule for a kernel name is no rule.
func TestSettledDisksSeesALateDisk(t *testing.T) {
	sys := t.TempDir()
	writeBlock(t, sys, "sda", map[string]string{"size": "67108864\n"})
	go func() {
		time.Sleep(400 * time.Millisecond)
		writeBlock(t, sys, "sdb", map[string]string{"size": "67108864\n"})
	}()
	if got := settledDisks(sys, 1*time.Second, 5*time.Second); len(got) != 2 {
		t.Errorf("settled on %v", got)
	}
	// A list that never settles still ends.
	start := time.Now()
	done := make(chan struct{})
	go func() {
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			case <-time.After(100 * time.Millisecond):
				writeBlock(t, sys, fmt.Sprintf("sdz%c", 'a'+i%26), map[string]string{"size": "1\n"})
			}
		}
	}()
	settledDisks(sys, time.Second, 700*time.Millisecond)
	close(done)
	if time.Since(start) > 3*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
}

// Whatever a file says, it can't claim someone chose at the console.
func TestAnAnswerFileCantClaimTheConsole(t *testing.T) {
	a, err := ParseAnswer(strings.NewReader("answer-version=1\naction=dry-run\ndisks=/dev/sda\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if a.ChosenAtConsole {
		t.Error("a file set ChosenAtConsole")
	}
	if _, err := ParseAnswer(strings.NewReader("answer-version=1\naction=dry-run\ndisks=/dev/sda\nchosen-at-console=yes\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n")); err == nil {
		t.Error("an unknown key was taken")
	}
	for _, bad := range []string{"serial:", "serial:a b", "serial:a\tb", "serial:\x7f", "serial"} {
		if _, err := ParseAnswer(strings.NewReader("answer-version=1\naction=dry-run\ndisks=" + bad + "\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n")); err == nil {
			t.Errorf("disks=%q was taken", bad)
		}
	}
	for _, good := range []string{"serial:S3Z9-NB0K_1.2", "serial:AAA serial:BBB"} {
		if _, err := ParseAnswer(strings.NewReader("answer-version=1\naction=dry-run\ndisks=" + good + "\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n")); err != nil {
			t.Errorf("disks=%q: %v", good, err)
		}
	}
}

// The wizard shows each disk's serial, model and size, and takes a serial or a name from that list.
func TestWizardShowsSerials(t *testing.T) {
	var out strings.Builder
	input := strings.Join([]string{"/dev/sdz", "serial:ZZZ", "/dev/sdb", "none", "", "serial", "none", "", "secret-pass", "secret-pass", "none", "no"}, "\n") + "\n"
	w := &Wizard{
		In: bufio.NewReader(strings.NewReader(input)), Out: &out,
		Disks: func() []DiskInfo {
			return []DiskInfo{{Dev: "/dev/sda", Serial: "AAA111", Model: "Lab disk", Bytes: 32 << 30}, {Dev: "/dev/sdb", Bytes: 64 << 30}}
		},
		MinBytes: 8 << 30,
		Ports:    func() []Port { return nil }, Blink: func(string) {}, HidePass: func(bool) {},
		HashPass: func(string) (string, error) { return goodHash, nil },
	}
	a, _, err := w.Run()
	if err != nil {
		t.Fatalf("%v, after:\n%s", err, out.String())
	}
	for _, want := range []string{"AAA111", "Lab disk", "32 GiB", "(no serial)", "64 GiB", "isn't on this machine", "no disk has the serial"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the wizard didn't show %q:\n%s", want, out.String())
		}
	}
	if !slices.Equal(a.Disks, []string{"/dev/sdb"}) || !a.ChosenAtConsole {
		t.Errorf("disks %v, console %v", a.Disks, a.ChosenAtConsole)
	}
}

// What fw-platform writes is what the core's own test feeds the real schema. So if either moves, one
// of the two fails. -update rewrites the files, for when the change is meant.
func TestFirstConfigFiles(t *testing.T) {
	admin := &FirstUser{Keys: []string{goldenKey}, Allowed: []string{"192.0.2.0/24", "2001:db8::/64"}, PasswordHash: goodHash}
	for _, c := range []struct {
		port, ipv6, file string
		user             *FirstUser
	}{
		{"eth1", "2001:db8::1/64", "first-config.json", nil}, {"none", "none", "first-config-none.json", nil},
		{"eth1", "none", "first-config-no-ipv6.json", nil}, {"eth1", "auto", "first-config-slaac.json", nil},
		{"eth1", "2001:db8::1/64", "first-config-user.json", admin},
		{"none", "none", "first-config-console-only.json", consoleOnlyUser(t)},
	} {
		got, err := FirstConfig(c.port, "fw-golden", c.ipv6, c.user)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join("testdata", c.file)
		if os.Getenv("UPDATE_FIRST_CONFIG") != "" {
			if err := os.WriteFile(path, got, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("%s has changed:\n%s", c.file, got)
		}
	}
	for _, bad := range [][2]string{{"", "fw"}, {"has space", "fw"}, {"../etc", "fw"}, {"waytoolonganinterfacename", "fw"}, {"eth1", ""}, {"eth1", "not a label"}, {"eth1", "-x"}} {
		if _, err := FirstConfig(bad[0], bad[1], "none", nil); err == nil {
			t.Errorf("took %q, %q", bad[0], bad[1])
		}
	}
	// A box with no management port opens nothing at all, but it has its user: the
	// console login needs it. The user is allowed from loopback only, so its key opens no door.
	none, _ := FirstConfig("none", "fw", "none", consoleOnlyUser(t))
	for _, word := range []string{"zone", "rule", "policy", "/ip/settings/interface", "192.0.2", "0.0.0.0/0", "::/0"} {
		if strings.Contains(string(none), word) {
			t.Errorf("no management port, and the config has %q:\n%s", word, none)
		}
	}
	for _, word := range []string{`"/system/user"`, `"/system/user/ssh-key"`, "127.0.0.0/8", "::1/128", "password-hash"} {
		if !strings.Contains(string(none), word) {
			t.Errorf("no management port, and the config lacks %q:\n%s", word, none)
		}
	}
	// The port's IPv6 is as the boot set it. Only the two that differ from the core's defaults need a row.
	for mode, want := range map[string]string{"none": `"disable-ipv6": true`, "auto": `"accept-ra": "2"`, "dhcp": "", "2001:db8::1/64": ""} {
		got, err := FirstConfig("eth1", "fw", mode, nil)
		if err != nil {
			t.Fatal(err)
		}
		has := strings.Contains(string(got), "/ipv6/settings/interface")
		if has != (want != "") || !strings.Contains(string(got), want) {
			t.Errorf("IPv6 %s:\n%s", mode, got)
		}
	}
}

// The user an install with no management port gets: from the password and key alone, allowed
// from loopback.
func consoleOnlyUser(t *testing.T) *FirstUser {
	t.Helper()
	u, err := FirstUserFrom("none", "none", goldenKey, goodHash)
	if err != nil || u == nil {
		t.Fatalf("no user for a console-only install: %v %v", u, err)
	}
	return u
}

// An ed25519 public key made for this test, with its private half thrown away.
const goldenKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAII8S/qt5WdidXY4gE9/Y59jmAHm5KUH3fPkVtkJ8OIRz operator@example"

// The first user's addresses come from the management port's, and it needs a key (A-460).
func TestFirstUserFrom(t *testing.T) {
	keys := "# the installer's keys\n" + goldenKey + "\n\n"
	for _, c := range []struct {
		v4, v6 string
		want   []string
	}{
		{"192.0.2.10/24", "2001:db8::10/64", []string{"192.0.2.0/24", "2001:db8::/64"}},
		{"dhcp", "auto", []string{"0.0.0.0/0", "::/0"}},
		{"198.51.100.7/30", "none", []string{"198.51.100.4/30"}},
		{"none", "dhcp", []string{"::/0"}},
		{"", "2001:DB8:0:1::5/64", []string{"2001:db8:0:1::/64"}},
	} {
		u, err := FirstUserFrom(c.v4, c.v6, keys, goodHash)
		if err != nil || u == nil {
			t.Fatalf("%s %s: %v %v", c.v4, c.v6, u, err)
		}
		if strings.Join(u.Allowed, " ") != strings.Join(c.want, " ") || len(u.Keys) != 1 || u.Keys[0] != goldenKey || u.PasswordHash != goodHash {
			t.Errorf("%s %s: %+v", c.v4, c.v6, u)
		}
	}
	// A password and no key is a user (A-460). Control: neither, or nowhere to log in from, is none.
	if u, err := FirstUserFrom("192.0.2.10/24", "none", "# no keys\n", goodHash); u == nil || err != nil || len(u.Keys) != 0 {
		t.Errorf("password only: %+v %v", u, err)
	}
	if u, err := FirstUserFrom("192.0.2.10/24", "none", "# no keys\n", ""); u != nil || err != nil {
		t.Errorf("neither: %+v %v", u, err)
	}
	if _, err := FirstUserFrom("192.0.2.10/24", "none", keys, "$6$abc$def"); err == nil {
		t.Error("took a crypt hash")
	}
	// No address to log in from still makes the user, from loopback alone: the console
	// takes the password whatever the allowed addresses say.
	if u, err := FirstUserFrom("none", "none", keys, goodHash); u == nil || err != nil || strings.Join(u.Allowed, " ") != "127.0.0.0/8 ::1/128" {
		t.Errorf("no address: %+v %v", u, err)
	}
	if u, err := FirstUserFrom("none", "none", "# no keys\n", ""); u != nil || err != nil {
		t.Errorf("control: no key, no password, no user: %+v %v", u, err)
	}
	if _, err := FirstUserFrom("192.0.2.10/24", "none", "not a key\n", goodHash); err == nil {
		t.Error("took a line that isn't a key")
	}
	if _, err := FirstUserFrom("192.0.2.300/24", "none", keys, goodHash); err == nil {
		t.Error("took a bad address")
	}
}

func TestResolvePartition(t *testing.T) {
	const min = 8 << 30
	a := DiskInfo{Dev: "/dev/sda", Serial: "AAA", Model: "Lab A", Bytes: 32 << 30}
	b := DiskInfo{Dev: "/dev/sdb", Serial: "BBB", Model: "Lab B", Bytes: 32 << 30}
	colon := DiskInfo{Dev: "/dev/sdc", Serial: "C:9", Model: "Lab C", Bytes: 32 << 30}
	nvme := DiskInfo{Dev: "/dev/nvme0n1", Serial: "NNN", Model: "Lab N", Bytes: 32 << 30}
	stick := DiskInfo{Dev: "/dev/sdd", Serial: "STICK", Model: "Stick", Bytes: 16 << 30, Removable: true}
	twinA := DiskInfo{Dev: "/dev/sdf", Serial: "TWIN", Bytes: 32 << 30}
	twinB := DiskInfo{Dev: "/dev/sdg", Serial: "TWIN", Bytes: 32 << 30}
	parts := map[string]bool{"/dev/sda1": true, "/dev/sda2": true, "/dev/sdb1": true, "/dev/sdb2": true, "/dev/sdc2": true,
		"/dev/nvme0n1p1": true, "/dev/sdd1": true, "/dev/sdf1": true}
	exists := func(p string) bool { return parts[p] }

	good := []struct {
		name, want string
		disks      []DiskInfo
		got        string
	}{
		{"by serial, among two", "serial:BBB:2", []DiskInfo{a, b}, "/dev/sdb2"},
		{"a serial with a colon in it", "serial:C:9:2", []DiskInfo{a, colon}, "/dev/sdc2"},
		{"nvme by serial", "serial:NNN:1", []DiskInfo{a, nvme}, "/dev/nvme0n1p1"},
		{"a name, on the one fixed disk", "/dev/sda2", []DiskInfo{a, stick}, "/dev/sda2"},
		{"nvme by name, alone", "/dev/nvme0n1p1", []DiskInfo{nvme}, "/dev/nvme0n1p1"},
		{"by serial, with twins beside it", "serial:AAA:1", []DiskInfo{a, twinA, twinB}, "/dev/sda1"},
	}
	for _, c := range good {
		got, err := ResolvePartition(c.want, c.disks, min, exists)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
		} else if got != c.got {
			t.Errorf("%s: got %s, expected %s", c.name, got, c.got)
		}
	}
	bad := []struct {
		name, want string
		disks      []DiskInfo
		says       string
	}{
		{"a name, with two fixed disks", "/dev/sda2", []DiskInfo{a, b}, "kernel name"},
		{"a name on the stick, beside the one fixed disk", "/dev/sdd1", []DiskInfo{a, stick}, "kernel name"},
		{"a name that isn't here", "/dev/sdz1", []DiskInfo{a}, "isn't on this machine"},
		{"a wrong serial", "serial:ZZZ:1", []DiskInfo{a, b}, "no disk has the serial"},
		{"a serial two disks report", "serial:TWIN:1", []DiskInfo{a, twinA, twinB}, "2 disks report"},
		{"a partition that isn't there", "serial:AAA:7", []DiskInfo{a, b}, "has no partition 7"},
		{"the stick, by serial", "serial:STICK:1", []DiskInfo{a, stick}, "removable"},
		{"a whole disk", "/dev/sda", []DiskInfo{a}, "not serial:<serial>:<partition>"},
	}
	for _, c := range bad {
		got, err := ResolvePartition(c.want, c.disks, min, exists)
		if err == nil {
			t.Errorf("%s: chose %s", c.name, got)
			continue
		}
		if !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %q doesn't say %q", c.name, err, c.says)
		}
		for _, d := range c.disks {
			if !strings.Contains(err.Error(), d.Dev) || !strings.Contains(err.Error(), d.Serial) {
				t.Errorf("%s: the refusal doesn't list %s: %s", c.name, d.Dev, err)
			}
		}
	}
}

func TestResolveAttach(t *testing.T) {
	const min = 8 << 30
	a := DiskInfo{Dev: "/dev/sda", Serial: "AAA", Model: "Lab A", Bytes: 32 << 30}
	b := DiskInfo{Dev: "/dev/sdb", Serial: "BBB", Model: "Lab B", Bytes: 32 << 30}
	c3 := DiskInfo{Dev: "/dev/sdc", Serial: "CCC", Model: "Lab C", Bytes: 32 << 30}
	stick := DiskInfo{Dev: "/dev/sdd", Serial: "STICK", Bytes: 16 << 30, Removable: true}
	small := DiskInfo{Dev: "/dev/sde", Serial: "SMALL", Bytes: 1 << 30}
	twinA := DiskInfo{Dev: "/dev/sdf", Serial: "TWIN", Bytes: 32 << 30}
	twinB := DiskInfo{Dev: "/dev/sdg", Serial: "TWIN", Bytes: 32 << 30}

	good := []struct {
		name, ex, nw string
		disks        []DiskInfo
		members      []string
		gotEx, gotNw string
	}{
		{"by names, one disk each way", "/dev/sda", "/dev/sdb", []DiskInfo{a, b, stick, small}, []string{"/dev/sda"}, "/dev/sda", "/dev/sdb"},
		{"by serials, among three", "serial:AAA", "serial:CCC", []DiskInfo{a, b, c3}, []string{"/dev/sda"}, "/dev/sda", "/dev/sdc"},
		{"the pool's by name, the new by serial, among three", "/dev/sda", "serial:BBB", []DiskInfo{a, b, c3}, []string{"/dev/sda"}, "/dev/sda", "/dev/sdb"},
		{"a mirror's member by serial", "serial:BBB", "serial:CCC", []DiskInfo{a, b, c3}, []string{"/dev/sda", "/dev/sdb"}, "/dev/sdb", "/dev/sdc"},
	}
	for _, c := range good {
		ex, nw, err := ResolveAttach(c.ex, c.nw, c.disks, c.members, min)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
		} else if ex != c.gotEx || nw != c.gotNw {
			t.Errorf("%s: got %s %s, expected %s %s", c.name, ex, nw, c.gotEx, c.gotNw)
		}
	}
	bad := []struct {
		name, ex, nw string
		disks        []DiskInfo
		members      []string
		says         string
	}{
		{"a new disk by name, with two free", "/dev/sda", "/dev/sdb", []DiskInfo{a, b, c3}, []string{"/dev/sda"}, "kernel name"},
		{"the pool's by name, as a mirror", "/dev/sda", "serial:CCC", []DiskInfo{a, b, c3}, []string{"/dev/sda", "/dev/sdb"}, "kernel name"},
		{"a wrong serial", "/dev/sda", "serial:ZZZ", []DiskInfo{a, b}, []string{"/dev/sda"}, "no disk has the serial"},
		{"a serial two disks report", "/dev/sda", "serial:TWIN", []DiskInfo{a, twinA, twinB}, []string{"/dev/sda"}, "2 disks report"},
		{"the pool's own disk, by serial", "/dev/sda", "serial:AAA", []DiskInfo{a, b}, []string{"/dev/sda"}, "already in the pool"},
		{"the pool's own disk, by name", "/dev/sda", "/dev/sda", []DiskInfo{a, b}, []string{"/dev/sda"}, "already in the pool"},
		{"a source not in the pool, by serial", "serial:BBB", "/dev/sda", []DiskInfo{a, b}, []string{"/dev/sda"}, "isn't in the pool"},
		{"a source that isn't here", "/dev/sdz", "/dev/sdb", []DiskInfo{a, b}, []string{"/dev/sda"}, "isn't on this machine"},
		{"the stick, by serial", "/dev/sda", "serial:STICK", []DiskInfo{a, stick}, []string{"/dev/sda"}, "removable"},
		{"a small disk, by serial", "/dev/sda", "serial:SMALL", []DiskInfo{a, small}, []string{"/dev/sda"}, "under the 8 GiB"},
		{"a partition", "/dev/sda", "/dev/sdb1", []DiskInfo{a, b}, []string{"/dev/sda"}, "not serial:<serial>"},
	}
	for _, c := range bad {
		ex, nw, err := ResolveAttach(c.ex, c.nw, c.disks, c.members, min)
		if err == nil {
			t.Errorf("%s: chose %s %s", c.name, ex, nw)
			continue
		}
		if !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %q doesn't say %q", c.name, err, c.says)
		}
		for _, d := range c.disks {
			if !strings.Contains(err.Error(), d.Dev) {
				t.Errorf("%s: the refusal doesn't list %s: %s", c.name, d.Dev, err)
			}
		}
	}
}

// EMMC (mmcblk) and Xen (xvd) disks name their partitions the way the installer expects,
// and sibling nodes that are not disks (boot areas) are still refused.
func TestEMMCDiskNames(t *testing.T) {
	for part, want := range map[string]string{"/dev/mmcblk0p3": "/dev/mmcblk0", "/dev/xvda2": "/dev/xvda", "/dev/nvme1n1p4": "/dev/nvme1n1"} {
		d, n, ok := diskOfPart(part)
		if !ok || d != want || n < 2 {
			t.Errorf("%s: %q %d %v", part, d, n, ok)
		}
	}
	for _, bad := range []string{"/dev/mmcblk0boot0", "/dev/mmcblk0rpmb", "/dev/mmcblk", "/dev/mmcblk0p"} {
		if diskRe.MatchString(bad) || partRe.MatchString(bad) {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestCheckDetachRefusesTheLastDisk(t *testing.T) {
	// The control: a mirror half detaches.
	if err := CheckDetach("/dev/sdb", []string{"/dev/sda", "/dev/sdb"}); err != nil {
		t.Errorf("a mirror half: %v", err)
	}
	err := CheckDetach("/dev/sda", []string{"/dev/sda"})
	if err == nil || !strings.Contains(err.Error(), "E-DISK-3") {
		t.Errorf("the only disk: %v", err)
	}
	if err := CheckDetach("/dev/sdz", []string{"/dev/sda", "/dev/sdb"}); err == nil || !strings.Contains(err.Error(), "isn't in the pool") {
		t.Errorf("a disk outside the pool: %v", err)
	}
}

func TestResolveMember(t *testing.T) {
	a := DiskInfo{Dev: "/dev/sda", Serial: "AAA", Bytes: 32 << 30}
	b := DiskInfo{Dev: "/dev/sdb", Serial: "BBB", Bytes: 32 << 30}
	c := DiskInfo{Dev: "/dev/sdc", Serial: "CCC", Bytes: 32 << 30}
	mirror := []string{"/dev/sda", "/dev/sdb"}
	if d, err := ResolveMember("serial:BBB", []DiskInfo{a, b, c}, mirror); err != nil || d != "/dev/sdb" {
		t.Errorf("by serial: %v %v", d, err)
	}
	if d, err := ResolveMember("/dev/sda", []DiskInfo{a, b}, []string{"/dev/sda"}); err != nil || d != "/dev/sda" {
		t.Errorf("a name, one disk: %v %v", d, err)
	}
	for name, c := range map[string]struct {
		want    string
		members []string
		says    string
	}{
		"a name, two disks":   {"/dev/sda", mirror, "kernel name"},
		"a serial outside":    {"serial:CCC", mirror, "isn't in the pool"},
		"a name outside":      {"/dev/sdc", []string{"/dev/sda"}, "isn't in the pool"},
		"a partition":         {"/dev/sda2", mirror, "not serial"},
		"a serial that isn't": {"serial:ZZZ", mirror, "no disk has the serial"},
	} {
		if d, err := ResolveMember(c.want, []DiskInfo{a, b, c3()}, c.members); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v %v", name, d, err)
		}
	}
}

func c3() DiskInfo { return DiskInfo{Dev: "/dev/sdc", Serial: "CCC", Bytes: 32 << 30} }
