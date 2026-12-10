// Command fw-platform is the part of the platform that needs more care than a shell script can
// give: the installer, the answer file, and rewriting a boot menu's command line.
//
//	fw-platform auto                  the installer's entry point: an answer file, or the wizard
//	fw-platform wizard                ask the questions on this terminal, then install
//	fw-platform check-answer <file>   validate an answer file, and print what it means
//	fw-platform net-conf <file>       print the management settings an answer file gives
//	fw-platform arc-max               the ARC cap for this much RAM, in bytes
//	fw-platform efi-cmdline get <efi>
//	fw-platform efi-cmdline set <in.efi> <out.efi> <text...>
//	fw-platform boot-order-plan       print the BootOrder an install would set
//	fw-platform console <serial|none> <yes|no> <serial|display> <timeout>
//	fw-platform console-set serial=<port|none> speed= data-bits= parity= stop-bits= flow-control= display= primary= boot-menu= timeout=
//	                                  the consoles and the boot menu for the next boot, every key given; only what differs is written
//	fw-platform console-show          what the OS's command line and every boot menu hold now, as JSON
//	fw-platform watchdog-record <driver>|clear [board id]
//	fw-platform smt [on|off]          SMT at the next boot: print it, or set it (nosmt on the OS's command line)
//	fw-platform board-id
//	fw-platform disk-attach <existing> <new> [force]   each serial:<serial>, or a kernel name when only one disk could be meant
//	fw-platform partition-wipe <partition> force      zero a partition's first and last megabyte, as the wipe action does
//
// The core runs console-set and console-show for /system/console (A-2430), and disk-attach for /system/disk.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/espmount"
)

const dmiDir = "/sys/class/dmi/id"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "fw-platform:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: fw-platform auto|wizard|check-answer|net-conf|arc-max|disk-attach|disk-replace|disk-detach|partition-wipe|esp-status|sync-esp|efi-cmdline|boot-order-plan|console|console-set|console-show|watchdog-record|smt|board-id|disks|disk-attach|first-config")
	}
	switch a := args[1:]; args[0] {
	case "auto":
		return cmdAuto()
	case "wizard":
		return cmdWizard()
	case "check-answer", "net-conf":
		if len(a) != 1 {
			return errors.New("usage: fw-platform " + args[0] + " <file>")
		}
		ans, err := readAnswer(a[0])
		if err != nil {
			return err
		}
		if args[0] == "net-conf" {
			fmt.Print(ans.NetConf())
			return nil
		}
		printPlan(&ans)
		return nil
	case "arc-max":
		p, err := LoadPlatform(platformCfg)
		if err != nil {
			return err
		}
		ram, err := memTotalBytes()
		if err != nil {
			return err
		}
		fmt.Println(p.ArcMaxBytes(ram))
		return nil
	case "efi-cmdline":
		switch {
		case len(a) == 2 && a[0] == "get":
			text, err := EFICmdline(a[1])
			if err != nil {
				return err
			}
			fmt.Println(text)
			return nil
		case len(a) >= 4 && a[0] == "set":
			return SetEFICmdline(a[1], a[2], strings.Join(a[3:], " "))
		}
		return errors.New("usage: fw-platform efi-cmdline get <efi> | set <in> <out> <text...>")
	case "boot-order-plan":
		out, err := (&Log{w: os.Stdout}).Output("efibootmgr", "-v")
		if err != nil {
			return err
		}
		entries, order := ParseBootEntries(out)
		fmt.Println(strings.Join(PlanBootOrder(nil, entries, order), ","))
		return nil
	case "console":
		return cmdConsole(a)
	case "watchdog-record":
		return cmdWatchdogRecord(a)
	case "smt":
		return cmdSMT(a)
	case "console-set":
		return cmdConsoleSet(a)
	case "console-show":
		return cmdConsoleShow()
	case "board-id":
		fmt.Println(BoardID(dmiDir))
		return nil
	case "hash-password":
		// The password on standard input, one line, for an answer file's admin-password-hash.
		pass, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && pass == "" {
			return errors.New("hash-password reads the password from standard input")
		}
		h, err := hashPassword(strings.TrimRight(pass, "\r\n"))
		if err != nil {
			return err
		}
		fmt.Println(h)
		return nil
	case "first-config":
		if len(a) != 3 && len(a) != 6 && len(a) != 7 && len(a) != 9 && len(a) != 11 {
			return errors.New("usage: fw-platform first-config <management port's kernel name, or none> <hostname> <its MGMT_IPV6> [<its MGMT_IPV4> <the installer's keys file> <its password hash file> [<the kernel's command line> [<module-lock> <preload-modules> [<its MGMT_GATEWAY4> <its MGMT_GATEWAY6>]]]]")
		}
		var user *FirstUser
		if len(a) >= 6 {
			keys, err := os.ReadFile(a[4])
			if err != nil && !os.IsNotExist(err) {
				return err
			}
			hash, err := os.ReadFile(a[5])
			if err != nil && !os.IsNotExist(err) {
				return err
			}
			if user, err = FirstUserFrom(a[3], a[2], string(keys), string(hash)); err != nil {
				return err
			}
		}
		// The consoles this box was installed with are kept, as the install chose them (A-2431). The boot
		// menu's wait and whether it shows are read from its boot partition, if that can be read.
		var row *firstRow
		if len(a) >= 7 {
			var menu *MenuView
			if rep, err := readConsoleReport(&Log{w: io.Discard}); err == nil && len(rep.Menus) > 0 && len(rep.Unreadable) == 0 {
				menu = &rep.Menus[0]
			} else if err != nil {
				fmt.Fprintln(os.Stderr, "fw-platform: the boot menu's settings can't be read, so the first config leaves them at the defaults:", err)
			}
			row = ConsoleRow(a[6], menu, firstSerialPort("/sys"))
		}
		var settings *firstRow
		if len(a) >= 9 {
			var err error
			if settings, err = SettingsRow(a[7], a[8]); err != nil {
				return err
			}
		}
		extra := []*firstRow{settings}
		if len(a) == 11 {
			// The management port's static addresses and defaults as rows (A-5131).
			mgmt, err := MgmtRows(a[0], a[3], a[9], a[2], a[10])
			if err != nil {
				return err
			}
			extra = append(extra, mgmt...)
		}
		data, err := FirstConfigWith(a[0], a[1], a[2], user, row, extra...)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(data)
		return err
	case "disks":
		p, err := LoadPlatform(platformCfg)
		if err != nil {
			return err
		}
		fmt.Println(describeDisks(readDisks("/sys/block"), p.MinDiskGiB<<30))
		return nil
	case "disk-attach":
		if len(a) < 2 || len(a) > 3 || (len(a) == 3 && a[2] != "force") {
			return errors.New("usage: fw-platform disk-attach <existing> <new> [force]")
		}
		p, err := LoadPlatform(platformCfg)
		if err != nil {
			return err
		}
		l := NewLog("")
		members, err := poolMembers(l)
		if err != nil {
			return err
		}
		disks := readDisks("/sys/block")
		existing, newDisk, err := ResolveAttach(a[0], a[1], disks, poolDisks(members), p.MinDiskGiB<<30)
		if err != nil {
			return err
		}
		return attachDisk(l, p, Target{Disk: existing, Vdev: PartDevice(existing, 2), Present: true}, newDisk, len(a) == 3)
	case "partition-wipe":
		if len(a) != 2 || a[1] != "force" {
			return errors.New("usage: fw-platform partition-wipe <partition> force")
		}
		p, err := LoadPlatform(platformCfg)
		if err != nil {
			return err
		}
		l := NewLog("")
		members, err := poolMembers(l)
		if err != nil {
			return err
		}
		exists := func(part string) bool {
			_, err := os.Stat("/sys/class/block/" + filepath.Base(part))
			return err == nil
		}
		part, err := ResolvePartition(a[0], readDisks("/sys/block"), p.MinDiskGiB<<30, exists)
		if err != nil {
			return err
		}
		return wipePartition(l, part, poolDisks(members), poolParts(members))
	case "disk-replace":
		if len(a) < 2 || len(a) > 3 || (len(a) == 3 && a[2] != "force") {
			return errors.New("usage: fw-platform disk-replace <old> <new> [force]")
		}
		p, err := LoadPlatform(platformCfg)
		if err != nil {
			return err
		}
		l := NewLog("")
		members, err := poolMembers(l)
		if err != nil {
			return err
		}
		disks := readDisks("/sys/block")
		old, newDisk, err := ResolveReplace(a[0], a[1], disks, poolDisks(members), poolGUIDs(members), p.MinDiskGiB<<30)
		if err != nil {
			return err
		}
		return replaceDisk(l, p, old, newDisk, len(a) == 3)
	case "esp-status":
		// Its answer is JSON on stdout for the core to read, so the mounts it makes are not echoed there.
		return espStatus(&Log{w: io.Discard})
	case "retire-pending":
		// The core runs it before each boot partition reading: it acts only when a replace has finished.
		return retirePending(NewLog(""))
	case "sync-esp":
		return syncESP(NewLog(""))
	case "disk-detach":
		if len(a) != 1 {
			return errors.New("usage: fw-platform disk-detach <disk>")
		}
		l := NewLog("")
		members, err := poolMembers(l)
		if err != nil {
			return err
		}
		target, err := ResolveMemberTarget(a[0], readDisks("/sys/block"), poolDisks(members), poolGUIDs(members))
		if err != nil {
			return err
		}
		return detachDisk(l, target)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func readAnswer(path string) (Answer, error) {
	f, err := os.Open(path)
	if err != nil {
		return Answer{}, err
	}
	defer f.Close()
	return ParseAnswer(f)
}

func printPlan(a *Answer) {
	fmt.Printf("action:     %s\n", a.Action)
	if a.Action == "beside" {
		fmt.Printf("beside:     pool on %s, boot menu on %s\n", a.BesidePool, a.BesideESP)
	}
	layout := "single disk"
	if len(a.Disks) == 2 {
		layout = "mirror"
	}
	fmt.Printf("disks:      %s (%s)\n", strings.Join(a.Disks, " "), layout)
	fmt.Printf("hostname:   %s\n", a.Hostname)
	fmt.Printf("serial:     %q, display %v, boot menu on %s\n", a.Serial, a.Display, a.Primary)
	fmt.Printf("management: %q\n", a.MgmtPort)
	fmt.Printf("  ipv4:     %s via %q\n", a.MgmtIPv4, a.MgmtGateway4)
	fmt.Printf("  ipv6:     %s via %q\n", a.MgmtIPv6, a.MgmtGateway6)
	fmt.Printf("  dns:      %s\n", strings.Join(a.DNS, " "))
	fmt.Printf("ssh keys:   %d, password: %v\n", len(a.SSHKeys), a.PasswordHash != "")
}

// answerFile is where an answer file can be, on any FAT or ISO filesystem the installer can see.
// The path is fixed, so nothing else on a disk can be taken for one by accident.
const answerFile = "flintwall/answer.conf"

// findAnswer looks on every FAT and ISO filesystem blkid can see. It takes the first it finds, and
// says which, and refuses two that differ: a machine with two answers is a mistake.
func findAnswer() (data []byte, source string, err error) {
	dir := "/mnt/answer"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, "", err
	}
	out, _ := exec.Command("blkid").Output()
	for _, v := range parseBlkid(string(out)) {
		if v.Type != "vfat" && v.Type != "iso9660" {
			continue
		}
		opts := "ro"
		if v.Type == "vfat" {
			opts = espmount.Options(opts)
		}
		if err := exec.Command("mount", "-t", v.Type, "-o", opts, v.Dev, dir).Run(); err != nil {
			continue
		}
		found, readErr := os.ReadFile(filepath.Join(dir, answerFile))
		_ = exec.Command("umount", dir).Run()
		if readErr != nil {
			continue
		}
		if data != nil && string(data) != string(found) {
			return nil, "", fmt.Errorf("two different answer files: on %s and %s", source, v.Dev)
		}
		if data == nil {
			data, source = found, v.Dev
		}
	}
	return data, source, nil
}

// Volume is one line of blkid's output.
type Volume struct{ Dev, Type string }

func parseBlkid(out string) []Volume {
	var vols []Volume
	for _, line := range strings.Split(out, "\n") {
		dev, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		_, after, ok := strings.Cut(" "+rest, ` TYPE="`)
		if !ok {
			continue
		}
		fsType, _, _ := strings.Cut(after, `"`)
		vols = append(vols, Volume{Dev: dev, Type: fsType})
	}
	return vols
}

func newInstaller(a Answer) (*Installer, error) {
	p, err := LoadPlatform(platformCfg)
	if err != nil {
		return nil, err
	}
	version, err := os.ReadFile(filepath.Join(payloadDir, "VERSION"))
	if err != nil {
		return nil, err
	}
	return &Installer{
		Log: NewLog(logPath), Platform: p, Answer: a,
		RootTar: filepath.Join(payloadDir, "rootfs.tar"),
		ZBMEFI:  filepath.Join(payloadDir, "zfsbootmenu.efi"),
		Version: strings.TrimSpace(string(version)),
	}, nil
}

// cmdAuto is unattended if an answer file exists, and exits 3 if none does, so the installer's
// init starts the wizard on each console.
func cmdAuto() error {
	l := NewLog(logPath)
	// Disks are still being probed for a few seconds after the modules load.
	var data []byte
	var source string
	var err error
	for i := 0; i < 6 && data == nil; i++ {
		if data, source, err = findAnswer(); err != nil {
			return failUnattended(l, DefaultAnswer(), err)
		}
		if data == nil {
			time.Sleep(2 * time.Second)
		}
	}
	if data == nil {
		l.Say("no answer file found")
		os.Exit(3)
	}
	l.Say("answer file found on %s", source)
	answerSource = source
	a, err := ParseAnswer(strings.NewReader(string(data)))
	if err != nil {
		// on-failure counts if it was read before the mistake. The default is to stop and say why.
		return failUnattended(l, a, fmt.Errorf("the answer file is wrong, and nothing was changed: %w", err))
	}
	in, err := newInstaller(a)
	if err != nil {
		return failUnattended(l, a, err)
	}
	if err := startInstallerServices(l, &a); err != nil {
		l.Say("warning: %v", err)
	}
	if a.Action == "dry-run" {
		return dryRun(in)
	}
	l.Step("preflight")
	if err := in.Preflight(); err != nil {
		return failUnattended(l, a, fmt.Errorf("preflight failed, and nothing was changed: %w", err))
	}
	if err := in.Install(); err != nil {
		return failUnattended(l, a, fmt.Errorf("the install failed: %w", err))
	}
	l.Say("DONE")
	return finish(a.OnSuccess)
}

// startInstallerServices brings up what the answer asked for during the install itself: the
// management network, through the same script a boot uses, SSH for a box with no console, and a
// watchdog so a hang in here can't strand one.
func startInstallerServices(l *Log, a *Answer) error {
	if a.InstallerWatchdog {
		if err := l.Run("/usr/libexec/flintwall/installer-watchdog"); err != nil {
			return fmt.Errorf("no watchdog: %w", err)
		}
	}
	if a.MgmtPort == "" {
		return nil
	}
	if err := os.MkdirAll("/run/flintwall/ssh", 0o755); err != nil {
		return err
	}
	if err := os.WriteFile("/run/flintwall/net.conf", []byte(a.NetConf()), 0o644); err != nil {
		return err
	}
	if err := l.Run("/usr/libexec/flintwall/net-apply", "/run/flintwall/net.conf"); err != nil {
		return fmt.Errorf("management network: %w", err)
	}
	if a.InstallerSSH {
		keys := strings.Join(a.SSHKeys, "\n") + "\n"
		if err := os.WriteFile("/run/flintwall/ssh/authorized_keys", []byte(keys), 0o644); err != nil {
			return err
		}
		if err := l.Run("/usr/libexec/flintwall/installer-sshd"); err != nil {
			return fmt.Errorf("installer SSH: %w", err)
		}
	}
	return nil
}

// dryRun changes no disk, and always ends by rebooting. A one-shot boot of the installer then
// returns to whatever the machine normally boots.
func dryRun(in *Installer) error {
	l := in.Log
	l.Step("dry run: nothing on any disk will change")
	printPlan(&in.Answer)
	if err := in.Preflight(); err != nil {
		l.Say("dry run: preflight FAILED: %v", err)
	} else {
		l.Say("dry run: preflight passed")
	}
	deadline := time.Now().Add(time.Duration(in.Answer.HoldSeconds) * time.Second)
	l.Say("dry run: holding for %d s, or until /run/flintwall/dry-run-finish exists", in.Answer.HoldSeconds)
	for time.Now().Before(deadline) {
		if _, err := os.Stat("/run/flintwall/dry-run-finish"); err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	l.Say("dry run: rebooting")
	return finish("reboot")
}

// answerSource is the volume the answer file came from.
var answerSource string

// disarmAnswer removes a failed install's answer from a fixed disk's ESP. The firmware may list this
// installer's boot entry among its own, and reach it some later day when the normal entry fails. A
// wipe=yes left there would then run, unasked. Media that's plugged in on purpose keeps its file.
func disarmAnswer(l *Log, a Answer) {
	if a.Action != "install" || answerSource == "" {
		return
	}
	disk := strings.TrimRight(answerSource, "0123456789")
	if pNamed(disk) {
		disk = strings.TrimSuffix(disk, "p")
	}
	if diskRemovable(disk) || strings.HasPrefix(answerSource, "/dev/sr") {
		return
	}
	dir := "/mnt/answer"
	if err := exec.Command("mount", "-t", "vfat", "-o", espmount.Options(""), answerSource, dir).Run(); err != nil {
		l.Say("warning: couldn't reach the answer file on %s to remove it: %v", answerSource, err)
		return
	}
	defer exec.Command("umount", dir).Run() //nolint:errcheck // nothing more can be done here
	if err := os.Remove(filepath.Join(dir, answerFile)); err != nil {
		l.Say("warning: couldn't remove the answer file on %s: %v", answerSource, err)
		return
	}
	_ = exec.Command("sync").Run()
	l.Say("removed the answer file from %s, so it can't run again by accident", answerSource)
}

func failUnattended(l *Log, a Answer, err error) error {
	l.Say("FAILED: %v", err)
	disarmAnswer(l, a)
	if a.OnFailure == "reboot" {
		l.Say("rebooting, as on-failure=reboot says")
		return finish("reboot")
	}
	l.Say("stopped. Nothing else will happen: see the message above, then reboot by hand")
	for {
		time.Sleep(time.Hour)
	}
}

func finish(action string) error {
	_ = exec.Command("sync").Run()
	flag := "-f"
	if action == "poweroff" {
		return exec.Command("poweroff", flag).Run()
	}
	return exec.Command("reboot", flag).Run()
}

// cmdWizard runs on one console. The first console to answer owns the install: mkdir is atomic,
// so a second person on the other console is told, rather than racing them for the disk.
func cmdWizard() error {
	in := bufio.NewReader(os.Stdin)
	fmt.Print("\nFlintwall installer. Press Enter to install from this console: ")
	if _, err := in.ReadString('\n'); err != nil {
		return err
	}
	if err := os.MkdirAll("/run/flintwall", 0o755); err != nil {
		return err
	}
	release, held, err := takeWizardLock(wizardLockDir)
	if err != nil {
		return err
	}
	if !held {
		fmt.Println("The install is running on the other console.")
		// Not for ever: when that console stops, this one is offered the wizard again
		waitWizardLock(wizardLockDir, 2*time.Second)
		fmt.Println("The install on the other console has stopped.")
		return nil
	}
	defer release()
	p, err := LoadPlatform(platformCfg)
	if err != nil {
		return err
	}
	w := &Wizard{
		In: in, Out: os.Stdout, Disks: listDisks, MinBytes: p.MinDiskGiB << 30, Ports: listPorts, Blink: blinkPort,
		HidePass: hideInput, HashPass: hashPassword,
	}
	a, yes, err := w.Run()
	if err != nil {
		return err
	}
	if !yes {
		fmt.Println("Stopped. Nothing was changed.")
		return nil
	}
	installer, err := newInstaller(a)
	if err != nil {
		return err
	}
	installer.Log.Step("preflight")
	if err := installer.Preflight(); err != nil {
		installer.Log.Say("FAILED, and nothing was changed: %v", err)
		return err
	}
	if err := installer.Install(); err != nil {
		installer.Log.Say("FAILED: %v", err)
		return err
	}
	installer.Log.Say("DONE")
	fmt.Print("Press Enter to reboot: ")
	_, _ = in.ReadString('\n')
	return finish("reboot")
}

// cmdConsole changes the consoles for the next boot: the OS's command line, in its ZFS property,
// and the boot menu's, in the EFI file on every disk. It prints what takes effect when.
func cmdConsole(a []string) error {
	if len(a) != 4 {
		return errors.New("usage: fw-platform console <ttyS0,115200n8|none> <yes|no> <serial|display> <menu timeout>")
	}
	ans := DefaultAnswer()
	if a[0] != "none" {
		ans.Serial = a[0]
	} else {
		ans.Serial = ""
	}
	var err error
	if ans.Display, err = parseYesNo(a[1]); err != nil {
		return err
	}
	ans.Primary = a[2]
	if ans.BootMenuTimeout, err = strconv.Atoi(a[3]); err != nil {
		return err
	}
	if err := ans.validateConsoles(); err != nil {
		return err
	}
	p, err := LoadPlatform(platformCfg)
	if err != nil {
		return err
	}
	l := NewLog("")
	ram, err := memTotalBytes()
	if err != nil {
		return err
	}
	consoles := ConsoleArgs(ans.Serial, ans.Display, ans.Primary)
	old, err := l.Output("zfs", "get", "-H", "-o", "value", "org.zfsbootmenu:commandline", poolName+"/ROOT")
	if err != nil {
		return err
	}
	// As cmdSMT: with no command line property there is nothing to change, and a line written from
	// nothing would have no pool GUID.
	if old = strings.TrimSpace(old); old == "" || old == "-" {
		return fmt.Errorf("%s/ROOT has no org.zfsbootmenu:commandline, so there's no command line to change", poolName)
	}
	guid, record := GetArg(old, "flintwall.pool"), GetArg(old, "flintwall.watchdog")
	osLine := KeepSMT(old, SetArg(SetArg(OSCmdline(consoles, p.ArcMaxBytes(ram)), "flintwall.pool", guid), "flintwall.watchdog", record))
	if err := l.Run("zfs", "set", "org.zfsbootmenu:commandline="+osLine, poolName+"/ROOT"); err != nil {
		return err
	}
	zbmLine := SetArg(SetArg(ZBMCmdline(MenuConsoleArgs(ans.Serial, ans.Display, ans.Primary), ans.BootMenuTimeout, p.Heartbeats), "flintwall.pool", guid), "flintwall.watchdog", record)
	if err := rewriteBootMenus(l, func(string) string { return zbmLine }); err != nil {
		return err
	}
	fmt.Println("Takes effect at the next reboot: kernel messages, the boot menu, and which consoles offer a login.")
	return nil
}

// rewriteBootMenus changes the command line of our boot menu on every disk in the pool: the fallback
// path's file and the entry's. A file that isn't ours, such as another system's fallback path, is left alone.
func rewriteBootMenus(l *Log, change func(string) string) error {
	_, _, err := rewriteBootMenusFiles(l, false, change)
	return err
}

// watchdogDrivers is what a box can record. See image/modules.allow.
var watchdogDrivers = []string{"i6300esb", "iTCO_wdt", "sp5100_tco", "wdat_wdt", "it87_wdt", "w83627hf_wdt", "f71808e_wdt", "ipmi_watchdog"}

// cmdWatchdogRecord records the timer that passed, on both command lines, for every later boot to load
// only that one. It's what M10's self-test calls. "clear" removes the record. A board id can be given,
// for testing what another board's record does.
func cmdWatchdogRecord(a []string) error {
	if len(a) < 1 || len(a) > 2 {
		return errors.New("usage: fw-platform watchdog-record <driver>|clear [board id]")
	}
	record := ""
	if a[0] != "clear" {
		if !contains(watchdogDrivers, a[0]) {
			return fmt.Errorf("%q isn't a watchdog driver in the image: %s", a[0], strings.Join(watchdogDrivers, " "))
		}
		board := BoardID(dmiDir)
		if len(a) == 2 {
			board = a[1]
		}
		record = a[0] + "@" + board
	}
	l := NewLog("")
	old, err := l.Output("zfs", "get", "-H", "-o", "value", "org.zfsbootmenu:commandline", poolName+"/ROOT")
	if err != nil {
		return err
	}
	if old = strings.TrimSpace(old); old == "" || old == "-" {
		return fmt.Errorf("%s/ROOT has no org.zfsbootmenu:commandline, so there's no command line to record the timer in", poolName)
	}
	line := SetArg(old, "flintwall.watchdog", record)
	if err := l.Run("zfs", "set", "org.zfsbootmenu:commandline="+line, poolName+"/ROOT"); err != nil {
		return err
	}
	if err := rewriteBootMenus(l, func(s string) string { return SetArg(s, "flintwall.watchdog", record) }); err != nil {
		return err
	}
	fmt.Println("Takes effect at the next boot.")
	return nil
}

// cmdSMT prints whether SMT is on or off at the next boot, or sets it: the bare nosmt word on the
// OS's command line, in the property every boot environment inherits. The boot menu's own kernel
// runs nothing untrusted, so its line is left alone. The property is written only when the answer
// changes. This is what the core runs for /system/settings smt (A-452).
func cmdSMT(a []string) error {
	if len(a) > 1 || len(a) == 1 && a[0] != "on" && a[0] != "off" {
		return errors.New("usage: fw-platform smt [on|off]")
	}
	l := NewLog("")
	old, err := l.Output("zfs", "get", "-H", "-o", "value", "org.zfsbootmenu:commandline", poolName+"/ROOT")
	if err != nil {
		return err
	}
	old = strings.TrimSpace(old)
	if old == "" || old == "-" {
		return fmt.Errorf("%s/ROOT has no org.zfsbootmenu:commandline, so there's no command line to read or change", poolName)
	}
	state := map[bool]string{true: "off", false: "on"}[SMTOff(old)]
	if len(a) == 0 {
		fmt.Println(state)
		return nil
	}
	if state == a[0] {
		fmt.Printf("SMT is already %s at the next boot.\n", a[0])
		return nil
	}
	line, err := SetSMT(old, a[0] == "on")
	if err != nil {
		return err
	}
	if err := l.Run("zfs", "set", "org.zfsbootmenu:commandline="+line, poolName+"/ROOT"); err != nil {
		return err
	}
	fmt.Printf("SMT is %s from the next boot.\n", a[0])
	return nil
}

// poolGUIDs reads the numbers `zpool list -vHP` shows for members it has no path for, which is how a
// disk that has gone can be named.
func poolGUIDs(out string) []string {
	var guids []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 && guidTok.MatchString(f[0]) && !contains(guids, f[0]) {
			guids = append(guids, f[0])
		}
	}
	return guids
}

// diskHere says whether the kernel lists a whole disk now.
func diskHere(disk string) bool {
	_, err := os.Stat("/sys/block/" + filepath.Base(disk))
	return err == nil
}

// poolDisks reads the whole disks behind a pool from `zpool list -vHP`.
func poolDisks(out string) []string {
	var disks []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || !strings.HasPrefix(f[0], "/dev/") {
			continue
		}
		if disk := partDisk(f[0]); !contains(disks, disk) {
			disks = append(disks, disk)
		}
	}
	return disks
}

// partDisk is the whole disk a partition is on: /dev/sda2 to /dev/sda, /dev/nvme0n1p2 to /dev/nvme0n1.
func partDisk(part string) string {
	disk := strings.TrimRight(part, "0123456789")
	if strings.HasSuffix(disk, "p") && pNamed(part) {
		disk = strings.TrimSuffix(disk, "p")
	}
	return disk
}
