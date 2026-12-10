//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/efi"
)

func newUpdater() (*box.Updater, error) {
	p := testPaths(box.Defaults)
	core := box.SocketCore{Socket: "/run/flintwall/api.sock"}
	runner := bootenv.Runner(bootenv.ExecRunner)
	lg := log.New(os.Stderr, "fw-update: ", 0)
	return &box.Updater{
		P: p, ZFS: &bootenv.CmdZFS{Run: runner}, FW: efi.CmdFirmware{Run: efi.Runner(runner)}, Core: core,
		Now: time.Now, Arch: box.Arch(), Log: lg.Printf,
		Sys:     &box.LinuxSystem{P: p, Run: runner, Core: core},
		Console: &box.LinuxConsole{In: os.Stdin, Out: os.Stderr, Consoles: "/proc/consoles", Dev: "/dev", Timeout: 2 * time.Minute},
	}, nil
}

func runTrial(ctx context.Context, u *box.Updater, out io.Writer) error {
	wd := &box.LinuxWatchdog{P: u.P, Board: u.Sys.BoardID()}
	pr := &box.LinuxProbe{P: u.P, Run: bootenv.ExecRunner, Core: u.Core}
	d, err := u.Trial(ctx, wd, pr, time.Sleep)
	if errors.Is(err, box.ErrNotTrial) {
		fmt.Fprintln(out, "not a trial")
		return nil
	}
	if errors.Is(err, box.ErrNotThroughTrial) {
		fmt.Fprintln(out, err)
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s: %s\n", d.Action, d.Reason)
	return nil
}

// runSelfTest is `fw-update self-test`: the board self-test, which reboots the box (selftestrun.go).
// It needs -yes, so a typed command cannot start it by accident.
func runSelfTest(ctx context.Context, u *box.Updater, a []string, out io.Writer) error {
	if len(a) >= 1 && a[0] == "accept" {
		return runSelfTestAccept(u, a[1:], out)
	}
	if len(a) != 1 || a[0] != "-yes" {
		return errors.New("usage: fw-update self-test -yes   (it reboots the box, once to prove BootNext and again for each timer that resets it)")
	}
	fmt.Fprintln(out, "self-test: the box will reboot now")
	return u.SelfTestStart(ctx)
}

// selfTestContinue is the boot's side of the self-test: at every boot, before the report.
func selfTestContinue(ctx context.Context, u *box.Updater) error {
	recordWatchdog(u)
	_, err := u.SelfTestContinue(ctx, &box.LinuxTimers{P: u.P}, time.Sleep)
	return err
}

// recordWatchdog gives the updater the way to keep a watchdog driver for this board.
func recordWatchdog(u *box.Updater) {
	u.Record = func(driver string) error {
		out, err := exec.Command("/usr/sbin/fw-platform", "watchdog-record", driver, u.Sys.BoardID()).CombinedOutput()
		if err != nil {
			return fmt.Errorf("recording the watchdog: %v: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
}

// runSelfTestAccept is `fw-update self-test accept <driver> [by]`: it accepts a watchdog timer that
// resets the board but cannot say so, after two self-tests saw it do that (A-2375). The core audits
// the action it runs this from.
func runSelfTestAccept(u *box.Updater, a []string, out io.Writer) error {
	if len(a) < 1 || len(a) > 2 {
		return errors.New("usage: fw-update self-test accept <driver> [by]")
	}
	by := "console"
	if len(a) == 2 {
		by = a[1]
	}
	recordWatchdog(u)
	if err := u.SelfTestAccept(a[0], by); err != nil {
		return err
	}
	fmt.Fprintf(out, "%s accepted as this board's watchdog\n", a[0])
	return nil
}
