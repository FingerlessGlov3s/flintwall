//go:build flintwall_test

package main

import (
	"flag"
	"log/slog"
	"time"
)

// noFirewallFlag is only in a build with the flintwall_test tag, for the interface and routing tests,
// which would otherwise have a firewall in the way (A-89).
func noFirewallFlag() *bool {
	return flag.Bool("no-firewall", false, "run with no firewall at all. Only a test build has this, for the interface and routing tests")
}

// noClockFlag is only in a test build: chronyd in a test's namespace shares the machine's clock, so it
// must never set it.
func noClockFlag() *bool {
	return flag.Bool("ntp-no-clock", false, "chronyd never sets the clock. Only a test build has this")
}

// tpmSimulatorFlag is only in a test build: the master key sealed to a TPM simulator on a socket.
func tpmSimulatorFlag() *string {
	return flag.String("tpm-simulator", "", "seal the master key to the TPM simulator at host:port, its platform port the next. Only a test build has this")
}

func warnNoFirewall(log *slog.Logger, off bool) {
	if off {
		log.Warn("running with no firewall, as --no-firewall says. Nothing here filters traffic")
	}
}

// clockUnsyncedFlag is only in a test build: how long sources may go unanswered before clock-unsynced,
// which is 15 minutes on a box, shortened so a test can see it raised.
func clockUnsyncedFlag() *time.Duration {
	return flag.Duration("clock-unsynced-after", 0, "grace before the clock-unsynced alarm. Only a test build has this")
}

// cmdlineFileFlag is only in a test build: the kernel's command line read from a file, for the
// console-missing alarm and the reboot-pending status.
func cmdlineFileFlag(dst *string) {
	flag.StringVar(dst, "cmdline-file", "", "read the kernel's command line from this file instead of /proc/cmdline. Only a test build has this")
}
