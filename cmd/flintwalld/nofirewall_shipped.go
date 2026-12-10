//go:build !flintwall_test

package main

import (
	"log/slog"
	"time"
)

// The shipped build has no way to run without its firewall (A-89). Asked to, it's an unknown flag, and
// the daemon stops at parsing its arguments, ahead of touching anything.
func noFirewallFlag() *bool { return new(bool) }

func warnNoFirewall(*slog.Logger, bool) {}

// The shipped build seals only to a real TPM.
func tpmSimulatorFlag() *string { return new(string) }

// The shipped build's chronyd always sets the clock.
func noClockFlag() *bool { return new(bool) }

// The shipped build's grace before clock-unsynced is fixed.
func clockUnsyncedFlag() *time.Duration { return new(time.Duration) }

// The shipped build always reads the kernel's own command line.
func cmdlineFileFlag(*string) {}
