//go:build !linux

package relay

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
)

func readAddrs() map[string][]netip.Prefix { return nil }

var errLinux = errors.New("the relays run on Linux only")

func run4(_ context.Context, _ Model, _ *Counters, _ *slog.Logger, ready chan<- error) error {
	ready <- errLinux
	return errLinux
}

func run6(_ context.Context, _ Model, _ *Counters, _ *slog.Logger, _ *routes, ready chan<- error) error {
	ready <- errLinux
	return errLinux
}

func kernelInstall(netip.Prefix, netip.Addr, string, bool) error { return errLinux }
func kernelConflict(netip.Prefix) error                          { return errLinux }
