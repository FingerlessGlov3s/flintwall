//go:build !linux

package ra

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
)

// Off Linux, which is development only, radvd never runs.
type proc struct{}

func newProc(Options) Proc { return proc{} }

func (proc) Running() (int, bool)               { return 0, false }
func (proc) Start(string) error                 { return errors.New("radvd only runs on Linux") }
func (proc) Reload() error                      { return errors.New("radvd only runs on Linux") }
func (proc) Stop() error                        { return nil }
func (proc) Test(context.Context, string) error { return nil }

type counters struct{ out, inRS, inRA uint64 }

func readCounters(string) counters { return counters{} }

func ifaceExists(string) bool { return false }

func onInterface(string, netip.Prefix) bool { return false }

func (m *monitor) run(ctx context.Context, _ *slog.Logger) { <-ctx.Done() }

// default6 can't read a kernel off Linux.
func default6(uint32) (bool, string) { return false, "none" }
