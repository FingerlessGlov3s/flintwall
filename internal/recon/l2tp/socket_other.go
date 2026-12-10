//go:build !linux

// Package l2tp dials /interface/l2tp-client's tunnels. It needs Linux's L2TP, so off Linux,
// which is development only, it refuses.
package l2tp

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"

	"flintwall.org/flintwall/internal/recon/ppp"
)

// Dialer refuses off Linux.
type Dialer struct {
	Resolve    func(ctx context.Context, host string) ([]netip.Addr, error)
	Kick       func(cause string)
	RouteReady func(dst netip.Addr, strict bool) bool
}

// New returns a dialer.
func New(*slog.Logger) *Dialer { return &Dialer{} }

// Dial refuses.
func (d *Dialer) Dial(context.Context, *ppp.Spec, func(k, v string)) ([]string, []*os.File, func(string), error) {
	return nil, nil, nil, errors.New("L2TP needs Linux")
}

// Stats has nothing.
func (d *Dialer) Stats(string) map[string]any { return map[string]any{} }

// HostRoute needs Linux.
func HostRoute(netip.Addr) bool { return false }

// UnderlayReady needs Linux.
func UnderlayReady(netip.Addr, bool) bool { return false }
