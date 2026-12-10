//go:build !linux

package netdev

import (
	"context"
	"errors"

	"flintwall.org/flintwall/internal/recon"
)

// Everything here needs Linux. Planning is pure, and it and its tests run anywhere.
var errNotLinux = errors.New("this needs Linux")

func (s *Links) Actual(context.Context) (recon.State, error)        { return nil, errNotLinux }
func (s *Links) Apply(context.Context, []recon.Op) error            { return errNotLinux }
func (s *WireGuard) Actual(context.Context) (recon.State, error)    { return nil, errNotLinux }
func (s *WireGuard) Apply(context.Context, []recon.Op) error        { return errNotLinux }
func (s *Addresses) Actual(context.Context) (recon.State, error)    { return nil, errNotLinux }
func (s *Addresses) Apply(context.Context, []recon.Op) error        { return errNotLinux }
func (s *Neighbours) Actual(context.Context) (recon.State, error)   { return nil, errNotLinux }
func (s *Neighbours) Apply(context.Context, []recon.Op) error       { return errNotLinux }
func (s *SysctlGlobal) Actual(context.Context) (recon.State, error) { return nil, errNotLinux }
func (s *SysctlGlobal) Apply(context.Context, []recon.Op) error     { return errNotLinux }
func (s *SysctlIf) Actual(context.Context) (recon.State, error)     { return nil, errNotLinux }
func (s *SysctlIf) Apply(context.Context, []recon.Op) error         { return errNotLinux }
func (s *Forwarding) Actual(context.Context) (recon.State, error)   { return nil, errNotLinux }
func (s *Forwarding) Apply(context.Context, []recon.Op) error       { return errNotLinux }
func (s *Routes) Actual(context.Context) (recon.State, error)       { return nil, errNotLinux }
func (s *Routes) Apply(context.Context, []recon.Op) error           { return errNotLinux }
func (s *Rules) Actual(context.Context) (recon.State, error)        { return nil, errNotLinux }
func (s *Rules) Apply(context.Context, []recon.Op) error            { return errNotLinux }
func (s *Nexthops) Actual(context.Context) (recon.State, error)     { return nil, errNotLinux }
func (s *Nexthops) Apply(context.Context, []recon.Op) error         { return errNotLinux }
func (k *Kernel) refreshDefaults(func(string) bool) dynamicDefaults                  { return nil }
func runProbe(context.Context, CheckSpec) ProbeResult               { return ProbeResult{Err: "this needs Linux"} }
func flushKiller() flushKill                                        { return nil }
func flushMover() flushMove                                         { return nil }

func (s *Routes) recentRead(context.Context) (*RoutesActual, error) { return nil, errNotLinux }
func (s *Routes) verifyRead(context.Context) (*RoutesActual, error) { return nil, errNotLinux }
