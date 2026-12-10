//go:build !linux

package dhcpd

import (
	"context"
	"errors"
)

type proc struct {
	family int
	o      *Options
}

func newProc(family int, o *Options, _ func()) *proc { return &proc{family: family, o: o} }

func (p *proc) confPath() string                    { return "" }
func (p *proc) running() (int, bool)                { return 0, false }
func (p *proc) check(context.Context, string) error { return errors.New("Kea runs on Linux only") }
func (p *proc) start(context.Context) error         { return errors.New("Kea runs on Linux only") }
func (p *proc) stop() error                         { return nil }
