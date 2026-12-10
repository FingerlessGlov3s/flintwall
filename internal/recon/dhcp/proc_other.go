//go:build !linux

package dhcp

import (
	"context"
	"errors"
)

type proc struct{}

func newProc(Options) Proc { return proc{} }

func (proc) Running(string) (int, bool) { return 0, false }
func (proc) Start(Instance) error       { return errors.New("dhcpcd only runs on Linux") }
func (proc) Stop(string) error          { return nil }
func (proc) Control(context.Context, int, string, string) error {
	return errors.New("dhcpcd only runs on Linux")
}
func (proc) HasIface(string) bool                    { return false }
func (proc) IfIndex(string) int                      { return 0 }
func (proc) StartedOn(string) int                    { return 0 }
func (proc) Defaults() map[string]bool               { return map[string]bool{} }
func (proc) ReadLog(string, int64) ([]string, int64) { return nil, 0 }
func (proc) LeaseFile(string, int) []byte            { return nil }
func (proc) WriteDUID(string) error                  { return nil }
func (proc) ReadDUID() string                        { return "" }
func (proc) Quiet(string)                            {}
