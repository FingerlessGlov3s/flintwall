//go:build !linux

package ppp

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"time"
)

var errNotLinux = errors.New("PPP needs Linux")

type otherOS struct{}

func newOS(*slog.Logger) OS { return otherOS{} }

func (otherOS) Start(string, []string, []byte, []*os.File) (int, func() int, error) {
	return 0, nil, errNotLinux
}
func (otherOS) Alive(int, string, string) bool       { return false }
func (otherOS) Signal(int, string)                   {}
func (otherOS) Link(string) LinkState                { return LinkState{} }
func (otherOS) Sysctl(string, string) error          { return errNotLinux }
func (otherOS) VLANPriority(string, int) error       { return nil }
func (otherOS) PPPoESessions() map[string]int        { return map[string]int{} }
func (otherOS) ReadFile(name string) ([]byte, error) { return os.ReadFile(name) }

// Scan needs Linux.
func Scan(context.Context, string, time.Duration) ([]map[string]any, bool, error) {
	return nil, false, errNotLinux
}

// TestMTU needs Linux.
func TestMTU(context.Context, string, string, int) (map[string]any, error) { return nil, errNotLinux }

// SwapSessionID turns /proc/net/pppoe's printed id into the session's number.
func SwapSessionID(raw uint32) uint16 { return uint16(raw>>8&0xff) | uint16(raw&0xff)<<8 }

func (otherOS) WatchLink(string, func()) func() { return func() {} }
