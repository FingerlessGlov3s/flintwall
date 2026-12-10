//go:build !linux

package clock

import (
	"errors"
	"time"
)

type realSys struct{ rtcDev string }

var errOS = errors.New("the kernel's clock is read on Linux only")

func (realSys) Adjtimex() (Adj, error)  { return Adj{}, errOS }
func (realSys) SetTime(time.Time) error { return errOS }
func (realSys) RTCSet(time.Time) error  { return errOS }
