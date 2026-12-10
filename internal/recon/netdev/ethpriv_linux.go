//go:build linux

package netdev

import (
	"errors"
	"unsafe"
)

// ethtool commands and the string set of the private flags, from ethtool.h.
const (
	ethtoolGPFlags = 0x27
	ethtoolSPFlags = 0x28
	ethSSPrivFlags = 2
)

// ioctlPriv is a port's private flags through the ethtool ioctl, with the kernel's own words for a
// refusal.
func ioctlPriv(name string) privIO {
	text := func(err error) error { return errors.New(errText(err)) }
	return privIO{
		names: func() ([]string, error) {
			n, err := stringSet(name, ethSSPrivFlags)
			if err != nil {
				return nil, text(err)
			}
			return n, nil
		},
		get: func() (uint32, error) {
			v := [2]uint32{ethtoolGPFlags}
			if err := ethtoolCall(name, unsafe.Pointer(&v)); err != nil {
				return 0, text(err)
			}
			return v[1], nil
		},
		set: func(w uint32) error {
			v := [2]uint32{ethtoolSPFlags, w}
			if err := ethtoolCall(name, unsafe.Pointer(&v)); err != nil {
				return text(err)
			}
			return nil
		},
	}
}
