//go:build !linux

package dns

import (
	"errors"
	"net/netip"
)

var heldAddrs = func() (map[netip.Addr]bool, error) { return nil, errors.New("the kernel's addresses can't be read here") }
