//go:build !linux

package tool

import (
	"errors"
	"net"
	"net/netip"
)

const toolSlots = 4

func (s *Subsystem) routeByTable(netip.Addr, uint32) (uint32, func(), error) {
	return 0, nil, errors.New("routing tables need Linux")
}

func (s *Subsystem) sweepRules() {}

func interfaceMTU(name string) (int, error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return i.MTU, nil
}
