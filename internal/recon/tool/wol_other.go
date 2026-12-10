//go:build !linux

package tool

import (
	"errors"
	"net"
	"net/netip"
)

func isPerm(error) bool { return false }

func wolSendUDP(string, netip.AddrPort, []byte) error { return errors.New("sending needs Linux") }

func wolSendEthernet(string, net.HardwareAddr, []byte) error {
	return errors.New("sending needs Linux")
}
