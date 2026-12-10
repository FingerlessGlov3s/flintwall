//go:build !linux

package lldp

import (
	"errors"
	"net"
)

// Open needs a Linux packet socket.
func Open(string) (Conn, error) { return nil, errors.New("LLDP needs Linux") }

// PhysicalPorts needs sysfs.
func PhysicalPorts() []string { return nil }

// ChassisMAC needs the permanent addresses of the ports.
func ChassisMAC() (net.HardwareAddr, error) { return nil, errors.New("LLDP needs Linux") }
