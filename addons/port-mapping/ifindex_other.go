//go:build !linux

package main

import "net"

// ifIndex and listenSSDP off Linux, where only the tests run: Go's own lookups.
func ifIndex(name string) (int, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return ifi.Index, nil
}

func listenSSDP(network, ifname string, _ int, group *net.UDPAddr) (*net.UDPConn, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, err
	}
	return net.ListenMulticastUDP(network, ifi, group)
}
