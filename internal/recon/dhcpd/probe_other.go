//go:build !linux

package dhcpd

import "errors"

func ProbeRouter(string, string) (bool, error) {
	return false, errors.New("neighbour discovery needs Linux")
}
