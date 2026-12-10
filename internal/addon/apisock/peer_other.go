//go:build !linux

package apisock

import (
	"errors"
	"net"
)

func peerUID(net.Conn) (int, error) { return -1, errors.New("peer credentials need Linux") }

var chown func(string, int) error
