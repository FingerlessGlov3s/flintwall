//go:build !linux

package snmpd

import (
	"errors"
	"os"
)

func makePipe(string) (*os.File, error) { return nil, errors.New("a pipe for snmpd's log needs Linux") }
