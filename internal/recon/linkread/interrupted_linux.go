//go:build linux

package linkread

import (
	"errors"

	"github.com/vishvananda/netlink"
)

func interrupted(err error) bool { return errors.Is(err, netlink.ErrDumpInterrupted) }
