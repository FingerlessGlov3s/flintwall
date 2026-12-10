//go:build !linux

package ha

import (
	"context"
	"net/netip"
)

// AnnounceVIPs sends nothing off Linux.
func AnnounceVIPs(context.Context, string, []netip.Addr) (int, error) { return 0, nil }
