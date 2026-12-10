//go:build !linux

package chrony

import "net/netip"

// routeSig needs Linux's route lookups.
func routeSig([]netip.Addr, bool) string { return "" }
