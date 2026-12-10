//go:build !linux

package netdev

import "flintwall.org/flintwall/internal/iphone"

// iphoneTargets: there are no phones to ask after off Linux.
func (k *Kernel) iphoneTargets() ([]iphone.Target, error) { return nil, nil }
