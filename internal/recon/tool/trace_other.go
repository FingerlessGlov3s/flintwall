//go:build !linux

package tool

import "errors"

func probeFor(traceSpec) (prober, error) { return nil, errors.New("traceroute needs Linux") }
