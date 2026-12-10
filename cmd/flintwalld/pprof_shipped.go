//go:build !flintwall_test

package main

import "log/slog"

// The shipped build has no profiler: --pprof-listen is an unknown flag there.
func pprofFlag() *string { return new(string) }

func startPprof(*slog.Logger, string) error { return nil }
