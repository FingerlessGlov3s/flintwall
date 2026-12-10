//go:build !linux

package main

// dropPrivileges does nothing off Linux, where this is only built for development.
func dropPrivileges() error { return nil }
