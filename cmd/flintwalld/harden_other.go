//go:build !linux

package main

// hardenProcess does nothing off Linux, which is development only.
func hardenProcess() error { return nil }
