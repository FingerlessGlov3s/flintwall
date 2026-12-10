//go:build !linux

package main

func setuidRun() bool { return false }

func dropPrivileges() error { return nil }
