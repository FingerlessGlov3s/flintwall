//go:build !linux

package sshd

import (
	"errors"
	"net/netip"
)

// sshd only runs on Linux here. Elsewhere, for unit tests, nothing is running.

func signalProcess(int, string) error { return errors.New("no processes to signal here") }

func alive(int) bool { return false }

func listening(map[int]bool) []string { return []string{} }

func sockets(map[int]bool) []Socket { return nil }

func canBind(netip.Addr) bool { return true }
