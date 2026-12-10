//go:build !linux

package masterkey

// Device finds no TPM off Linux.
func Device(path string) OpenTPM { return nil }

// Advertised is false off Linux.
func Advertised() bool { return false }
