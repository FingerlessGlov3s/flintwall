//go:build !linux

package netdev

// HeldPrefixes6 needs the kernel.
func (k *Kernel) HeldPrefixes6() ([]HeldPrefix, error) { return nil, errNotLinux }
