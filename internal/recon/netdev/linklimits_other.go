//go:build !linux

package netdev

// LinkMTUs needs the kernel.
func (k *Kernel) LinkMTUs(string) (mtu, max int, ok bool) { return 0, 0, false }
