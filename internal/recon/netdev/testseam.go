package netdev

// IgnoreLiveDefaults makes the kernel's own default routes read as none, so what a pass wants does not
// depend on the machine it runs on: a hosted CI runner's DHCP default route would otherwise pin its
// interface as a WAN. It is for tests that compare what the config wants with a recording; the daemon never
// calls it. Call it before the kernel is used.
func (k *Kernel) IgnoreLiveDefaults() { k.noLiveDefaults = true }
