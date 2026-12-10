package clockguard

// SetBootClock replaces where the guard reads the boot id and the boot clock (BootNow by default). It is for
// tests, so a result does not depend on the machine's own boot: the daemon never calls it.
func (g *Guard) SetBootClock(f func() (string, float64, bool)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.boot = f
}
