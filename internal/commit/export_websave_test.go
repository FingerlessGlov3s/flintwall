package commit

// SetWebSessionHooks points the saved web sessions at a test's file, boot id and boot clock, and returns what puts
// them back. Only for tests.
func SetWebSessionHooks(file string, boot func() string, clock func() (float64, error)) func() {
	of, ob, oc := WebSessionsFile, bootID, bootClock
	WebSessionsFile, bootID, bootClock = file, boot, clock
	return func() { WebSessionsFile, bootID, bootClock = of, ob, oc }
}
