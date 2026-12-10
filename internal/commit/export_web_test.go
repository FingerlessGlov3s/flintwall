package commit

// HoldWebChecks takes n of the password-check places and returns what gives them back, so a test can
// see what a login does when the checks are busy.
func HoldWebChecks(e *Engine, n int) func() {
	e.web.init()
	for i := 0; i < n; i++ {
		e.web.sem <- struct{}{}
	}
	return func() {
		for i := 0; i < n; i++ {
			<-e.web.sem
		}
	}
}
