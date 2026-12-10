//go:build !unix

package box

// lockAlarms has nothing to lock with where there is no flock: fw-update only runs on the box.
func (p Paths) lockAlarms() func() { return func() {} }
