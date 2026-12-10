//go:build !linux

package host

// defaultChown does nothing where files have no Unix owner: addons only run on Linux, and the
// build machine's tests replace it where they check it.
func defaultChown(string, int, int) error { return nil }
