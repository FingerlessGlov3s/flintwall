//go:build !linux

package backup

// FreeSpace is nil off Linux, where the box never runs: the check is skipped.
var FreeSpace func(dir string) (int64, error)
