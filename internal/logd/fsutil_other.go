//go:build !unix

package logd

// syncDir has nothing to do where a directory can't be synced. Only development machines are here.
func syncDir(string) error { return nil }
