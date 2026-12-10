//go:build !linux

package nfgen

// Generation is nf_tables' ruleset generation.
func Generation() (uint32, error) { return 0, ErrNotLinux }
