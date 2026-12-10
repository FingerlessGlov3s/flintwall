//go:build !linux

package linkread

func interrupted(error) bool { return false }
