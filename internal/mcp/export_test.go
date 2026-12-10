package mcp

// SetBeforeRun sets the hook run between a confirmation's check and its act, for the window tests.
func SetBeforeRun(f func()) { beforeRun = f }
