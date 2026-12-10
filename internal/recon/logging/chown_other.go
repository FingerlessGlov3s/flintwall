//go:build !unix

package logging

// dirOwner has nothing to give where files have no Unix owner. Only development machines are here.
func dirOwner(string) (int, int, error) { return -1, -1, nil }
