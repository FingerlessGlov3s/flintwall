package main

import (
	"os"
	"testing"
)

// portsAbsent are the serial ports the test box does not have. Every other port is there, so a test of
// the console lines need not build a /sys tree; the ones about a port that is missing name it here.
var portsAbsent = map[string]bool{}

func TestMain(m *testing.M) {
	PortPresent = func(port string) bool { return !portsAbsent[port] }
	os.Exit(m.Run())
}
