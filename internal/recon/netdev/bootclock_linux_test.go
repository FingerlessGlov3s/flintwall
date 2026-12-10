//go:build linux

package netdev

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

// The boot clock an address's record carries is the kernel's: close to what /proc/uptime says, and larger a
// moment later.
func TestBootClockIsTheKernels(t *testing.T) {
	a := bootClock()
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		t.Skip("no /proc/uptime")
	}
	up, _ := strconv.ParseFloat(strings.Fields(string(b))[0], 64)
	if a <= 0 || up-a < 0 || up-a > 2 {
		t.Errorf("bootClock %v, /proc/uptime %v", a, up)
	}
}
