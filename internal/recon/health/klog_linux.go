//go:build linux

package health

import "syscall"

// Klogctl actions, from <linux/syslog.h>.
const (
	syslogActionReadAll    = 3
	syslogActionSizeBuffer = 10
)

// readKernelLog is the kernel's log, its newest end: the whole ring buffer read at once, in the
// size the kernel says it is (at most 4 MiB). /dev/kmsg is no use for this, as a read gives one
// record from the oldest kept, and a buffer smaller than the record is refused.
func readKernelLog() string {
	size, err := syscall.Klogctl(syslogActionSizeBuffer, nil)
	if err != nil || size <= 0 {
		size = 1 << 20
	}
	size = min(size, 4<<20)
	buf := make([]byte, size)
	n, err := syscall.Klogctl(syslogActionReadAll, buf)
	if err != nil || n <= 0 {
		return ""
	}
	return string(buf[:n])
}
