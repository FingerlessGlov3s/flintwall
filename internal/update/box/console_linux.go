//go:build linux

package box

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// LinuxConsole is the box's local console. In is fw-update's own terminal, where the code is typed,
// and Out where it's asked for. The code itself goes only to the kernel's local consoles, read from
// /proc/consoles: the serial port and the display, both when both are on. Someone over SSH, the
// API or /system/shell command= has no terminal there, or one that never shows the code.
type LinuxConsole struct {
	In       *os.File
	Out      io.Writer
	Consoles string // /proc/consoles
	Dev      string // /dev
	Timeout  time.Duration
}

// Confirm implements Console.
func (c *LinuxConsole) Confirm(what string) (string, error) {
	if _, err := unix.IoctlGetTermios(int(c.In.Fd()), unix.TCGETS); err != nil {
		return "", fmt.Errorf("%w. fw-update's input isn't a terminal", ErrNoConsole)
	}
	tty, _ := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", c.In.Fd()))
	text, err := os.ReadFile(c.Consoles)
	if err != nil {
		return "", fmt.Errorf("%w. %s can't be read: %v", ErrNoConsole, c.Consoles, err)
	}
	code, err := newCode()
	if err != nil {
		return "", err
	}
	var shown []string
	for _, name := range LocalConsoles(string(text)) {
		f, err := os.OpenFile(filepath.Join(c.Dev, name), os.O_WRONLY|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
		if err != nil {
			continue
		}
		_, err = fmt.Fprintf(f, "\r\n*** fw-update: %s goes below the security floor. To confirm, type %s where fw-update asks. ***\r\n", what, code)
		f.Close()
		if err == nil {
			shown = append(shown, name)
		}
	}
	if len(shown) == 0 {
		return "", fmt.Errorf("%w. This box has no local console to show the code on", ErrNoConsole)
	}
	fmt.Fprintf(c.Out, "%s goes below the security floor, and is recorded and raised as an alarm.\nA one-time code is on the box's local console (%v). Type it here, within %s: ", what, shown, c.Timeout)
	typed, err := readCode(c.In, c.Timeout)
	if err != nil {
		return "", err
	}
	if !codeMatches(typed, code) {
		return "", fmt.Errorf("%w. The code typed isn't the one on the console", ErrNoConsole)
	}
	return tty, nil
}
