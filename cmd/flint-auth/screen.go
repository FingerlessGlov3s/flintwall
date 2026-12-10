package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/bootsteps"
	"flintwall.org/flintwall/internal/termsafe"
)

// The console's login screen (A-845) is only: Flintwall's version and the box's name, the core's
// state, the login banner, and the prompt with the box's name. The CLI's own login summary has the
// rest: addresses, keys, alarms.

// coreState is the core's state as the login screen shows it.
type coreState string

const (
	coreRunning    coreState = "running"
	coreStarting   coreState = "starting"
	coreNotRunning coreState = "not running"
)

// coreStateOf reads the core's state from the process list and its socket, as core-state does: not
// running with no flintwalld process, starting while its socket doesn't answer yet (it opens it once
// the boot's apply is done), and running once it does.
func coreStateOf(proc, socket string) coreState {
	if !processRunning(proc, "flintwalld") {
		return coreNotRunning
	}
	c, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		return coreStarting
	}
	c.Close()
	return coreRunning
}

// processRunning says whether a process of that name is in proc, as pidof does.
func processRunning(proc, name string) bool {
	dirs, _ := filepath.Glob(filepath.Join(proc, "[0-9]*", "comm"))
	for _, f := range dirs {
		if b, err := os.ReadFile(f); err == nil && strings.TrimSpace(string(b)) == name {
			return true
		}
	}
	return false
}

// imageVersion is the image's version, from its manifest.
func imageVersion(manifest string) string {
	if data, err := os.ReadFile(manifest); err == nil {
		for _, l := range strings.Split(string(data), "\n") {
			if v, ok := strings.CutPrefix(l, "version="); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	return "(version unknown)"
}

// screen is what the login screen shows.
type screen struct {
	Version, Host, Banner string
	Core                  coreState
	Colour                bool
}

// write prints the screen, ending with the prompt.
func (s screen) write(w io.Writer) {
	host := bootsteps.OneLine(s.Host, 64)
	if host == "" {
		host = "flintwall"
	}
	st := bootsteps.OK
	switch s.Core {
	case coreNotRunning:
		st = bootsteps.Failed
	case coreStarting:
		st = bootsteps.Waiting
	}
	fmt.Fprintf(w, "\n%s  ·  %s\n", "Flintwall "+bootsteps.OneLine(s.Version, 64), host)
	fmt.Fprintf(w, "Core: %s\n", bootsteps.Paint(string(s.Core), st, s.Colour))
	if b := strings.TrimRight(s.Banner, "\n"); b != "" {
		fmt.Fprintln(termsafe.Writer{W: w}, b) // text an administrator typed, shown to anyone at the console
	}
	fmt.Fprintf(w, "\n%s login: ", host)
}

// ttyColour says whether the terminal on fd 0 gets colour: a virtual console does, and a serial
// line only if /system/console serial-color says so.
func ttyColour(consoleFile string) bool {
	dev, err := os.Readlink("/proc/self/fd/0")
	if err != nil {
		return false
	}
	if !bootsteps.IsSerialTTY(dev) {
		return true
	}
	return bootsteps.SerialColor(consoleFile)
}

// bootStepsPending is "flint-auth boot-steps [STATE-FILE]", run by the image's console service as the
// logins start: it shows on each console the boot steps the core hasn't (bootsteps.Pending), with
// stdin's lines, core-state's word on what's in force, under them. It prints nothing once the core
// has shown its own.
func bootStepsPending(args []string, stdin io.Reader, stdout io.Writer) int {
	file := "/run/flintwall/boot-steps"
	if len(args) > 0 {
		file = args[0]
	}
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		fmt.Fprintln(stdout, "flint-auth boot-steps:", err)
		return 1
	}
	var notes []string
	sc := bufio.NewScanner(stdin)
	for sc.Scan() {
		notes = append(notes, sc.Text())
	}
	p := &bootsteps.Printer{Consoles: bootsteps.Consoles(string(cmdline)), StateFile: file,
		SerialColor: func() bool { return bootsteps.SerialColor("/run/flintwall/console.env") }}
	n := bootsteps.Pending(p, processRunning("/proc", "flintwalld"), notes)
	fmt.Fprintf(stdout, "%d boot steps the core hadn't shown\n", n)
	return 0
}
