// Package bootsteps shows Flintwall's own boot steps on the local consoles (A-845): the firewall
// loaded, interfaces up, forwarding on, services started and addons started, each ok, failed or
// waiting. A screen gets them in colour; a serial console gets plain text, unless /system/console
// serial-color says otherwise, as a serial line may be read by a program or a terminal that shows
// colour codes as text.
//
// Each step's state comes from the event itself: the core's tracker (tracker.go) is told how the
// boot's apply goes, subsystem by subsystem, and prints a step only once every subsystem in it, and
// every step before it, is past. What the core never reached, because it isn't running or hasn't got
// there yet when the logins start, the image's console service prints from the state file
// (Pending): failed when the core isn't running, waiting when it is.
package bootsteps

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
)

// Step is one of the boot's steps.
type Step string

// The steps, in the order they're shown.
const (
	Firewall   Step = "firewall"
	Interfaces Step = "interfaces"
	Forwarding Step = "forwarding"
	Services   Step = "services"
	Addons     Step = "addons"
)

// Steps are the steps in the order they're shown.
var Steps = []Step{Firewall, Interfaces, Forwarding, Services, Addons}

// Label is what a step is called on the screen.
func (s Step) Label() string {
	switch s {
	case Firewall:
		return "Firewall loaded"
	case Interfaces:
		return "Interfaces up"
	case Forwarding:
		return "Forwarding on"
	case Services:
		return "Services started"
	case Addons:
		return "Addons started"
	}
	return string(s)
}

// State is how a step ended, or that it hasn't yet.
type State string

// A step's states.
const (
	OK      State = "ok"
	Failed  State = "failed"
	Waiting State = "waiting"
)

// stepOf names the step each subsystem is part of. Anything not named is a service.
var stepOf = map[string]Step{
	"conntrack-helpers": Firewall, "firewall": Firewall, "conntrack-settings": Firewall,
	"ipsettings-global": Interfaces, "links": Interfaces, "wireguard": Interfaces, "ipsettings": Interfaces,
	"addresses": Interfaces, "neighbors": Interfaces, "checks": Interfaces, "nexthops": Interfaces,
	"routes": Interfaces, "rules": Interfaces, "check-probes": Interfaces, "dhcp-client": Interfaces,
	"ppp": Interfaces, "l2tp": Interfaces,
	"forwarding": Forwarding,
	"addon":      Addons,
}

// StepOf says which step a subsystem is part of.
func StepOf(subsystem string) Step {
	if s, ok := stepOf[subsystem]; ok {
		return s
	}
	return Services
}

// The colours, as the Linux console and terminals take them.
const (
	green  = "\033[1;32m"
	red    = "\033[1;31m"
	yellow = "\033[1;33m"
	reset  = "\033[0m"
)

// Paint wraps text in a state's colour, or returns it as it is without colour.
func Paint(text string, st State, colour bool) string {
	if !colour {
		return text
	}
	c := green
	switch st {
	case Failed:
		c = red
	case Waiting:
		c = yellow
	}
	return c + text + reset
}

// Line is one step's line: the state in brackets, nine wide, so the labels line up, then the label,
// then why, for a step that failed or waits.
func Line(label string, st State, detail string, colour bool) string {
	tag := map[State]string{OK: "[  ok   ]", Failed: "[ failed]", Waiting: "[waiting]"}[st]
	line := Paint(tag, st, colour) + " " + label
	if detail = OneLine(detail, 200); detail != "" {
		line += ": " + detail
	}
	return line + "\r\n"
}

// NoteLine is a line under the steps, indented past the brackets.
func NoteLine(text string) string { return "          " + OneLine(text, 300) + "\r\n" }

// OneLine makes text one printable line of at most n bytes: a console line is no place for a
// control character from an error string.
func OneLine(text string, n int) string {
	text = strings.TrimSpace(text)
	var b strings.Builder
	for _, r := range text {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
		default:
			b.WriteRune(r)
		}
	}
	s := b.String()
	if len(s) > n {
		s = s[:n] + "..."
	}
	return s
}

// Console is one local console, as the kernel's command line names it.
type Console struct {
	Dev    string // under /dev, such as tty1 or ttyS0
	Serial bool
}

// Consoles reads console= from a kernel command line, as the image's fw-consoles does: tty0 and
// tty1 are the display, where the login is tty1, and anything else is a serial port.
func Consoles(cmdline string) []Console {
	var out []Console
	seen := map[string]bool{}
	for _, arg := range strings.Fields(cmdline) {
		dev, ok := strings.CutPrefix(arg, "console=")
		if !ok {
			continue
		}
		dev, _, _ = strings.Cut(dev, ",")
		c := Console{Dev: dev, Serial: true}
		if dev == "tty0" || dev == "tty1" {
			c = Console{Dev: "tty1"}
		}
		if dev == "" || strings.ContainsAny(dev, "/.") || seen[c.Dev] {
			continue
		}
		seen[c.Dev] = true
		out = append(out, c)
	}
	return out
}

// IsSerialTTY says whether a terminal's device is a serial line, rather than a virtual console.
func IsSerialTTY(dev string) bool {
	dev = strings.TrimPrefix(dev, "/dev/")
	if rest, ok := strings.CutPrefix(dev, "tty"); ok && rest != "" && strings.Trim(rest, "0123456789") == "" {
		return false
	}
	return true
}

// SerialColor reads /system/console serial-color from the file the core writes for the image's
// console wrappers. No file, or no line, is the default: plain.
func SerialColor(consoleFile string) bool {
	f, err := os.Open(consoleFile)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "SERIAL_COLOR="); ok {
			return v == "yes"
		}
	}
	return false
}

// Printer writes lines to every console. A write never blocks: a serial port with hardware flow
// control and nothing on the end would otherwise hold up the boot, and a line it can't take is
// dropped, the state file still saying it. Safe for concurrent use.
type Printer struct {
	Consoles []Console
	// SerialColor says whether a serial console gets colour, asked at each line.
	SerialColor func() bool
	// Open opens a console's device for writing. Tests replace it.
	Open func(dev string) (io.WriteCloser, error)
	// StateFile records each step shown, "<step> <state>", and "end" when the core's boot has said
	// all it will. Empty records nothing.
	StateFile string

	mu sync.Mutex
}

func (p *Printer) write(line func(colour bool) string) {
	for _, c := range p.Consoles {
		colour := !c.Serial || (p.SerialColor != nil && p.SerialColor())
		open := p.Open
		if open == nil {
			open = OpenDevice
		}
		w, err := open(c.Dev)
		if err != nil {
			continue
		}
		io.WriteString(w, line(colour))
		w.Close()
	}
}

// Step shows a step's line on every console, and records it.
func (p *Printer) Step(s Step, label string, st State, detail string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.write(func(colour bool) string { return Line(label, st, detail, colour) })
	p.record(fmt.Sprintf("%s %s", s, st))
}

// Note shows a line under the steps.
func (p *Printer) Note(text string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.write(func(bool) string { return NoteLine(text) })
}

// End records that the core's boot has said all it will.
func (p *Printer) End() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.record("end")
}

func (p *Printer) record(line string) {
	if p.StateFile == "" {
		return
	}
	f, err := os.OpenFile(p.StateFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	fmt.Fprintln(f, line)
	f.Close()
}

// Recorded reads a state file: each step's last state, and whether it says end.
func Recorded(stateFile string) (map[Step]State, bool) {
	out := map[Step]State{}
	data, err := os.ReadFile(stateFile)
	if err != nil {
		return out, false
	}
	end := false
	for _, l := range strings.Split(string(data), "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) == 1 && f[0] == "end":
			end = true
		case len(f) == 2:
			out[Step(f[0])] = State(f[1])
		}
	}
	return out, end
}

// Pending shows the steps the core hasn't, for the image's console service, run as the logins
// start: each step with no line yet is waiting if the core is running, as it may yet get there, or
// failed if it isn't, followed by notes, such as what core-state says is in force. Nothing is shown
// once the core's boot has said all it will. It returns how many steps it showed.
func Pending(p *Printer, coreRunning bool, notes []string) int {
	done, end := Recorded(p.StateFile)
	if end {
		return 0
	}
	st, why := Failed, "the core isn't running"
	if coreRunning {
		st, why = Waiting, "the core hasn't got here yet"
	}
	n := 0
	for _, s := range Steps {
		if _, ok := done[s]; ok {
			continue
		}
		detail := ""
		if n == 0 {
			detail = why
		}
		// Not recorded: the core records what it shows, and this may be overtaken by it.
		p.mu.Lock()
		p.write(func(colour bool) string { return Line(s.Label(), st, detail, colour) })
		p.mu.Unlock()
		n++
	}
	if n > 0 {
		for _, t := range notes {
			if t = strings.TrimSpace(t); t != "" {
				p.Note(t)
			}
		}
	}
	return n
}
