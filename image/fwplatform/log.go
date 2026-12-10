package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Log writes each step to the console and to a file. Commands are logged by name and arguments,
// which is why secrets never travel as arguments: they're written to files directly.
type Log struct {
	w io.Writer
}

// NewLog logs to stdout, and to path as well if it can be opened.
func NewLog(path string) *Log {
	w := io.Writer(os.Stdout)
	if path != "" {
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			w = io.MultiWriter(w, f)
		}
		// The installer's stdout is the serial console. An unattended install shows on the display too.
		if f, err := os.OpenFile("/dev/tty1", os.O_WRONLY, 0); err == nil {
			w = io.MultiWriter(w, f)
		}
	}
	return &Log{w: w}
}

// Say logs a line for a person.
func (l *Log) Say(format string, args ...any) {
	fmt.Fprintf(l.w, "flintwall-install: %s\n", fmt.Sprintf(format, args...))
}

// Step logs the start of a step, with a time so a slow one is visible.
func (l *Log) Step(format string, args ...any) {
	fmt.Fprintf(l.w, "flintwall-install: [%s] %s\n", time.Now().UTC().Format("15:04:05"), fmt.Sprintf(format, args...))
}

// Run runs a command, and an error carries what it printed.
func (l *Log) Run(name string, args ...string) error {
	fmt.Fprintf(l.w, "  $ %s %s\n", name, strings.Join(args, " "))
	cmd := exec.Command(name, args...)
	var out bytes.Buffer
	cmd.Stdout = io.MultiWriter(l.w, &out)
	cmd.Stderr = cmd.Stdout
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(tail(out.String(), 400)))
	}
	return nil
}

// Output runs a command and returns what it wrote, without logging that.
func (l *Log) Output(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(tail(errOut.String(), 400)))
	}
	return out.String(), nil
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}
