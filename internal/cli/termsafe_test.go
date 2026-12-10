package cli

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// S-7: everything the CLI prints goes through termsafe, stdout and stderr, so a value from the box
// can't act on the terminal; the CLI's own redraw goes to the terminal as it is (the control).
func TestCLIOutputIsCleaned(t *testing.T) {
	var out, errw bytes.Buffer
	c, _ := New(Options{Socket: t.TempDir() + "/none.sock", Stdout: &out, Stderr: &errw})
	esc := string(rune(27))
	fmt.Fprint(c.out, "status "+esc+"[2J")
	fmt.Fprint(c.errw, "problem "+esc+"[2J")
	if strings.Contains(out.String(), esc) || strings.Contains(errw.String(), esc) || !strings.Contains(out.String(), `status \x1b[2J`) {
		t.Fatalf("stdout %q, stderr %q", out.String(), errw.String())
	}
	out.Reset()
	fmt.Fprint(c.raw, esc+"[H")
	if out.String() != esc+"[H" {
		t.Fatalf("the CLI's own sequence: %q", out.String())
	}
}

// Text from the box that the terminal writes itself, a paged table, a notice, a completion
// list and the prompt, is cleaned like everything else. The expected text is the escape shown
// visibly (what termsafe.Writer gives); the terminal's own sequences are the control.
func TestTerminalTextIsCleaned(t *testing.T) {
	esc := string(rune(27))
	evil := "host" + esc + "[2J" + esc + "]0;owned\a" + "\u009b31m" + "\u202e"
	shown := `host\x1b[2J\x1b]0;owned\x07\u009b31m\u202e`
	t.Run("short table", func(t *testing.T) {
		term, out := fakeTerminal("")
		term.Page("name\n" + evil + "\n")
		if got, want := out.String(), "name\r\n"+shown+"\r\n"; got != want {
			t.Errorf("%q, want %q", got, want)
		}
	})
	t.Run("paged table and its own prompt", func(t *testing.T) {
		term, out := fakeTerminal("q")
		term.height = 3
		term.Page(evil + "\nline 2\nline 3\nline 4\n")
		got := out.String()
		if !strings.HasPrefix(got, shown+"\r\n") || !strings.Contains(got, "-- more: space, enter, q, / --\r"+esc+"[K") {
			t.Errorf("%q", got)
		}
		if strings.Count(got, esc) != 1 { // only the pager's own erase-line
			t.Errorf("a stray escape reached the terminal: %q", got)
		}
	})
	t.Run("notice", func(t *testing.T) {
		term, out := fakeTerminal("")
		term.Notice("session of " + evil + " ended")
		if got, want := out.String(), "session of "+shown+" ended\r\n"; got != want {
			t.Errorf("%q, want %q", got, want)
		}
	})
	t.Run("notice above a line being edited", func(t *testing.T) {
		base, baseOut := fakeTerminal("")
		base.editing = true
		base.Notice("plain")
		term, out := fakeTerminal("")
		term.editing = true
		term.Notice(evil)
		got := out.String()
		if !strings.HasPrefix(got, "\r"+esc+"[K"+shown+"\r\n") || strings.Count(got, esc) != strings.Count(baseOut.String(), esc) {
			t.Errorf("%q", got)
		}
	})
	t.Run("completion list", func(t *testing.T) {
		term, out := fakeTerminal("a\t\r")
		term.ReadLine("> ", Handlers{Complete: func(string) (string, []string) { return "a", []string{evil, "other"} }})
		got := out.String()
		if !strings.Contains(got, shown) || strings.Contains(got, evil) {
			t.Errorf("%q", got)
		}
	})
	t.Run("control: plain text passes unchanged", func(t *testing.T) {
		term, out := fakeTerminal("")
		term.Page("name\tvalue\nlan0 192.0.2.1 2001:db8::1\n")
		if got, want := out.String(), "name\tvalue\r\nlan0 192.0.2.1 2001:db8::1\r\n"; got != want {
			t.Errorf("%q, want %q", got, want)
		}
	})
}

// The prompt's pieces come from the box (its name, the path), and are cleaned too.
func TestPromptIsCleaned(t *testing.T) {
	esc := string(rune(27))
	c, _ := New(Options{Socket: t.TempDir() + "/none.sock", Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}})
	c.user, c.box, c.cwd = "root", "gw"+esc+"[2J", "/ip/"+esc+"[H"
	if p := c.Prompt(); strings.Contains(p, esc) {
		t.Errorf("%q", p)
	}
}
