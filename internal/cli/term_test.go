package cli

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
)

// A terminal with keys fed by the test rather than a tty.
func fakeTerminal(keys string) (*Terminal, *bytes.Buffer) {
	var out bytes.Buffer
	t := &Terminal{out: &out, keys: make(chan rune, 4096), stop: make(chan struct{}, 1), width: 80, height: 24}
	for _, r := range keys {
		t.keys <- r
	}
	close(t.keys)
	return t, &out
}

func TestEditorKeys(t *testing.T) {
	for _, c := range []struct {
		name, keys, want string
	}{
		{"typed", "print\r", "print"},
		{"backspace", "printx\x7f\r", "print"},
		{"ctrl-a then insert", "rint\x01p\r", "print"},
		{"ctrl-u cuts to the start", "garbage\x15print\r", "print"},
		{"ctrl-w cuts a word", "print detail\x17terse\r", "print terse"},
		{"ctrl-k and ctrl-y", "print detail\x01\x06\x06\x06\x06\x06\x0b\x05\x19\r", "print detail"},
		{"arrows", "prnt\x1b[D\x1b[Di\x1b[C\x1b[C\r", "print"},
		{"alt-b", "print detail\x1bbX\r", "print Xdetail"},
		{"ctrl-c cancels the line", "rm everything\x03print\r", "print"},
		{"delete", "pprint\x01\x1b[3~\r", "print"},
	} {
		term, _ := fakeTerminal(c.keys)
		l, err := term.ReadLine("> ", Handlers{})
		if err != nil || l.Text != c.want {
			t.Errorf("%s: %q %v, want %q", c.name, l.Text, err, c.want)
		}
	}
}

// readAll reads lines until the keys end, as the loop does, and returns them.
func readAll(term *Terminal, h Handlers) ([]string, error) {
	var got []string
	for {
		l, err := term.ReadLine("> ", h)
		if err != nil {
			return got, err
		}
		got = append(got, l.Text)
	}
}

// The three lines of the paste tests: IPv4 and IPv6 address values.
const (
	pasteL1 = "/ip/address add address=192.0.2.1/24 interface=x"
	pasteL2 = "/ipv6/address add address=2001:db8::1/64 interface=x"
	pasteL3 = "/ip/address print"
)

// A bracketed paste is held as one edit and nothing runs until Enter (A-4429); Enter runs its lines in order.
func TestEditorPasteHeldUntilEnter(t *testing.T) {
	paste := "\x1b[200~" + pasteL1 + "\r" + pasteL2 + "\n" + pasteL3 + "\x1b[201~"
	// The paste alone: no line comes back, the keys just end.
	term, out := fakeTerminal(paste)
	got, err := readAll(term, Handlers{})
	if len(got) != 0 || err != io.EOF {
		t.Fatalf("a paste ran before Enter: %q %v", got, err)
	}
	for _, want := range []string{pasteL1, pasteL2, "2001:db8::1/64", "192.0.2.1/24"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the held paste is not shown (%q missing): %q", want, out.String())
		}
	}
	// With Enter after it (no trailing newline in the paste): all three, in order, each a Pasted line.
	term, _ = fakeTerminal(paste + "\r")
	l, err := term.ReadLine("> ", Handlers{})
	if err != nil || l.Text != pasteL1 || !l.Pasted {
		t.Fatalf("first line: %+v %v", l, err)
	}
	rest, err := readAll(term, Handlers{})
	if err != io.EOF || strings.Join(rest, "|") != pasteL2+"|"+pasteL3 {
		t.Fatalf("the rest in order: %q %v", rest, err)
	}
	// A paste that ends in a newline holds its last line too, with no empty line run after it.
	term, _ = fakeTerminal("\x1b[200~" + pasteL1 + "\r\n" + pasteL2 + "\r\n\x1b[201~\r")
	got, _ = readAll(term, Handlers{})
	if strings.Join(got, "|") != pasteL1+"|"+pasteL2 {
		t.Errorf("a paste ending in a newline (CR LF): %q", got)
	}
	// The control: the same lines typed with Enter after each come back at once, one by one.
	term, _ = fakeTerminal(pasteL1 + "\r")
	l, err = term.ReadLine("> ", Handlers{})
	if err != nil || l.Text != pasteL1 || l.Pasted {
		t.Errorf("typed control: %+v %v", l, err)
	}
	// One pasted line without a newline is one edit, run by Enter like typing.
	term, _ = fakeTerminal("\x1b[200~" + pasteL2 + "\x1b[201~\r")
	got, _ = readAll(term, Handlers{})
	if len(got) != 1 || got[0] != pasteL2 {
		t.Errorf("a one-line paste: %q", got)
	}
}

// Ctrl-C after a paste discards all of it; backspace at the start of the last line takes the line before back
// into the edit; typing after a paste adds to its last line.
func TestEditorPasteEditing(t *testing.T) {
	paste := "\x1b[200~" + pasteL1 + "\r" + pasteL2 + "\r" + pasteL3 + "\x1b[201~"
	term, _ := fakeTerminal(paste + "\x03/ip/address print\r")
	got, err := readAll(term, Handlers{})
	if strings.Join(got, "|") != "/ip/address print" || err != io.EOF {
		t.Errorf("Ctrl-C should run none of the paste, then a typed line runs: %q %v", got, err)
	}
	term, _ = fakeTerminal(paste + "\x03")
	if got, _ := readAll(term, Handlers{}); len(got) != 0 {
		t.Errorf("after Ctrl-C: %q", got)
	}
	// Backspace over the last line (a paste with a trailing newline has an empty last line).
	term, _ = fakeTerminal("\x1b[200~" + pasteL1 + "\r" + pasteL2 + "\r\x1b[201~\x7f\x7f\r")
	got, _ = readAll(term, Handlers{})
	if strings.Join(got, "|") != pasteL1+"|"+pasteL2[:len(pasteL2)-1] {
		t.Errorf("backspace into the last line: %q", got)
	}
	// Typing after the paste adds to its last line.
	term, _ = fakeTerminal("\x1b[200~" + pasteL1 + "\r" + "/ip/address pr" + "\x1b[201~int\r")
	got, _ = readAll(term, Handlers{})
	if strings.Join(got, "|") != pasteL1+"|"+pasteL3 {
		t.Errorf("typing after a paste: %q", got)
	}
	// Ctrl-D does not end the session while a paste is held.
	term, _ = fakeTerminal("\x1b[200~" + pasteL1 + "\r" + pasteL2 + "\r\x1b[201~\x04\r") // last line empty
	if got, _ := readAll(term, Handlers{}); len(got) != 2 {
		t.Errorf("Ctrl-D with a paste held ended the session: %q", got)
	}
}

// T-CLI-2: in pasted text a ? is data, a Tab completes nothing and a Ctrl-X doesn't touch safe mode, even
// across the lines of a held paste; a typed ? asks for help, and a ? inside quotes is data even when typed.
func TestEditorPasteAndHelp(t *testing.T) {
	helps, completes := 0, 0
	h := Handlers{
		Help:     func(string) { helps++ },
		Complete: func(string) (string, []string) { completes++; return "", nil },
		SafeMode: func() string { helps += 100; return "" },
	}
	term, out := fakeTerminal("\x1b[200~/system/identity set comment=\"what?\"\tx\x18\r/x?\t\x1b[201~\r")
	l, err := term.ReadLine("> ", h)
	if err != nil || l.Text != "/system/identity set comment=\"what?\"\tx\x18" || !l.Pasted {
		t.Fatalf("pasted: %q %v %v", l.Text, l.Pasted, err)
	}
	if helps != 0 || completes != 0 {
		t.Fatalf("pasted ?, Tab or Ctrl-X acted: help %d, complete %d", helps, completes)
	}
	l, err = term.ReadLine("> ", h)
	if err != nil || l.Text != "/x?\t" {
		t.Fatalf("the rest of the paste: %q %v", l.Text, err)
	}
	if strings.ContainsAny(out.String(), "\x18") || strings.Contains(out.String(), "\t") {
		t.Errorf("a pasted control character reached the terminal as itself: %q", out.String())
	}

	term, _ = fakeTerminal("/system/identity ?\x15set comment=\"a?\r")
	l, err = term.ReadLine("> ", h)
	if helps != 1 {
		t.Errorf("a typed ? outside quotes should ask for help once: %d", helps)
	}
	if err != nil || l.Text != `set comment="a?` {
		t.Errorf("a ? inside quotes: %q %v", l.Text, err)
	}
	term, _ = fakeTerminal("x\x18\r")
	term.ReadLine("> ", h)
	if helps != 101 {
		t.Errorf("Ctrl-X typed: %d", helps)
	}
}

func TestEditorHistoryAndSearch(t *testing.T) {
	term, _ := fakeTerminal("\x1b[A\x1b[A\r")
	term.History = []string{"/diff", "/commit message=x"}
	l, _ := term.ReadLine("> ", Handlers{})
	if l.Text != "/diff" {
		t.Errorf("up twice: %q", l.Text)
	}
	term, _ = fakeTerminal("\x12dif\r\r")
	term.History = []string{"/diff detail", "/commit"}
	l, _ = term.ReadLine("> ", Handlers{})
	if l.Text != "/diff detail" {
		t.Errorf("reverse search: %q", l.Text)
	}
}

func TestEditorEndsAndWaits(t *testing.T) {
	term, _ := fakeTerminal("\x04")
	if _, err := term.ReadLine("> ", Handlers{}); err != io.EOF {
		t.Errorf("Ctrl-D on an empty line: %v", err)
	}
	var out bytes.Buffer
	idle := &Terminal{out: &out, keys: make(chan rune), stop: make(chan struct{}, 1), width: 80, height: 24}
	start := time.Now()
	if _, err := idle.ReadLine("> ", Handlers{Idle: 50 * time.Millisecond}); err != ErrIdle || time.Since(start) > 2*time.Second {
		t.Errorf("the idle timer: %v", err)
	}
	// A notice is printed above the line being typed, and the line is drawn again.
	notice := &Terminal{out: &out, keys: make(chan rune, 8), stop: make(chan struct{}, 1), width: 80, height: 24}
	done := make(chan Line)
	go func() {
		l, _ := notice.ReadLine("> ", Handlers{})
		done <- l
	}()
	notice.keys <- 'a'
	time.Sleep(50 * time.Millisecond)
	notice.Notice("commit 7 was made")
	notice.keys <- '\r'
	l := <-done
	if l.Text != "a" || !strings.Contains(out.String(), "commit 7 was made\r\n\r> a") {
		t.Errorf("notice: %q %q", l.Text, out.String())
	}
}

func TestPager(t *testing.T) {
	var lines []string
	for i := 0; i < 60; i++ {
		lines = append(lines, "line")
	}
	term, out := fakeTerminal("q")
	term.Page(strings.Join(lines, "\n"))
	if n := strings.Count(out.String(), "line\r\n"); n != 23 {
		t.Errorf("one screen, then q: %d lines shown", n)
	}
	term, out = fakeTerminal("  ")
	term.Page(strings.Join(lines, "\n"))
	if n := strings.Count(out.String(), "line\r\n"); n != 60 {
		t.Errorf("space to the end: %d lines shown", n)
	}
}
