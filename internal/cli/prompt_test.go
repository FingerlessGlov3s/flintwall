package cli

import (
	"strings"
	"testing"
)

// With colour on, the prompt colours the box's name green and the path blue, and the terminal
// counts its width without the colour codes, so the cursor lands where the text ends. With
// colour off, the control, the prompt has no escape codes at all, and both take the same
// columns (A-459).
func TestPromptColour(t *testing.T) {
	f, _ := setup(t)
	s := f.termSession(f.sock)
	s.ok("/system")

	s.prefs.color = "no"
	plain := s.Prompt()
	if strings.Contains(plain, "\x1b") {
		t.Fatalf("control: colour off still has escape codes: %q", plain)
	}
	s.prefs.color = "yes"
	col := s.Prompt()
	if !strings.Contains(col, "\x1b[1;32m[") || !strings.Contains(col, "\x1b[1;34m/system\x1b[0m") {
		t.Errorf("colour on: the name isn't green or the path isn't blue: %q", col)
	}
	if visibleLen(col) != len([]rune(plain)) {
		t.Errorf("the coloured prompt takes %d columns, the plain one %d", visibleLen(col), len([]rune(plain)))
	}
	s.prefs.color = "auto"
	if got := s.Prompt(); strings.Contains(got, "\x1b") != s.o.Term.Color() {
		t.Errorf("auto doesn't follow the terminal (colour %v): %q", s.o.Term.Color(), got)
	}
}

func TestVisibleLen(t *testing.T) {
	for _, c := range []struct {
		s    string
		want int
	}{
		{"[a@b] > ", 8},
		{"\x1b[1;32m[a@b]\x1b[0m > ", 8},
		{"\x1b[33m[+2]\x1b[0m \x1b[1;31m<CONFIRM 4m59s>\x1b[0m > ", 23},
		{"é > ", 4},
	} {
		if got := visibleLen(c.s); got != c.want {
			t.Errorf("visibleLen(%q) = %d, want %d", c.s, got, c.want)
		}
	}
}

// The line editor puts the cursor after the prompt's visible text, not after its bytes: with a
// coloured prompt of 8 columns and 2 typed characters, it moves 10 columns. The control is the
// same prompt uncoloured, which must move the same 10.
func TestCursorAfterColouredPrompt(t *testing.T) {
	for _, prompt := range []string{"[a@b] > ", "\x1b[1;32m[a@b]\x1b[0m > "} {
		term, out := fakeTerminal("")
		term.prompt, term.buf, term.cursor = prompt, []rune("ab"), 2
		term.renderLocked()
		if !strings.HasSuffix(out.String(), "\x1b[10C") {
			t.Errorf("prompt %q: the cursor moved %q, want 10 columns", prompt, out.String())
		}
	}
}
