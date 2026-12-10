// Package termsafe keeps text from elsewhere from acting on a terminal.
package termsafe

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// Writer is how text from elsewhere reaches a terminal: a control character, which
// text from the box can hold (an addon's description in its approval, its status or log lines, a
// name or description an operator typed), is shown as a visible escape rather than obeyed, so it
// can't move the cursor, clear lines or retitle the window (A-796). Newlines and
// tabs pass. The CLI's own control sequences, a monitor's redraw, go to the terminal directly. The
// CLI's output and fw-addon inspect's go through it.
type Writer struct{ W io.Writer }

func (c Writer) Write(p []byte) (int, error) {
	if clean(p) {
		return c.W.Write(p)
	}
	out := make([]byte, 0, len(p)+16)
	for i := 0; i < len(p); {
		r, n := utf8.DecodeRune(p[i:])
		switch {
		case r == utf8.RuneError && n == 1 && p[i] >= 0x80 && p[i] <= 0x9f:
			// A lone 8-bit C1 byte, which some terminals read as CSI and its kin.
			out = fmt.Appendf(out, `\x%02x`, p[i])
		case unsafeRune(r):
			if r < 0x80 {
				out = fmt.Appendf(out, `\x%02x`, r)
			} else {
				out = fmt.Appendf(out, `\u%04x`, r)
			}
		default:
			out = append(out, p[i:i+n]...)
		}
		i += n
	}
	if _, err := c.W.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// clean reports whether p holds nothing to escape, the usual case, cheaply.
func clean(p []byte) bool {
	for _, b := range p {
		if b < 0x20 && b != '\n' && b != '\t' || b == 0x7f || b >= 0x80 {
			return false
		}
	}
	return true
}

// unsafeRune is a character a terminal acts on rather than shows: C0 controls but newline and tab,
// DEL, C1 controls, and the bidirectional overrides and isolates that reorder what's shown.
func unsafeRune(r rune) bool {
	switch {
	case r == '\n' || r == '\t':
		return false
	case r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f:
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e || r == 0x200f, r == 0x061c:
		return true
	}
	return false
}

// Clean returns s with each character a terminal would act on shown as a visible escape, as Writer
// does. The core uses it on text that came from the network (a neighbour's name, a DNS answer, a
// captured line) before it is stored or sent, so a surface that forgets to escape cannot be hurt by it.
func Clean(s string) string {
	var b strings.Builder
	Writer{W: &b}.Write([]byte(s))
	return b.String()
}
