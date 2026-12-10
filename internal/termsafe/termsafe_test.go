package termsafe

import (
	"bytes"
	"testing"
)

// S-7: what the CLI prints from the box, or fw-addon inspect from a package, reaches the terminal with its control characters shown,
// not obeyed: an escape sequence, a C1 control as UTF-8 or as a lone byte, a carriage return and a
// bidirectional override. The controls: newlines, tabs and other text, accents included, pass as
// they are.
func TestWriter(t *testing.T) {
	for in, want := range map[string]string{
		"plain text\nand a\ttab": "plain text\nand a\ttab",
		"café, 2001:db8::1":      "café, 2001:db8::1",
		"up\x1b[2A\x1b[Jhidden":  "up\\x1b[2A\\x1b[Jhidden",
		"title\x1b]0;x\x07":      "title\\x1b]0;x\\x07",
		"cr\rover":               "cr\\x0dover",
		"c1 \u009b2A":            "c1 \\u009b2A",
		"lone \x9b2A":            "lone \\x9b2A",
		"bidi \u202etxt":         "bidi \\u202etxt",
		"del\x7f":                "del\\x7f",
	} {
		var b bytes.Buffer
		n, err := Writer{&b}.Write([]byte(in))
		if err != nil || n != len(in) || b.String() != want {
			t.Errorf("%q: got %q (%d, %v), want %q", in, b.String(), n, err, want)
		}
	}
}
