package box

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// The code goes to a person's consoles only: a serial port and a virtual terminal, never
// netconsole, which would send it off the box (A-810).
func TestLocalConsoles(t *testing.T) {
	text := "ttyS0                -W- (EC p a)    4:64\ntty0                 -WU (E  p  )    4:0\nnetcon0              -W- (E     )\nttyS0                -W- (EC p a)    4:64\n"
	if got := LocalConsoles(text); !slices.Equal(got, []string{"ttyS0", "tty0"}) {
		t.Errorf("%v", got)
	}
	// A CDC ACM port is a person's console as a USB serial one is; a name that is neither is not (control).
	if got := LocalConsoles("ttyACM0 -W- (EC p a) 166:0\nttyUSB0 -W- (EC p a) 188:0\nnetcon0 -W- (E)\nttyACMx -W- (E)\n");!slices.Equal(got, []string{"ttyACM0", "ttyUSB0"}) {
		t.Errorf("%v", got)
	}
	if got := LocalConsoles("netcon0 -W- (E)\n"); len(got) != 0 {
		t.Errorf("netconsole counted: %v", got)
	}
}

func TestCodeIsReadOnce(t *testing.T) {
	c, err := newCode()
	if err != nil || len(c) != 8 {
		t.Fatalf("%q %v", c, err)
	}
	got, err := readCode(strings.NewReader(c+"\n"), time.Second)
	if err != nil || !codeMatches(got, c) {
		t.Errorf("the right code: %q %v", got, err)
	}
	if codeMatches(c[:7], c) || codeMatches("", c) || codeMatches(c+"0", c) {
		t.Error("a wrong code matched")
	}
	// Nothing typed: refused after the timeout.
	r := blockingReader{}
	if _, err := readCode(r, 50*time.Millisecond); err == nil {
		t.Error("no code typed, and no refusal")
	}
}

type blockingReader struct{}

func (blockingReader) Read([]byte) (int, error) { select {} }
