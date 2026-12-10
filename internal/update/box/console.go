package box

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strings"
	"time"
)

// Console confirms an install or activation below the security floor at the box's local console
// (A-810). Only fw-update's -below-floor asks it, and nothing else reaches it.
type Console interface {
	// Confirm says what is about to happen, shows a one-time code on the box's local consoles and
	// nowhere else, and reads it back from the terminal fw-update runs on. It returns that
	// terminal, for the record.
	Confirm(what string) (string, error)
}

// ErrNoConsole is the refusal when there's no console confirmation to be had.
var ErrNoConsole = errors.New("E-UPDATE-FLOOR: going below the security floor is confirmed at the box's local console, serial or display, and nowhere else: never from the API, the web UI or a script")

// localConsoleRe names the kernel's consoles a person can be in front of: virtual terminals, serial
// ports and hypervisor consoles. netconsole and anything else that sends its text off the box isn't
// one, so the code never leaves the box.
var localConsoleRe = regexp.MustCompile(`^(tty[0-9]+|ttyS[0-9]+|ttyAMA[0-9]+|ttyUSB[0-9]+|ttyACM[0-9]+|hvc[0-9]+|xvc[0-9]+)$`)

// LocalConsoles reads /proc/consoles' text: the devices the code is shown on.
func LocalConsoles(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || !localConsoleRe.MatchString(f[0]) {
			continue
		}
		dup := false
		for _, d := range out {
			dup = dup || d == f[0]
		}
		if !dup {
			out = append(out, f[0])
		}
	}
	return out
}

// newCode is the one-time code: 8 digits from the system's random source.
func newCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(100_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%08d", n.Int64()), nil
}

// readCode reads one line from in, or gives up after timeout.
func readCode(in io.Reader, timeout time.Duration) (string, error) {
	got := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(in).ReadString('\n')
		got <- strings.TrimSpace(line)
	}()
	select {
	case s := <-got:
		return s, nil
	case <-time.After(timeout):
		return "", fmt.Errorf("%w: no code typed within %s", ErrNoConsole, timeout)
	}
}

// codeMatches compares in constant time.
func codeMatches(typed, code string) bool {
	return len(typed) == len(code) && subtle.ConstantTimeCompare([]byte(typed), []byte(code)) == 1
}
