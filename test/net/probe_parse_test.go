package nettest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// This file has no build tag, so what the lab harness trusts to tell "refused" from "broken" runs
// (and is tested, in probe_parse_unit_test.go) on any machine.

// askNoAnswer says whether a failed connect or read is the network's answer: nothing came back (a
// drop), or a refusal, a reset, an unreachable report or a local filter's refusal. Anything else,
// such as a source address the namespace doesn't hold or an invalid argument, is a probe that never
// asked the question, and reads as broken.
func askNoAnswer(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	for _, e := range []error{syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.EHOSTUNREACH, syscall.ENETUNREACH,
		syscall.ETIMEDOUT, syscall.EPERM, syscall.EACCES} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// askErrLine is the line the helper prints for a failed dial or read: NOANSWER for the network's
// answer, ERROR for a broken probe. A connect that fails EINVAL is the kernel's answer for a
// blackhole route, so it reads as no answer, but only on a dial with no explicit source address
// (explicitSrc false); on a read, from another call, or with a chosen source it is a bad argument and
// stays ERROR.
func askErrLine(err error, explicitSrc bool) string {
	if askNoAnswer(err) || (!explicitSrc && connectEINVAL(err)) {
		return "NOANSWER " + err.Error()
	}
	return "ERROR " + err.Error()
}

func connectEINVAL(err error) bool {
	var oe *net.OpError
	var se *os.SyscallError
	return errors.As(err, &oe) && oe.Op == "dial" && errors.As(err, &se) && se.Syscall == "connect" &&
		errors.Is(se.Err, syscall.EINVAL)
}

// askResult reads what TestHelperAsk printed. The helper prints "RAN" first, then exactly one of
// "TOKEN <word>" (an answer), "NOANSWER <why>" (a clean drop or refusal) or "ERROR <why>" (a probe
// that is broken). The result is the token, empty for no answer, and an error for everything else:
// a helper that never ran (no "RAN": a bad `ip netns exec`, a wrong -test.run, a namespace that is
// gone), one that died, or one that printed ERROR.
func askResult(out []byte, runErr error) (string, error) {
	ran := false
	verdict, detail := "", ""
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.TrimSpace(l)
		if l == "RAN" {
			ran = true
			continue
		}
		for _, p := range []string{"TOKEN ", "NOANSWER ", "ERROR "} {
			if w, ok := strings.CutPrefix(l, p); ok && ran && verdict == "" {
				verdict, detail = strings.TrimSpace(p), w
			}
		}
	}
	switch {
	case !ran:
		return "", fmt.Errorf("the ask helper never ran (%v): %.300s", runErr, out)
	case verdict == "TOKEN":
		return detail, nil
	case verdict == "NOANSWER":
		return "", nil
	case verdict == "ERROR":
		return "", fmt.Errorf("the ask probe is broken, which is not the same as denied: %s", detail)
	}
	return "", fmt.Errorf("the ask helper ran but said nothing (%v): %.300s", runErr, out)
}

var pingSummary = regexp.MustCompile(`(\d+) packets transmitted, (\d+)(?: packets)? received`)

// pingReplies reads ping's summary line: how many were sent and how many came back.
func pingReplies(out string) (sent, got int, ok bool) {
	m := pingSummary.FindStringSubmatch(out)
	if m == nil {
		return 0, 0, false
	}
	sent, _ = strconv.Atoi(m[1])
	got, _ = strconv.Atoi(m[2])
	return sent, got, true
}

// pingAll says whether every ping came back. ping exits 0 when any one did, so the exit status
// isn't enough.
func pingAll(out string, runErr error) bool {
	sent, got, ok := pingReplies(out)
	return runErr == nil && ok && sent > 0 && got == sent
}

// lockedBuffer is a bytes.Buffer safe to read while a child process's copy goroutine writes it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

