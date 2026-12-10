package nettest

import (
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestAskResult(t *testing.T) {
	exit := errors.New("exit status 1")
	cases := []struct {
		name    string
		out     string
		runErr  error
		want    string
		wantErr string
	}{
		{"an answer", "RAN\nTOKEN wan0\n", nil, "wan0", ""},
		{"a clean drop", "RAN\nNOANSWER i/o timeout\n", nil, "", ""},
		{"a refusal", "RAN\nNOANSWER connection refused\n", nil, "", ""},
		{"a broken probe", "RAN\nERROR cannot assign requested address\n", nil, "", "broken"},
		{"a helper that never ran", "exec: no such file\n", exit, "", "never ran"},
		{"a namespace that is gone", "Cannot open network namespace \"x\"\n", exit, "", "never ran"},
		{"ran but said nothing", "RAN\npanic: boom\n", exit, "", "said nothing"},
		{"a token before RAN is not trusted", "TOKEN wan0\n", nil, "", "never ran"},
	}
	for _, c := range cases {
		got, err := askResult([]byte(c.out), c.runErr)
		if c.wantErr == "" && err != nil || c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
			t.Errorf("%s: error %v, want one containing %q", c.name, err, c.wantErr)
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestAskNoAnswer(t *testing.T) {
	op := func(e error) error { return &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", e)} }
	for _, e := range []error{syscall.ECONNREFUSED, syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.ECONNRESET, syscall.EPERM} {
		if !askNoAnswer(op(e)) {
			t.Errorf("%v is the network's answer", e)
		}
	}
	// The near misses: a probe that couldn't ask.
	for _, e := range []error{syscall.EADDRNOTAVAIL, syscall.EINVAL, syscall.EAFNOSUPPORT} {
		if askNoAnswer(op(e)) {
			t.Errorf("%v is a broken probe, not a denial", e)
		}
	}
	if askNoAnswer(errors.New("anything else")) {
		t.Error("an unknown error is not a denial")
	}
}

// TestAskErrLine is the line the helper prints for a failed dial or read. A silent drop (a read
// deadline) and an ICMP refusal on a read are denials; a blackhole route's connect EINVAL is too,
// but only for a dial with no explicit source; everything else stays ERROR.
func TestAskErrLine(t *testing.T) {
	dial := func(e error) error { return &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", e)} }
	read := func(e error) error { return &net.OpError{Op: "read", Err: os.NewSyscallError("read", e)} }
	cases := []struct {
		name string
		err  error
		src  bool
		want string
	}{
		{"read deadline", &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, false, "NOANSWER"},
		{"read refused", read(syscall.ECONNREFUSED), false, "NOANSWER"},
		{"dial timeout", dial(syscall.ETIMEDOUT), false, "NOANSWER"},
		{"blackhole connect EINVAL", dial(syscall.EINVAL), false, "NOANSWER"},
		{"EINVAL with an explicit source", dial(syscall.EINVAL), true, "ERROR"},
		{"EINVAL on a read", read(syscall.EINVAL), false, "ERROR"},
		{"EINVAL not from connect", &net.OpError{Op: "dial", Err: os.NewSyscallError("bind", syscall.EINVAL)}, false, "ERROR"},
		{"source not on the box", dial(syscall.EADDRNOTAVAIL), true, "ERROR"},
		{"parse error", &net.AddrError{Err: "invalid IP address", Addr: "x"}, false, "ERROR"},
		{"unknown", errors.New("anything else"), false, "ERROR"},
	}
	for _, c := range cases {
		if got := askErrLine(c.err, c.src); !strings.HasPrefix(got, c.want+" ") {
			t.Errorf("%s: %q, want %s", c.name, got, c.want)
		}
	}
}

func TestPingAll(t *testing.T) {
	three := "3 packets transmitted, 3 received, 0% packet loss, time 400ms\n"
	two := "3 packets transmitted, 2 received, 33% packet loss, time 402ms\n"
	none := "3 packets transmitted, 0 received, 100% packet loss, time 2000ms\n"
	bsd := "3 packets transmitted, 3 packets received, 0.0% packet loss\n"
	if !pingAll(three, nil) || !pingAll(bsd, nil) {
		t.Error("all three came back")
	}
	if pingAll(two, nil) {
		t.Error("two of three is not all (ping exits 0 on it)")
	}
	if pingAll(none, errors.New("exit status 1")) || pingAll("", nil) || pingAll(three, errors.New("x")) {
		t.Error("no replies, no summary or a failed run is not all")
	}
}
