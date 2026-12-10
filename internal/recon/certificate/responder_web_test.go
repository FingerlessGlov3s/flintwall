package certificate

import (
	"net"
	"testing"
	"time"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func listening(port int) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(port)), 300*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func itoa(n int) string {
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}

// While the web service owns the port the responder binds nothing (A-1534): a challenge is held for
// the web service to ask for, the port stays free for it, and turning the hand-over on closes a
// listener the responder had. With it off the responder binds as before, which is the control.
func TestResponderYieldsThePortToTheWebService(t *testing.T) {
	r := &responder{port: freePort(t), tokens: map[string]string{}}
	if err := r.add("tok1", "tok1.key"); err != nil {
		t.Fatal(err)
	}
	if !listening(r.port) {
		t.Fatal("control: the responder does not listen when it owns the port")
	}
	r.setExternal(true)
	if listening(r.port) {
		t.Error("the responder kept its listener after the web service took the port")
	}
	if err := r.add("tok2", "tok2.key"); err != nil {
		t.Fatal(err)
	}
	if listening(r.port) {
		t.Error("the responder bound the port while the web service owns it")
	}
	s := &Subsystem{responder: r}
	if ka, ok := s.ChallengeResponse("tok2"); !ok || ka != "tok2.key" {
		t.Errorf("the web service cannot get the token: %q %v", ka, ok)
	}
	if _, ok := s.ChallengeResponse("nope"); ok {
		t.Error("an unknown token has an answer")
	}
	// The port is free for the web service to bind.
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", itoa(r.port)))
	if err != nil {
		t.Errorf("the port is not free: %v", err)
	} else {
		l.Close()
	}
	r.setExternal(false)
	r.remove("tok1")
	r.remove("tok2")
	if err := r.add("tok3", "k"); err != nil || !listening(r.port) {
		t.Errorf("after the hand-over ends the responder binds again: %v", err)
	}
	r.stop()
}
