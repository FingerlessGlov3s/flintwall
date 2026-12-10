package cli

import (
	"strings"
	"testing"
)

// A single object with a disabled setting, a service or a component, is turned off with disable and on
// with enable, as a row of a collection is (A-3465): both stage disabled, the way round the word says.
// The controls: a single object with no disabled setting refuses both, and a collection still takes them.
func TestEnableAndDisableOnASingleObject(t *testing.T) {
	_, s := setup(t)
	disabled := func() string {
		return strings.TrimSpace(s.ok("/system/service/ssh get disabled"))
	}
	if got := disabled(); got != "no" {
		t.Fatalf("ssh starts disabled=%s", got)
	}
	if code, msg := s.code("/system/service/ssh disable"); code != ExitOK {
		t.Fatalf("disable on a single object was refused with code %d: %.40s", code, strings.ReplaceAll(msg, ":", " "))
	}
	if got := disabled(); got != "yes" {
		t.Errorf("after disable: disabled=%s", got)
	}
	s.ok("/system/service/ssh enable")
	if got := disabled(); got != "no" {
		t.Errorf("after enable: disabled=%s", got)
	}
	// A single object with no disabled setting has neither command.
	for _, cmd := range []string{"enable", "disable"} {
		if code, _ := s.code("/system/identity " + cmd); code == ExitOK {
			t.Errorf("/system/identity %s was taken, and it has no disabled setting", cmd)
		}
	}
	// A collection takes both, as before.
	s.ok("/test/link add name=wan0")
	s.ok("/test/link disable wan0")
	s.ok("/test/link enable wan0")
}
