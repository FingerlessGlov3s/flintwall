package cli

import (
	"strings"
	"testing"
)

// T-R5B-1, N6. /system/reboot typed alone, with no terminal to type the action in, did nothing and said nothing, and a
// script read exit 0 as done. It refuses and names the actions; the controls are a menu with settings, which
// is still a place to go, and the action itself, which is still run.
func TestActionOnlyMenuAloneIsRefusedInAScript(t *testing.T) {
	_, s := setup(t)
	code, msg := s.code("/system/reboot")
	if code == 0 || !strings.Contains(msg, "reboot") || !strings.Contains(msg, "shutdown") {
		t.Errorf("/system/reboot alone: code %d %q", code, msg)
	}
	if code, msg := s.code("/test/link"); code != 0 {
		t.Errorf("a menu with rows is still a place to go: %d %q", code, msg)
	}
}

// N7. A successful /confirm says so to a script as well as to a terminal. The control is the second /confirm,
// which is refused because nothing waits.
func TestConfirmSaysItConfirmed(t *testing.T) {
	_, s := setup(t)
	s.ok("/test/link add name=lan9")
	s.ok("/commit confirm=5m message=waiting")
	out := s.ok("/confirm")
	if !strings.Contains(out, "confirmed") {
		t.Errorf("/confirm printed %q", out)
	}
	if code, _ := s.code("/confirm"); code == 0 {
		t.Errorf("a second /confirm, with nothing waiting, succeeded")
	}
}

// N10. A masked setting (the IP database's account id) is shown as set in a listing, so it is not in pasted output;
// get reads the value; the control is a setting that is not masked, and an unset masked one, which show as they are.
func TestMaskedSettingIsNotShownInAListing(t *testing.T) {
	masked := &Field{Name: "account-id", Masked: true}
	plain := &Field{Name: "country-edition"}
	r := effRow{Fields: map[string]effField{"account-id": {Value: "4455667"}, "country-edition": {Value: "GeoIP2-Country"}}}
	if got := r.text(masked); got != "(set)" {
		t.Errorf("masked listing text %q", got)
	}
	if got := r.textOf(masked, false); got != "4455667" {
		t.Errorf("get's text %q", got)
	}
	if got := r.text(plain); got != "GeoIP2-Country" {
		t.Errorf("control %q", got)
	}
	if got := (effRow{Fields: map[string]effField{"account-id": {Value: ""}}}).text(masked); got != "" {
		t.Errorf("an unset masked setting shows %q", got)
	}
}

// F10. help names a command by its menu, as a line does, and ? after a command asks for its help instead of being
// refused as an argument. Controls: help with no words is the menu's, and a path that is no menu falls back to it.
func TestHelpForAPathCommandAndQuestionMark(t *testing.T) {
	_, s := setup(t)
	root := s.ok("help")
	for _, line := range []string{"help /test/route add", "help /test/route add ?", "/test/route add ?", "/test/route help add"} {
		out := s.ok(line)
		if out == root || !strings.Contains(out, "/test/route add") || !strings.Contains(out, "dst=") {
			t.Errorf("%s printed:\n%s", line, out)
		}
	}
	if out := s.ok("help /test/route"); !strings.Contains(out, "/test/route") || !strings.Contains(out, "commands:") || out == root {
		t.Errorf("help /test/route printed:\n%s", out)
	}
	s.ok("/test")
	if out := s.ok("help route add"); !strings.Contains(out, "/test/route add") {
		t.Errorf("help route add, from /test:\n%s", out)
	}
	// An action's arguments, as /ip/route lookup's would be.
	if out := s.ok("/system/reboot reboot ?"); !strings.Contains(out, "force=") {
		t.Errorf("an action's ?:\n%s", out)
	}
}
