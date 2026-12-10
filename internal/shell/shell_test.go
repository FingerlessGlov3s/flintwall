package shell

import (
	"strings"
	"testing"
)

// The root shell's prompt is red on a terminal that shows colour, with the codes inside \[ \]
// so bash gives them no width. On a dumb terminal or a VT100, the control, it has none (A-459).
func TestRootPromptIsRed(t *testing.T) {
	ps1 := func(term string) string {
		for _, e := range env(Options{TERM: term, User: "alice", Shell: "/bin/bash"}) {
			if v, ok := strings.CutPrefix(e, "PS1="); ok {
				return v
			}
		}
		t.Fatalf("no PS1 for TERM=%q", term)
		return ""
	}
	red := ps1("xterm-256color")
	if !strings.HasPrefix(red, `\[\e[1;31m\]`) || !strings.Contains(red, `\[\e[0m\]`) {
		t.Errorf("not red on xterm: %q", red)
	}
	if !strings.Contains(red, "(shell for alice)") || !strings.Contains(red, "#") {
		t.Errorf("the prompt lost its text: %q", red)
	}
	for _, term := range []string{"dumb", "vt100", ""} {
		if p := ps1(term); strings.Contains(p, `\e[`) {
			t.Errorf("control: colour on TERM=%q: %q", term, p)
		}
	}
}

// A shell with no home of its own, as /system/shell command= runs one, has HOME at /, root's,
// and no history file: never a path in /tmp that another account could make first (A-807).
// A shell with a home, the control, has it and its history there.
func TestNoHomeIsNotTmp(t *testing.T) {
	get := func(o Options, name string) string {
		for _, e := range env(o) {
			if v, ok := strings.CutPrefix(e, name+"="); ok {
				return v
			}
		}
		return ""
	}
	if h, hist := get(Options{}, "HOME"), get(Options{}, "HISTFILE"); h != "/" || hist != "/dev/null" {
		t.Errorf("no home: HOME=%q HISTFILE=%q", h, hist)
	}
	o := Options{Home: HomeBase + "/session-x"}
	if h, hist := get(o, "HOME"), get(o, "HISTFILE"); h != o.Home || hist != o.Home+"/.shell_history" {
		t.Errorf("control: HOME=%q HISTFILE=%q", h, hist)
	}
	if strings.HasPrefix(HomeBase, "/tmp") || !strings.HasPrefix(HomeBase, "/run/") {
		t.Errorf("root shells' homes are under %s", HomeBase)
	}
}
