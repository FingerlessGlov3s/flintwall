package all

import (
	"slices"
	"strings"
	"testing"
)

// Every tool is a command whose path runs it (A-5500), and the tools with a target take it as a bare word: the
// first required argument of each. The expectation is written here from the tools' purpose, not read from the
// declarations, so a tool that loses its mark or marks the wrong argument fails.
func TestToolsAreCommandsWithTheirTargetFirst(t *testing.T) {
	r, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"/tool/ping": "address", "/tool/traceroute": "address", "/tool/dns-lookup": "name",
		"/tool/bandwidth-test": "address", "/tool/wol": "mac", "/tool/capture": "interface", "/tool/traffic": "interface",
		"/tool/bandwidth-server": "", "/tool/firewall-trace": "",
	}
	for _, p := range r.Paths() {
		if strings.HasPrefix(p, "/tool/") {
			if _, ok := want[p]; !ok {
				t.Errorf("%s is a tool this test does not know: say whether it is a command and what it takes first", p)
			}
		}
	}
	for p, pos := range want {
		o := r.Object(p)
		if o == nil {
			t.Errorf("%s: missing", p)
			continue
		}
		if o.Runs != "run" {
			t.Errorf("%s runs %q, want run", p, o.Runs)
		}
		var got []string
		for _, a := range o.Actions {
			for _, f := range a.Args {
				if f.Positional {
					got = append(got, a.Name+" "+f.Name)
					if !strings.Contains(f.Help, "given first without its name") {
						t.Errorf("%s %s: the help does not say it can be given first: %q", p, f.Name, f.Help)
					}
				}
			}
		}
		switch {
		case pos == "" && len(got) > 0:
			t.Errorf("%s: %v take a bare word, and it has no target", p, got)
		case pos != "" && !slices.Equal(got, []string{"run " + pos}):
			t.Errorf("%s: %v take a bare word, want run %s", p, got, pos)
		}
	}
}

// Every menu that is a single object with no settings is decided (A-5500): a command whose path runs it, or one
// of the menus named here, whose verbs the CLI works out from what they have (actions alone, or status alone).
// A new one fails here until it is put in one place or the other.
func TestMenusWithNoSettingsAreDecided(t *testing.T) {
	r, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	decided := map[string]string{
		"/system/reboot":     "actions alone, which disrupt: never run by the path",
		"/firewall/simulate": "actions alone: evaluate takes a whole packet, so nothing is first",
		"/system/resource":   "status alone: print, get, monitor",
		"/system/ha/status":  "status alone: print, get, monitor",
	}
	seen := map[string]bool{}
	for _, p := range r.Paths() {
		o := r.Object(p)
		if o.View || o.Personal || len(o.Fields) > 0 || o.Kind.String() != "singleton" {
			continue
		}
		if o.Runs != "" {
			continue
		}
		seen[p] = true
		if decided[p] == "" {
			t.Errorf("%s has no settings and is neither a command nor decided here", p)
		}
	}
	for p := range decided {
		if !seen[p] {
			t.Errorf("%s is decided here and is no longer a menu with no settings that runs nothing", p)
		}
	}
}
