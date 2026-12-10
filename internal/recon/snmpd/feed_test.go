package snmpd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The four programs that read the core's own statuses: the core writes each value to a file, and the
// script prints it, or "none" when there is no value or it has gone stale.
func TestFedProgramsServeTheCoresStatus(t *testing.T) {
	dir := t.TempDir()
	s := New(Options{Dir: dir})
	s.SetFeeds(Feeds{
		Alarms:    func() (int, int) { return 3, 1 },
		Update:    func() string { return "on-trial" },
		NTPOffset: func() string { return "0.000123" },
		HARole:    func() string { return "" }, // a box with no pair has nothing to say
	})
	// Not configured: nothing is written, and the control below reads nothing.
	s.WriteFeeds()
	if _, err := os.Stat(filepath.Join(dir, "feed")); err == nil {
		t.Fatal("values are written with no such program configured")
	}
	s.feedNames = []string{"alarms", "update-state", "ntp-offset", "ha-role"}
	s.WriteFeeds()
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, "feed", name))
		if err != nil {
			return "-"
		}
		return strings.TrimSpace(string(b))
	}
	if read("alarms") != "3 1" || read("update-state") != "on-trial" || read("ntp-offset") != "0.000123" {
		t.Errorf("fed values: %q %q %q", read("alarms"), read("update-state"), read("ntp-offset"))
	}
	if read("ha-role") != "-" {
		t.Errorf("an empty value is written as %q", read("ha-role"))
	}
	for _, n := range []string{"alarms", "update-state", "ntp-offset", "ha-role"} {
		sc := s.extendScript(n)
		if !strings.HasPrefix(sc, "#!/bin/sh\n") || !strings.Contains(sc, filepath.ToSlash(filepath.Join(dir, "feed", n))) || strings.Contains(sc, "zpool") {
			t.Errorf("%s: %q", n, sc)
		}
	}
	// Run the scripts where there is a shell.
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh to run the programs with; the lab test reads them with snmpwalk")
	}
	run := func(n string) string {
		p := filepath.Join(dir, "prog-"+n)
		os.WriteFile(p, []byte(s.extendScript(n)), 0o755)
		out, err := exec.Command(sh, p).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", n, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if run("alarms") != "3 1" || run("update-state") != "on-trial" || run("ha-role") != "none" {
		t.Errorf("programs: %q %q %q", run("alarms"), run("update-state"), run("ha-role"))
	}
	// A value the core has stopped writing is "none" once it is a minute old.
	old := time.Now().Add(-2 * time.Minute)
	os.Chtimes(filepath.Join(dir, "feed", "alarms"), old, old)
	if got := run("alarms"); got != "none" {
		t.Errorf("a stale value reads %q", got)
	}
	// Removing the programs from the config removes what was written.
	s.feedNames = []string{"version"}
	s.WriteFeeds()
	if _, err := os.Stat(filepath.Join(dir, "feed")); err == nil {
		t.Error("the values stay after the programs are gone")
	}
}
