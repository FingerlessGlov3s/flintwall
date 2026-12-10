package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/login"
)

// The rescue shell and log decide from the login's session record alone (A-806): a
// recorded password login is refused whatever the environment says, and so is a login with no
// record, even one whose environment says key or console. A recorded key login and the console's
// recorded login are the controls, with an environment saying the opposite.
func TestRescueDecidesFromTheSessionRecord(t *testing.T) {
	rec := func(r login.SessionRecord) lookupLogin {
		return func(user string) (login.SessionRecord, bool) { return r, r.User == user }
	}
	pw := rec(login.SessionRecord{User: "dave", Channel: login.ChannelSSH, Method: login.MethodPassword})
	key := rec(login.SessionRecord{User: "dave", Channel: login.ChannelSSH, Method: login.MethodPublicKey})
	console := rec(login.SessionRecord{User: "dave", Channel: login.ChannelConsole, Method: login.MethodPassword})
	other := rec(login.SessionRecord{User: "erin", Channel: login.ChannelSSH, Method: login.MethodPublicKey})
	none := rec(login.SessionRecord{})
	for _, c := range []struct {
		name   string
		lookup lookupLogin
		ok     bool
	}{
		{"recorded password", pw, false},
		{"control: recorded key", key, true},
		{"control: recorded console", console, true},
		{"no record (A-806)", none, false},
		{"another user's record", other, false},
	} {
		if err := rescueLoginOK(true, "dave", c.lookup); (err == nil) != c.ok {
			t.Errorf("%s: %v, want ok=%v", c.name, err, c.ok)
		}
	}
	if err := rescueLoginOK(false, "dave", none); err != nil {
		t.Errorf("control: no code needed, no record: %v", err)
	}
	c := &login.Cache{Users: login.Users{Users: []login.User{{Name: "dave", UID: 2003, Group: "full", ReadLog: true, SecondFactor: true}}}}
	if rescueLogAllowed(c, 2003, pw) == nil {
		t.Error("the rescue log: a recorded password login got the log")
	}
	if rescueLogAllowed(c, 2003, none) == nil {
		t.Error("the rescue log: a login with no record got the log (A-806)")
	}
	if err := rescueLogAllowed(c, 2003, key); err != nil {
		t.Errorf("the rescue log, control: a recorded key login: %v", err)
	}
}

// The rescue shell's environment has its home where PrepareHome made it, never /tmp (A-807).
func TestRescueEnvHome(t *testing.T) {
	envv := rescueEnv("/run/flintwall/shell/rescue-alice", "alice", "xterm")
	want := map[string]string{"HOME": "/run/flintwall/shell/rescue-alice", "HISTFILE": "/run/flintwall/shell/rescue-alice/.shell_history",
		"USER": "root", "FLINTWALL_SHELL_FOR": "alice"}
	for _, e := range envv {
		k, v, _ := strings.Cut(e, "=")
		if w, ok := want[k]; ok && w != v {
			t.Errorf("%s=%q, want %q", k, v, w)
		}
		if strings.Contains(v, "/tmp") {
			t.Errorf("%s is in /tmp: %q", k, v)
		}
	}
	if rescueHomeName("alice") != "rescue-alice" {
		t.Error(rescueHomeName("alice"))
	}
}

// The rescue shell's line goes in rescue.log, synced, before the shell starts, and a line that
// can't be written refuses the shell (A-1001). Something in the way of the file (a directory where
// it should be) stands in for a full or read-only disk. Control: a working directory takes the
// line, and a second one after it.
func TestRescueNoteRefusesWhenItCantBeWritten(t *testing.T) {
	dir := t.TempDir()
	if err := writeRescueNote(dir, "first\n"); err != nil {
		t.Fatalf("control: %v", err)
	}
	if err := writeRescueNote(dir, "second\n"); err != nil {
		t.Fatalf("control, a second line: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "rescue.log")); string(got) != "first\nsecond\n" {
		t.Errorf("control: rescue.log is %q", got)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "rescue.log")); fi == nil || runtime.GOOS == "linux" && fi.Mode().Perm() != 0o600 {
		t.Errorf("rescue.log isn't root's alone: %v", fi)
	}

	blocked := t.TempDir()
	if err := os.Mkdir(filepath.Join(blocked, "rescue.log"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeRescueNote(blocked, "lost\n"); err == nil {
		t.Error("a rescue line that couldn't be written was reported as written")
	}
	if err := writeRescueNote(filepath.Join(blocked, "missing"), "lost\n"); err == nil {
		t.Error("a rescue line in a directory that isn't there was reported as written")
	}
}

// With rescue.log unwritable the rescue shell is allowed, not refused (A-1001), and it says so: the
// operator sees it, the system log gets a line at once, and a held record waits for the core to take
// into its audit log. Control: with rescue.log working the line is in it, and no system log line or
// held record is made.
func TestRescueNoteUnwritableIsLoudNotRefused(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	var sys []string
	syslog := func(m string) error { sys = append(sys, m); return nil }

	good := t.TempDir()
	var out bytes.Buffer
	noteRescue(good, "alice", 2001, now, &out, syslog)
	if got, _ := os.ReadFile(filepath.Join(good, "rescue.log")); !strings.Contains(string(got), "alice") {
		t.Fatalf("control: rescue.log is %q", got)
	}
	if len(sys) != 0 || out.Len() != 0 {
		t.Errorf("control: noise with rescue.log working: %v %q", sys, out.String())
	}
	if recs, _, _ := login.TakeRescueShells(good); len(recs) != 0 {
		t.Errorf("control: held record with rescue.log working: %+v", recs)
	}

	blocked := t.TempDir()
	if err := os.Mkdir(filepath.Join(blocked, "rescue.log"), 0o700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	noteRescue(blocked, "alice", 2001, now, &out, syslog)
	if len(sys) != 1 || !strings.Contains(sys[0], "alice") || !strings.Contains(sys[0], "2001") || !strings.Contains(sys[0], "rescue.log") {
		t.Errorf("system log line: %v", sys)
	}
	if !strings.Contains(out.String(), "NOT RECORDED") || !strings.Contains(out.String(), "alice") {
		t.Errorf("the operator is not told: %q", out.String())
	}
	recs, _, err := login.TakeRescueShells(blocked)
	if err != nil || len(recs) != 1 || recs[0].User != "alice" || recs[0].UID != 2001 || recs[0].Error == "" || !recs[0].Time.Equal(now) {
		t.Errorf("held record: %+v %v", recs, err)
	}

	// Even with the system log gone and no place for the held record, the operator is told.
	out.Reset()
	noteRescue(filepath.Join(blocked, "missing"), "bob", 2002, now, &out, func(string) error { return errors.New("no /dev/log") })
	if !strings.Contains(out.String(), "bob") || !strings.Contains(out.String(), "no /dev/log") {
		t.Errorf("a shell with nowhere to be recorded was not announced: %q", out.String())
	}
}
