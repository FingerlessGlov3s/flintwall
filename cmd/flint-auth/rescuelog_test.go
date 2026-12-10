package main

import (
	"bytes"
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/logd/logdtest"
	"flintwall.org/flintwall/internal/login"
)

// With the core down the rescue log gives no more than the core would (A-522): a user whose group
// reads /log, from the login cache, and nobody else. alice, who may, is the control for each refusal.
func TestRescueLogOnlyForGroupsThatRead(t *testing.T) {
	c := &login.Cache{Users: login.Users{Users: []login.User{
		{Name: "alice", UID: 2000, Group: "full", ReadLog: true},
		{Name: "bob", UID: 2001, Group: "no-log"},
		{Name: "carol", UID: 2002, Group: "full", ReadLog: true, Disabled: true},
		{Name: "dave", UID: 2003, Group: "full", ReadLog: true, SecondFactor: true},
	}}}
	rec := func(channel, method string) lookupLogin {
		return func(user string) (login.SessionRecord, bool) {
			return login.SessionRecord{User: user, Channel: channel, Method: method}, true
		}
	}
	console := rec(login.ChannelConsole, login.MethodPassword)
	byPassword := rec(login.ChannelSSH, login.MethodPassword)
	byKey := rec(login.ChannelSSH, login.MethodPublicKey)
	none := func(string) (login.SessionRecord, bool) { return login.SessionRecord{}, false }
	if err := rescueLogAllowed(c, 2000, byPassword); err != nil {
		t.Fatalf("control: alice's group reads /log: %v", err)
	}
	if err := rescueLogAllowed(c, 2001, console); err != errNoLog {
		t.Errorf("bob's group doesn't read /log, even at the console: %v", err)
	}
	for _, uid := range []uint32{2002, 0, 4242} {
		if rescueLogAllowed(c, uid, console) == nil {
			t.Errorf("uid %d: a disabled account, root or an unknown uid got the log", uid)
		}
	}
	if rescueLogAllowed(c, 2003, byPassword) == nil {
		t.Error("dave needs a code, and a password login with the core down got the log")
	}
	if rescueLogAllowed(c, 2003, none) == nil {
		t.Error("dave needs a code, and a login with no session record got the log (A-806)")
	}
	if err := rescueLogAllowed(c, 2003, byKey); err != nil {
		t.Errorf("control: dave by key needs no code: %v", err)
	}
	if err := rescueLogAllowed(c, 2003, console); err != nil {
		t.Errorf("control: dave at the console needs no code: %v", err)
	}
}

// The rescue set's log reads logd itself, as the core that serves /log isn't answering (A-125,
// A-522): the newest lines, a filter on their text, and a refusal of what it doesn't take. A logd
// that isn't answering is said, not taken for an empty log.
func TestRescueLogRead(t *testing.T) {
	f := logdtest.Start(t)
	sock := f.Path
	ctx := context.Background()
	c := logd.NewClient(sock)
	defer c.Close()
	now := time.Now()
	var es []logd.Entry
	for i, m := range []string{"first line", "the core stopped", "third line"} {
		es = append(es, logd.Entry{Time: now.Add(time.Duration(i) * time.Second), Source: "core", Topic: "system",
			Severity: logd.Warning, Program: "flintwalld", Message: m})
	}
	if err := c.Submit(ctx, es, true); err != nil {
		t.Fatal(err)
	}
	read := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := rescueLogRead(sock, args, &out)
		return out.String(), err
	}
	// What was submitted reaches the memory ring a moment later.
	var all string
	var err error
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if all, err = read(); err == nil && strings.Contains(all, "third line") {
			break
		}
	}
	for _, want := range []string{"first line", "the core stopped", "third line", "warning", "flintwalld"} {
		if !strings.Contains(all, want) {
			t.Errorf("the log has no %q:\n%s", want, all)
		}
	}
	if got, err := read("limit=1"); err != nil || strings.Contains(got, "first line") || !strings.Contains(got, "third line") {
		t.Errorf("limit=1, the newest only: %v %q", err, got)
	}
	if got, err := read("text=STOPPED"); err != nil || !strings.Contains(got, "the core stopped") || strings.Contains(got, "third line") {
		t.Errorf("text=, any case: %v %q", err, got)
	}
	if got, err := read("text=nothing-says-this"); err != nil || !strings.Contains(got, "no log lines match") {
		t.Errorf("a filter that matches nothing says so: %v %q", err, got)
	}
	for _, bad := range []string{"limit=0", "limit=x", "since=1h", "text="} {
		if _, err := read(bad); err == nil {
			t.Errorf("%s was taken", bad)
		}
	}
	if _, err := read(); err != nil {
		t.Errorf("control, after the refusals: %v", err)
	}
	if err := rescueLogRead(filepath.Join(t.TempDir(), "none.sock"), nil, io.Discard); err == nil || !strings.Contains(err.Error(), "isn't answering") {
		t.Errorf("no logd: %v", err)
	}
}

// What the rescue log writes holds no control character a terminal would act on, from the
// program, the event, the message or a field value. Controls: the same entry's plain words and the
// visible escape are there, and the lines are still one a line.
func TestRescueLogEscapesWhatItWrites(t *testing.T) {
	f := logdtest.Start(t)
	c := logd.NewClient(f.Path)
	defer c.Close()
	e := logd.Entry{Time: time.Now(), Source: "core", Topic: "system", Severity: logd.Warning, Program: "evil\x1b[2Jprog", Event: "ev\x07ent",
		Message: "plain words \x1b]0;title\x07", Fields: logd.Fields{{K: "detail", V: "acname\x1b[31m red"}}}
	if err := c.Submit(context.Background(), []logd.Entry{e}, true); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		out.Reset()
		if err := rescueLogRead(f.Path, nil, &out); err == nil && strings.Contains(out.String(), "plain words") {
			break
		}
	}
	got := out.String()
	for _, b := range []byte(got) {
		if b < 0x20 && b != '\n' && b != '\t' || b == 0x7f {
			t.Fatalf("a control byte %#x was written: %q", b, got)
		}
	}
	for _, want := range []string{"plain words", `\x1b`, "acname"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
}
