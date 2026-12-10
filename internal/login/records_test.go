package login

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// procTable is a made-up process table: pid to parent and start time.
type procTable map[int][2]uint64

func (p procTable) info(pid int) (int, uint64, error) {
	e, ok := p[pid]
	if !ok {
		return 0, 0, errors.New("no such process")
	}
	return int(e[0]), e[1], nil
}

// A session record is found from any process of the session, by walking up to the process that
// holds the login, and only for that login's user (A-806). A pid used again by a new process,
// a process that has left the session's tree, and another user's login are no record. The first
// lookup is the control.
func TestSessionRecordFoundFromTheSession(t *testing.T) {
	dir := t.TempDir()
	// 1 init, 100 sshd's listener, 500 the connection's privileged process, 600 the session's
	// unprivileged one, 700 the CLI, 900 a process reparented to init.
	procs := procTable{1: {0, 1}, 100: {1, 10}, 500: {100, 111}, 600: {500, 112}, 700: {600, 113}, 900: {1, 114}}
	rec := SessionRecord{User: "alice", Channel: ChannelSSH, From: "2001:db8::10", Method: MethodPublicKey, Time: time.Now()}
	if err := writeSessionRecord(dir, 500, rec, procs.info); err != nil {
		t.Fatal(err)
	}
	if r, ok := findSessionRecord(dir, 700, "alice", procs.info); !ok || r.Method != MethodPublicKey || r.PID != 500 || r.Start != 111 {
		t.Fatalf("control: from the CLI, alice's key login: %+v %v", r, ok)
	}
	if r, ok := findSessionRecord(dir, 500, "alice", procs.info); !ok || r.From != "2001:db8::10" {
		t.Errorf("from the process holding it: %+v %v", r, ok)
	}
	if _, ok := findSessionRecord(dir, 700, "bob", procs.info); ok {
		t.Error("alice's record was taken for bob")
	}
	if _, ok := findSessionRecord(dir, 900, "alice", procs.info); ok {
		t.Error("a process outside the session found its record")
	}
	if _, ok := findSessionRecord(dir, 4242, "alice", procs.info); ok {
		t.Error("a process that can't be read found a record")
	}
	// The connection ends and pid 500 is used again by a new process: the old record is stale.
	procs[500] = [2]uint64{100, 999}
	if _, ok := findSessionRecord(dir, 700, "alice", procs.info); ok {
		t.Error("a record was found under a pid used again")
	}
	// And the core's prune removes it, keeping a live one.
	if err := writeSessionRecord(dir, 600, SessionRecord{User: "alice", Method: MethodPassword}, procs.info); err != nil {
		t.Fatal(err)
	}
	pruneSessions(dir, procs.info)
	es, _ := os.ReadDir(filepath.Join(dir, SessionsDir))
	if len(es) != 1 || es[0].Name() != "600-112.json" {
		var names []string
		for _, e := range es {
			names = append(names, e.Name())
		}
		t.Errorf("after the prune: %v, want only 600-112.json", names)
	}
}

// A record that isn't the record it's named as, edited or moved by hand, is no record.
func TestSessionRecordMustMatchItsName(t *testing.T) {
	dir := t.TempDir()
	procs := procTable{1: {0, 1}, 500: {1, 111}, 501: {1, 222}}
	if err := writeSessionRecord(dir, 500, SessionRecord{User: "alice", Method: MethodPublicKey}, procs.info); err != nil {
		t.Fatal(err)
	}
	if _, ok := findSessionRecord(dir, 500, "alice", procs.info); !ok {
		t.Fatal("control")
	}
	data, err := os.ReadFile(sessionFile(dir, 500, 111))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sessionFile(dir, 501, 222), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := findSessionRecord(dir, 501, "alice", procs.info); ok {
		t.Error("a record copied under another process's name was taken")
	}
}

// Past LoginsMax a refused attempt is counted, not written, and a good login is still written. The
// count comes back with the records, and is cleared only by done (A-805).
func TestLoginsFileIsBounded(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, LoginsFile), []byte(strings.Repeat(" ", LoginsMax)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := RecordLogin(dir, LoginRecord{User: "alice", Channel: ChannelSSH, From: "192.0.2.1", Result: "failed"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := RecordLogin(dir, LoginRecord{User: "alice", Channel: ChannelSSH, From: "2001:db8::1", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	recs, done, err := TakeLogins(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || recs[0].Result != "success" || recs[0].From != "2001:db8::1" || recs[1].Dropped != 3 {
		t.Fatalf("records past the limit: %+v", recs)
	}
	if st, _ := ReadState(dir); st.LoginsDropped != 3 {
		t.Errorf("the count was cleared before done: %d", st.LoginsDropped)
	}
	if err := done(); err != nil {
		t.Fatal(err)
	}
	// Control: under the limit again, a refused attempt is written.
	if err := RecordLogin(dir, LoginRecord{User: "alice", Channel: ChannelSSH, From: "192.0.2.1", Result: "failed"}); err != nil {
		t.Fatal(err)
	}
	if recs, _, _ := TakeLogins(dir); len(recs) != 1 || recs[0].Result != "failed" || recs[0].Dropped != 0 {
		t.Errorf("after the take: %+v", recs)
	}
}

func TestAuthInfoMethod(t *testing.T) {
	for info, want := range map[string]string{
		"":                                       MethodUnknown,
		"password\n":                             MethodPassword,
		"publickey ssh-ed25519 AAAA\n":           MethodPublicKey,
		"password\npublickey ssh-ed25519 AAAA\n": MethodPublicKey,
		"keyboard-interactive\n":                 "keyboard-interactive",
	} {
		if got := AuthInfoMethod(info); got != want {
			t.Errorf("%q: %q, want %q", info, got, want)
		}
	}
}
