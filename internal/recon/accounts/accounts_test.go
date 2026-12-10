package accounts

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/login"
)

// A user whose name is one of the image's own accounts (one the schema's reserved list
// doesn't name) gets no account of its own, and that is said, in an alarm naming the user. The
// control: a user with a free name has an account and no alarm; a base name that is the system's
// is the only one named.
func TestUserNamedLikeABaseAccountIsSaid(t *testing.T) {
	base := t.TempDir()
	os.WriteFile(filepath.Join(base, "passwd"), []byte("root:x:0:0:root:/root:/bin/sh\ntss:x:100:100:tpm:/var/empty:/sbin/nologin\n"), 0o644)
	s := New(Options{BaseDir: base, AccountsDir: t.TempDir()})
	st := State{Users: login.Users{Users: []login.User{{Name: "tss", UID: 2001}, {Name: "alice", UID: 2002}, {Name: "zero", UID: 0}}}}
	files := s.accountFiles(st.Users)
	if !strings.Contains(files["passwd"], "alice:x:2002:") || strings.Contains(files["passwd"], "tss:x:2001") || strings.Contains(files["passwd"], "zero:x:0") {
		t.Fatalf("passwd: %q", files["passwd"])
	}
	var detail string
	for _, a := range s.Alerts(context.Background(), st) {
		if a.Kind == UserWithoutAccountAlarm {
			detail = a.Detail
		}
	}
	if !strings.Contains(detail, "tss") || !strings.Contains(detail, "zero") || strings.Contains(detail, "alice") {
		t.Fatalf("alarm %q", detail)
	}
	free := State{Users: login.Users{Users: []login.User{{Name: "alice", UID: 2002}}}}
	for _, a := range s.Alerts(context.Background(), free) {
		if a.Kind == UserWithoutAccountAlarm {
			t.Fatalf("control: an alarm for a free name: %q", a.Detail)
		}
	}
}

// A rescue shell that ran with rescue.log unwritable reaches the audit log from the core's take
// (A-1001): who, when it opened, and why it wasn't recorded then. Removed once done; control: with
// nothing held there is no such record.
func TestRescueShellWithoutLogLineIsTakenIntoTheAudit(t *testing.T) {
	dir := t.TempDir()
	s := New(Options{CacheDir: dir, Now: func() time.Time { return time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC) }})
	recs, _, err := s.TakeAudit()
	if err != nil || len(recs) != 0 {
		t.Fatalf("control: %+v %v", recs, err)
	}
	at := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	if err := login.RecordRescueShell(dir, login.RescueRecord{Time: at, User: "alice", UID: 2001, Error: "no space left on device"}); err != nil {
		t.Fatal(err)
	}
	recs, done, err := s.TakeAudit()
	if err != nil || len(recs) != 1 {
		t.Fatalf("%+v %v", recs, err)
	}
	r := recs[0]
	if r.Event != "shell.unaudited" || r.User != "alice" || r.Result != "failed" ||
		!strings.Contains(r.Detail, "2026-11-15T12:00:00Z") || !strings.Contains(r.Detail, "no space left on device") {
		t.Errorf("record: %+v", r)
	}
	if err := done(); err != nil {
		t.Fatal(err)
	}
	if recs, _, _ := s.TakeAudit(); len(recs) != 0 {
		t.Errorf("taken twice: %+v", recs)
	}
}

// A user whose group does not resolve, as after a rollback past the group's removal, is named in an
// alarm. Control: users whose groups resolve raise nothing.
func TestUserWithoutGroupIsSaid(t *testing.T) {
	s := New(Options{BaseDir: t.TempDir(), AccountsDir: t.TempDir()})
	st := State{Users: login.Users{Users: []login.User{{Name: "olga", UID: 2001}}}, NoGroup: []string{"olga"}}
	var detail string
	for _, a := range s.Alerts(context.Background(), st) {
		if a.Kind == UserWithoutGroupAlarm {
			detail = a.Detail
		}
	}
	if !strings.Contains(detail, "olga") {
		t.Fatalf("alarm %q", detail)
	}
	st.NoGroup = nil
	for _, a := range s.Alerts(context.Background(), st) {
		if a.Kind == UserWithoutGroupAlarm {
			t.Fatalf("control: an alarm with every group there: %q", a.Detail)
		}
	}
}
