package commit_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/testbox"
)

// tamper breaks the first commit record the way TestTamperedHistoryRaisesAnAlarm does.
func tamper(t *testing.T, b *testbox.Box) {
	t.Helper()
	p := filepath.Join(b.Dir, "config", "commits", "00000001.commit.json")
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(strings.Replace(string(data), "alice", "mallo", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

func verifyBox(t *testing.T) (*testbox.Box, commit.Actor) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(a, c)
	return b, a
}

// The verify the API serves needs the audit log's path. Control: an actor who may read it
// gets a result, and one who may read everything else is refused.
func TestVerifyIntegrityNeedsTheAuditPath(t *testing.T) {
	b, a := verifyBox(t)
	if res, err := b.Engine.VerifyIntegrity(a); err != nil || !res.OK() {
		t.Fatalf("control: %v %+v", err, res)
	}
	r := a
	r.Allow = func(path, verb string) bool { return path != "/system/logging/audit" }
	_, err := b.Engine.VerifyIntegrity(r)
	var ce *commit.Error
	if !errors.As(err, &ce) || ce.Kind != commit.ErrForbidden {
		t.Fatalf("an actor denied the audit path got %v", err)
	}
}

// A read doesn't raise an alarm, and the walk is reused for a while, then redone. The
// expected results follow the log's real state: intact, tampered but cached, then tampered and seen.
func TestVerifyIntegrityIsCachedAndRaisesNothing(t *testing.T) {
	b, a := verifyBox(t)
	if res, err := b.Engine.VerifyIntegrity(a); err != nil || !res.OK() {
		t.Fatalf("intact: %v %+v", err, res)
	}
	tamper(t, b)
	if res, _ := b.Engine.VerifyIntegrity(a); !res.OK() {
		t.Error("a second call just after the first walked the log again")
	}
	b.Clock.Advance(commit.IntegrityCacheTTL + time.Second)
	res, err := b.Engine.VerifyIntegrity(a)
	if err != nil || res.CommitLog == nil {
		t.Fatalf("the break wasn't reported after the cache expired: %v %+v", err, res)
	}
	if al := b.Engine.Alarms(); len(al) != 0 {
		t.Errorf("a read raised alarms: %+v", al)
	}
	// Control: the check the daemon runs after boot does raise it.
	if _, err := b.Engine.CheckIntegrity(); err != nil {
		t.Fatal(err)
	}
	if al := b.Engine.Alarms(); len(al) == 0 {
		t.Error("the boot check no longer raises the alarm")
	}
}
