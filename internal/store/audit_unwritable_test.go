package store

import (
	"errors"
	"testing"
	"time"
)

// An append that fails because the log can't be written says so with ErrAuditUnwritable (SHELL-AUDIT-1,
// A-1003): a closed file, a failed sync and a log that needs repair. Control: a working log appends,
// and a failure that is not about writing is not marked.
func TestAppendFailureSaysUnwritable(t *testing.T) {
	now := func() time.Time { return time.Unix(1700000000, 0) }
	a, err := OpenAudit(t.TempDir(), now)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Append(AuditEntry{Event: "x"}); err != nil {
		t.Fatalf("control: %v", err)
	}
	restore := a.InjectSyncFailure(errors.New("no space left on device"))
	err = a.Append(AuditEntry{Event: "y"})
	if !errors.Is(err, ErrAuditUnwritable) || err.Error() != "no space left on device" {
		t.Errorf("failed sync: %v", err)
	}
	restore()
	if err := a.Append(AuditEntry{Event: "z"}); err != nil {
		t.Errorf("after the failure cleared: %v", err)
	}
	a.broken = errors.New("audit log needs repair")
	if err := a.Append(AuditEntry{Event: "b"}); !errors.Is(err, ErrAuditUnwritable) {
		t.Errorf("broken log: %v", err)
	}
	a.broken = nil
	a.f.Close()
	if err := a.Append(AuditEntry{Event: "c"}); !errors.Is(err, ErrAuditUnwritable) {
		t.Errorf("closed log: %v", err)
	}
	// Not about writing: an entry that can't be encoded.
	a2, _ := OpenAudit(t.TempDir(), now)
	defer a2.Close()
	if err := a2.Append(AuditEntry{Event: "n", Time: time.Date(20000, 1, 1, 0, 0, 0, 0, time.UTC)}); err == nil || errors.Is(err, ErrAuditUnwritable) {
		t.Errorf("an entry that can't be encoded: %v", err)
	}
}
