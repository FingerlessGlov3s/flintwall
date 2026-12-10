package commit

import (
	"fmt"
	"time"
)

// SnapshotDecodes is how many revision snapshots the engine has decoded from the commit log.
func SnapshotDecodes(e *Engine) int64 { return e.decodes.Load() }

// SetAuditExportMax sets the most bytes of lines one audit export holds, and returns what puts it back.
func SetAuditExportMax(n int) func() {
	old := auditExportMaxBytes
	auditExportMaxBytes = n
	return func() { auditExportMaxBytes = old }
}

// SetPasswordCheckWait sets how long a current-password check waits for a place, and returns what puts it back.
func SetPasswordCheckWait(d time.Duration) func() {
	old := PasswordCheckWait
	PasswordCheckWait = d
	return func() { PasswordCheckWait = old }
}

// HoldPasswordChecks takes n of the current-password places and marks user (if not empty) as having a check
// running, and returns what gives them back.
func HoldPasswordChecks(e *Engine, n int, user string) func() {
	p := &e.pwChecks
	p.mu.Lock()
	p.init()
	p.mu.Unlock()
	for i := 0; i < n; i++ {
		p.take(fmt.Sprintf("held-%d", i))
	}
	if user != "" {
		p.mu.Lock()
		p.init()
		p.byUser[user] = true
		p.mu.Unlock()
	}
	return func() {
		for i := 0; i < n; i++ {
			<-p.sem
			p.mu.Lock()
			delete(p.byUser, fmt.Sprintf("held-%d", i))
			p.mu.Unlock()
		}
		if user != "" {
			p.mu.Lock()
			delete(p.byUser, user)
			p.mu.Unlock()
		}
	}
}

// RecordReads is how many commit records the engine has read whole.
func RecordReads(e *Engine) int64 { return e.commits.RecordReads() }
