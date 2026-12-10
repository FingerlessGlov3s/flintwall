package accounts

import (
	"context"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/login"
)

// LogReader is what the SSH log watcher needs of logd: *logd.Client.
type LogReader interface {
	Follow(ctx context.Context, f logd.Filter, each func(logd.Entry), lost func(uint64)) error
}

// sshRetry is how long the watcher waits before it follows again when logd goes away or refuses.
const sshRetry = 2 * time.Second

// WatchSSH reads sshd's own "Accepted publickey" lines from logd until ctx ends, and gives each to
// the login state: the key's last use, its place on the session record, and the key the audit of
// the login names (A-413). sshd 10.x leaves SSH_AUTH_INFO_0 empty in PAM's account stage, so the
// helpers can't learn the key themselves. A line counts only from a process of root's that calls
// itself sshd, which a user's own syslog call can't, and only for a process that still holds a
// login. logd not answering is retried.
//
// It follows rather than polls: a poll with no action named made logd search every log
// file on disk each time, and the watcher never stops. logd pushes each matching line as it
// processes it, and a follow's one look back at the start (and again after a break, from the newest
// id seen) finds the lines that came while the core was not watching.
func (s *Subsystem) WatchSSH(ctx context.Context, r LogReader) {
	var after uint64
	for ctx.Err() == nil {
		_ = r.Follow(ctx, logd.Filter{Text: "Accepted publickey", After: after, Limit: 1000}, func(e logd.Entry) {
			if e.ID <= after && after != 0 {
				return
			}
			after = max(after, e.ID)
			s.noteSSHLine(&e)
		}, nil)
		select {
		case <-ctx.Done():
			return
		case <-time.After(sshRetry):
		}
	}
}

// noteSSHLine handles one line.
func (s *Subsystem) noteSSHLine(e *logd.Entry) {
	if !strings.HasPrefix(e.Program, "sshd") || e.UID == nil || *e.UID != 0 {
		return
	}
	a, ok := login.ParseAccepted(e.PID, e.Message)
	if !ok {
		return
	}
	s.noted(a, e.Time) // a process that has gone has no login to note
}
