package login

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// A key login's fingerprint comes from sshd's own log line (A-413): sshd 10.x leaves
// SSH_AUTH_INFO_0 empty in PAM's account stage, so the helper can't read it there, but sshd logs
// "Accepted publickey for USER from ADDR port N ssh2: TYPE SHA256:..." under the pid of the
// process that holds the login, which is the pid the session record is kept under. The core reads
// the line from logd and matches it to the record by that pid.

// Accepted is one "Accepted publickey" line from sshd.
type Accepted struct {
	User string
	From string
	// Key is the key's fingerprint, SHA256:..., as sshd names it. For a certificate it is the
	// certificate's own.
	Key string
	PID int
}

var acceptedRe = regexp.MustCompile(`^Accepted publickey for (\S+) from (\S+) port [0-9]+ ssh2: \S+ (SHA256:[A-Za-z0-9+/]{43})(?: |$)`)

// ParseAccepted reads sshd's line for a login by key, sent by the process pid. Any other line, a
// password login, or a fingerprint that isn't a SHA-256 one, is not one.
func ParseAccepted(pid int, message string) (Accepted, bool) {
	m := acceptedRe.FindStringSubmatch(message)
	if m == nil || pid <= 1 {
		return Accepted{}, false
	}
	return Accepted{User: m[1], From: m[2], Key: m[3], PID: pid}, true
}

// SSHKey is the key a connection's login used, as sshd's line named it, kept under the pid of
// sshd's process for the connection.
type SSHKey struct {
	Key  string    `json:"key"`
	User string    `json:"user"`
	Time time.Time `json:"time"`
}

// sshKeysKept is how long a connection's key is kept for the audit to find, in the state beside
// the cache.
const sshKeysKept = time.Hour

// sshKeySlack is how far apart a login's record and sshd's line for the same pid may be. A pid
// used again by another connection within this time is not a thing a box with a pid space of tens
// of thousands does; the user must match as well.
const sshKeySlack = 30 * time.Second

// NoteAccepted records what sshd's line says: the key is used at t, the key is set on the login's
// session record if it has none, and it is kept under the connection's pid for the audit of a
// login (TakeRootLogins, TakeLogins). A short session's process may have gone by the time the line
// is read: its audit still gets the key, and there is no session record left to fill.
func NoteAccepted(dir string, a Accepted, t time.Time) error {
	return noteAccepted(dir, a, t, procStat)
}

func noteAccepted(dir string, a Accepted, t time.Time, proc procInfo) error {
	t = t.UTC()
	err := UpdateState(dir, func(s *State) error {
		if s.KeyUsed == nil {
			s.KeyUsed = map[string]time.Time{}
		}
		if t.After(s.KeyUsed[a.Key]) {
			s.KeyUsed[a.Key] = t
		}
		if s.SSHKeys == nil {
			s.SSHKeys = map[string]SSHKey{}
		}
		for k, v := range s.SSHKeys {
			if t.Sub(v.Time) > sshKeysKept {
				delete(s.SSHKeys, k)
			}
		}
		s.SSHKeys[strconv.Itoa(a.PID)] = SSHKey{Key: a.Key, User: a.User, Time: t}
		return nil
	})
	if err != nil {
		return err
	}
	// The session record, if the helper has written it and the process is still there: a key
	// login's has no key of its own.
	_, start, err := proc(a.PID)
	if err != nil {
		return nil
	}
	file := sessionFile(dir, a.PID, start)
	data, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var r SessionRecord
	if json.Unmarshal(data, &r) != nil || r.PID != a.PID || r.Start != start || r.User != a.User || r.Key != "" {
		return nil
	}
	// A line read back from before this login, with the same pid and user, is another connection's: the
	// key of a login is the one sshd named within sshKeySlack of it, as keyOfConnection holds it.
	if !r.Time.IsZero() && t.Sub(r.Time).Abs() > sshKeySlack {
		return nil
	}
	r.Key = a.Key
	out, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeAtomic(file, append(out, '\n'), 0o600, -1)
}

// keyOfConnection is the key sshd's line named for the connection held by pid, for the user's
// login recorded at t, from the state.
func keyOfConnection(s State, pid int, user string, t time.Time) string {
	k, ok := s.SSHKeys[strconv.Itoa(pid)]
	if !ok || k.User != user || t.Sub(k.Time).Abs() > sshKeySlack {
		return ""
	}
	return k.Key
}

// SSHLineWait is how long a taking waits for sshd's line to name the key of a login by key before
// it audits the login without one. The core reads logd twice a second, so a line is usually there
// within a second of the login; a login held back is taken by the next take.
var SSHLineWait = 3 * time.Second

// holdBack wraps done so the lines held back are put back in the file first, under the state lock:
// a crash between the two repeats them, and never loses one.
func holdBack(dir, file string, held []string, done func() error) func() error {
	if len(held) == 0 {
		return done
	}
	return func() error {
		if err := appendLines(dir, file, held); err != nil {
			return err
		}
		return done()
	}
}

func appendLines(dir, file string, lines []string) error {
	unlock, err := lockDir(filepath.Join(dir, LockFile))
	if err != nil {
		return err
	}
	defer unlock()
	f, err := os.OpenFile(filepath.Join(dir, file), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// young says whether a login is recent enough that sshd's line for it may not have been read yet.
// A login stamped in the future, from a clock that moved, is not held for ever.
func young(t time.Time) bool {
	age := time.Since(t)
	return age >= 0 && age < SSHLineWait
}
