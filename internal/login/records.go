package login

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Every login on SSH and the console, good or refused, is recorded by the helper that saw it, the
// PAM helper or the console's login program, and the core moves the records into the audit log, as
// it does root's (A-413, A-805). A good login also leaves a session record, keyed by the process
// that holds the login, which the core reads to learn how a session it's asked to open was really
// logged in: by key or by password, from where. That, not what the client says about itself,
// decides whether a second factor is asked (A-806). Both are root's alone.

const (
	// LoginsFile is every login and refused attempt, appended as each happens.
	LoginsFile = "logins.jsonl"
	// SessionsDir holds one record per logged-in session, named by its process's pid and start time.
	SessionsDir = "sessions"
	// LoginsMax is how big the logins file may grow before the core takes it. Past it, refused
	// attempts are counted, not recorded, so someone guessing from the internet can't fill the
	// disk. A good login is always recorded.
	LoginsMax = 1 << 20
)

// Login methods, as sshd names them in SSH_AUTH_INFO_0.
const (
	MethodPassword  = "password"
	MethodPublicKey = "publickey"
	MethodUnknown   = "unknown"
)

// LoginRecord is one login or refused attempt, as a helper saw it. It never holds a password,
// and a name the cache doesn't know isn't kept, as it can be a password typed into the wrong
// prompt.
type LoginRecord struct {
	Time    time.Time `json:"time"`
	User    string    `json:"user,omitempty"`
	Channel string    `json:"channel"`
	From    string    `json:"from,omitempty"`
	Method  string    `json:"method,omitempty"`
	Key     string    `json:"key,omitempty"`
	Result  string    `json:"result"`
	Reason  string    `json:"reason,omitempty"`
	// PID is the SSH connection's process, on a good login by key, so a key sshd's log line names
	// for it can be added when the helper couldn't read it (A-413).
	PID int `json:"pid,omitempty"`
	// Bad holds a line of the file that didn't parse, so it reaches the audit log as it was.
	Bad string `json:"bad,omitempty"`
	// Dropped, on a record the core makes when it takes them, counts refused attempts that
	// weren't recorded as the file was full.
	Dropped int `json:"-"`
}

// Clean makes a name or reason from a login attempt safe to record: printable, one line, and
// no longer than 64 characters.
func Clean(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == 64 {
			b.WriteString("...")
			break
		}
		if !unicode.IsPrint(r) {
			r = '?'
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// AuthInfoMethod is how sshd says a login was made, from SSH_AUTH_INFO_0: publickey if a key was
// any part of it, else the method of the last line, and unknown if sshd said nothing.
func AuthInfoMethod(info string) string {
	method := ""
	for _, l := range strings.Split(info, "\n") {
		m, _, _ := strings.Cut(strings.TrimSpace(l), " ")
		switch {
		case m == MethodPublicKey:
			return MethodPublicKey
		case m != "":
			method = Clean(m)
		}
	}
	if method == "" {
		return MethodUnknown
	}
	return method
}

// RecordLogin appends a login or refused attempt to the record the core moves into the audit log.
// A refused attempt past LoginsMax is counted instead, and the count is audited when the core
// takes the file, so nothing is dropped unseen.
func RecordLogin(dir string, r LoginRecord) error {
	r.Time = r.Time.UTC()
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return UpdateState(dir, func(s *State) error {
		path := filepath.Join(dir, LoginsFile)
		fi, statErr := os.Stat(path)
		if statErr == nil && fi.Size() >= LoginsMax && r.Result != "success" {
			s.LoginsDropped++
			return nil
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.Write(append(line, '\n')); err != nil {
			f.Close()
			return err
		}
		if err := f.Sync(); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		if errors.Is(statErr, fs.ErrNotExist) {
			return syncDir(dir)
		}
		return nil
	})
}

// TakeLogins reads the logins recorded since the last take, with a record for any refused
// attempts that were only counted. done removes them once they're in the audit log; until then
// they stay, so a crash repeats an entry and never loses one. Session records whose process has
// gone are removed here too.
func TakeLogins(dir string) ([]LoginRecord, func() error, error) {
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, func() error { return nil }, nil
	}
	pruneSessions(dir, procStat)
	lines, done, err := takeLines(dir, LoginsFile)
	if err != nil {
		return nil, nil, err
	}
	var out []LoginRecord
	for _, text := range lines {
		var l LoginRecord
		if err := json.Unmarshal([]byte(text), &l); err != nil {
			l = LoginRecord{Bad: text}
		}
		out = append(out, l)
	}
	st, err := ReadState(dir)
	if err != nil {
		return nil, nil, err
	}
	var held []string
	kept := out[:0]
	for i, l := range out {
		if l.Key == "" && l.PID > 0 {
			l.Key = keyOfConnection(st, l.PID, l.User, l.Time)
			if l.Key == "" && young(l.Time) {
				held = append(held, lines[i]) // sshd's line may not have been read yet: next take
				continue
			}
		}
		kept = append(kept, l)
	}
	out = kept
	dropped := st.LoginsDropped
	if dropped > 0 {
		out = append(out, LoginRecord{Dropped: dropped})
	}
	done = holdBack(dir, LoginsFile, held, done)
	return out, func() error {
		if err := done(); err != nil {
			return err
		}
		if dropped == 0 {
			return nil
		}
		return UpdateState(dir, func(s *State) error {
			s.LoginsDropped = max(0, s.LoginsDropped-dropped)
			return nil
		})
	}, nil
}

// takeLines moves a file of records aside under the state lock and reads it. done removes what
// was taken.
func takeLines(dir, file string) ([]string, func() error, error) {
	path := filepath.Join(dir, file)
	taking := path + ".taking"
	unlock, err := lockDir(filepath.Join(dir, LockFile))
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	if _, err := os.Stat(taking); errors.Is(err, fs.ErrNotExist) {
		// Nothing left from an earlier take: start one from what's there now.
		if err := os.Rename(path, taking); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, func() error { return nil }, nil
			}
			return nil, nil, err
		}
	}
	data, err := os.ReadFile(taking)
	if err != nil {
		return nil, nil, err
	}
	// Split, not scanned: a scanner stops at a line longer than its buffer, and would drop
	// every record after it without a word.
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		if text := strings.TrimSpace(l); text != "" {
			out = append(out, text)
		}
	}
	done := func() error {
		if err := os.Remove(taking); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return out, done, nil
}

// SessionRecord is how a logged-in session was made, as the helper that let it in saw it. It's
// kept under the process that holds the login: sshd's privileged process for the connection,
// which every process of the session descends from, or the console's login program, which
// becomes the CLI.
type SessionRecord struct {
	Time    time.Time `json:"time"`
	User    string    `json:"user"`
	Channel string    `json:"channel"`
	From    string    `json:"from,omitempty"`
	Method  string    `json:"method"`
	Key     string    `json:"key,omitempty"`
	PID     int       `json:"pid"`
	Start   uint64    `json:"start"`
}

// procInfo reads a process's parent and start time, in clock ticks since boot. A pid and a start
// time together name one process: a pid used again has a later start.
type procInfo func(pid int) (ppid int, start uint64, err error)

func sessionFile(dir string, pid int, start uint64) string {
	return filepath.Join(dir, SessionsDir, fmt.Sprintf("%d-%d.json", pid, start))
}

// WriteSessionRecord records how the session held by process pid was logged in. The directory is
// made root's, mode 0700, and refused if it's anything else.
func WriteSessionRecord(dir string, pid int, r SessionRecord) error {
	return writeSessionRecord(dir, pid, r, procStat)
}

func writeSessionRecord(dir string, pid int, r SessionRecord, proc procInfo) error {
	_, start, err := proc(pid)
	if err != nil {
		return fmt.Errorf("the login's process %d: %w", pid, err)
	}
	sd := filepath.Join(dir, SessionsDir)
	if err := os.Mkdir(sd, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := privateDir(sd); err != nil {
		return err
	}
	r.PID, r.Start, r.Time = pid, start, r.Time.UTC()
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeAtomic(sessionFile(dir, pid, start), append(data, '\n'), 0o600, -1)
}

// passwordFile is the mark the auth stage leaves for the account stage of the same connection.
func passwordFile(dir string, pid int, start uint64) string {
	return filepath.Join(dir, SessionsDir, fmt.Sprintf("%d-%d.password", pid, start))
}

// MarkPassword notes that the login held by process pid passed a password check. sshd's PAM auth
// stage runs only for a password, and its account stage runs for every login, both in sshd's
// privileged process for the connection; sshd gives the account stage nothing that says how the
// login was made (SSH_AUTH_INFO_0 is empty there on 10.x: the privileged process hasn't been told
// yet). So the account stage reads this mark: there, the login was by password; not there, by
// key. The auth stage refuses a password whose mark can't be written, so a missing mark never
// stands for a password that got through (A-806).
func MarkPassword(dir string, pid int) error {
	_, start, err := procStat(pid)
	if err != nil {
		return fmt.Errorf("the login's process %d: %w", pid, err)
	}
	sd := filepath.Join(dir, SessionsDir)
	if err := os.Mkdir(sd, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := privateDir(sd); err != nil {
		return err
	}
	return writeAtomic(passwordFile(dir, pid, start), []byte("password\n"), 0o600, -1)
}

// TakePasswordMark reports whether the login held by process pid passed a password check, and
// removes the mark. An error means it can't be told.
func TakePasswordMark(dir string, pid int) (bool, error) {
	_, start, err := procStat(pid)
	if err != nil {
		return false, err
	}
	sd := filepath.Join(dir, SessionsDir)
	if _, err := os.Lstat(sd); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err := privateDir(sd); err != nil {
		return false, err
	}
	err = os.Remove(passwordFile(dir, pid, start))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, err
}

// maxDepth bounds the walk from a process up to the one holding its login.
const maxDepth = 32

// FindSessionRecord finds how the session a process belongs to was logged in: the record of the
// nearest process above it, itself included, that holds a login, as long as that login was the
// same user's. Anything else, no record, another user's, a process that can't be read, is no
// record, and the caller treats the login as made by password.
func FindSessionRecord(dir string, pid int, user string) (SessionRecord, bool) {
	return findSessionRecord(dir, pid, user, procStat)
}

func findSessionRecord(dir string, pid int, user string, proc procInfo) (SessionRecord, bool) {
	if dir == "" || pid <= 0 || user == "" {
		return SessionRecord{}, false
	}
	for range maxDepth {
		if pid <= 1 {
			return SessionRecord{}, false
		}
		ppid, start, err := proc(pid)
		if err != nil {
			return SessionRecord{}, false
		}
		var r SessionRecord
		data, err := os.ReadFile(sessionFile(dir, pid, start))
		if err == nil {
			if json.Unmarshal(data, &r) != nil || r.PID != pid || r.Start != start || r.User != user {
				return SessionRecord{}, false
			}
			return r, true
		}
		pid = ppid
	}
	return SessionRecord{}, false
}

// pruneSessions removes the records of processes that have gone.
func pruneSessions(dir string, proc procInfo) {
	sd := filepath.Join(dir, SessionsDir)
	es, err := os.ReadDir(sd)
	if err != nil {
		return
	}
	for _, e := range es {
		if strings.HasPrefix(e.Name(), ".") {
			continue // a record being written
		}
		name := strings.TrimSuffix(strings.TrimSuffix(e.Name(), ".json"), ".password")
		p, s, ok := strings.Cut(name, "-")
		pid, err1 := strconv.Atoi(p)
		start, err2 := strconv.ParseUint(s, 10, 64)
		if ok && err1 == nil && err2 == nil {
			if _, now, err := proc(pid); err == nil && now == start {
				continue
			}
		}
		os.Remove(filepath.Join(sd, e.Name()))
	}
}

// RescueUnauditedFile holds the records of rescue shells that ran with rescue.log unwritable, one JSON
// line each, until the core takes them into its audit log (A-1001). It is a second, small place to
// record to, apart from rescue.log, and the same take-and-remove as the logins file.
const RescueUnauditedFile = "rescue-unaudited.jsonl"

// RescueRecord is one rescue shell that ran with no line in rescue.log.
type RescueRecord struct {
	Time  time.Time `json:"time"`
	User  string    `json:"user"`
	UID   uint32    `json:"uid"`
	Error string    `json:"error"`
	// Bad holds a line that didn't parse, so it reaches the audit log as it was.
	Bad string `json:"bad,omitempty"`
}

// RecordRescueShell appends a rescue shell to RescueUnauditedFile, synced. Unlike RecordLogin it
// touches nothing but that file and the lock, so as little as possible has to work.
func RecordRescueShell(dir string, r RescueRecord) error {
	r.Time = r.Time.UTC()
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	unlock, err := lockDir(filepath.Join(dir, LockFile))
	if err != nil {
		return err
	}
	defer unlock()
	f, err := os.OpenFile(filepath.Join(dir, RescueUnauditedFile), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// TakeRescueShells reads the held rescue shell records. done removes them once they're in the audit
// log; until then they stay, so a crash repeats a record and never loses one.
func TakeRescueShells(dir string) ([]RescueRecord, func() error, error) {
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, func() error { return nil }, nil
	}
	lines, done, err := takeLines(dir, RescueUnauditedFile)
	if err != nil {
		return nil, nil, err
	}
	var out []RescueRecord
	for _, text := range lines {
		var r RescueRecord
		if err := json.Unmarshal([]byte(text), &r); err != nil {
			r = RescueRecord{Bad: text}
		}
		out = append(out, r)
	}
	return out, done, nil
}
