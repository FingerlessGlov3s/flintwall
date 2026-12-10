package login

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Root's SSH login (A-300). Root has no /system/user row: it logs in by its own keys, only
// while /system/service/ssh root-login=key, never by password, and each login is recorded as
// it happens, for the audit log, by the PAM helper's account stage, which sshd runs after a
// key has been accepted and before the session starts (A-413).

// RootAccount is the PAM account stage for root: it may log in on SSH while the cache says
// root-login=key, and never on any other channel.
func (c *Cache) RootAccount(channel string) error {
	switch {
	case channel != ChannelSSH:
		return &Refusal{Reason: "root logs in over SSH only"}
	case !c.RootOn():
		return &Refusal{Reason: "root-login is no"}
	}
	return nil
}

// RootLogin is one root SSH login, as the PAM helper saw it.
type RootLogin struct {
	Time time.Time `json:"time"`
	From string    `json:"from,omitempty"`
	// Key is the fingerprint of the key that logged in, from sshd's SSH_AUTH_INFO_0, when sshd
	// gives it.
	Key string `json:"key,omitempty"`
	// PID is the connection's process (sshd's, which holds the login), so the key sshd's log line
	// names for it can be found when the helper itself couldn't read it (A-413).
	PID int `json:"pid,omitempty"`
	// Bad holds a line of the file that didn't parse, so it reaches the audit log as it was
	// rather than vanishing.
	Bad string `json:"bad,omitempty"`
}

// AuthInfoKey reads the key's fingerprint from sshd's SSH_AUTH_INFO_0: one line per method,
// "publickey <type> <base64>" for a key. Empty if it names none.
func AuthInfoKey(info string) string {
	for _, l := range strings.Split(info, "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 && f[0] == "publickey" {
			if k, err := ParsePublicKey(f[1] + " " + f[2]); err == nil {
				return k.Fingerprint()
			}
			if blob, err := base64.StdEncoding.DecodeString(f[2]); err == nil {
				// A certificate, or a type this parser doesn't know: its blob's hash still names it.
				return (&PublicKey{Type: f[1], Blob: blob}).Fingerprint()
			}
		}
	}
	return ""
}

// RecordRootLogin appends a root login to the record the core moves into the audit log, and
// notes the key as used, under the state lock, synced before it returns. The helper refuses
// the login if this fails, so no root login goes unrecorded (A-413).
func RecordRootLogin(dir string, l RootLogin) error {
	l.Time = l.Time.UTC()
	line, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return UpdateState(dir, func(s *State) error {
		path := filepath.Join(dir, RootLoginsFile)
		_, statErr := os.Stat(path)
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
			if err := syncDir(dir); err != nil {
				return err
			}
		}
		if l.Key != "" {
			if s.KeyUsed == nil {
				s.KeyUsed = map[string]time.Time{}
			}
			s.KeyUsed[l.Key] = l.Time
		}
		s.LastLogin[RootUser] = LastLogin{Time: l.Time, From: l.From, Channel: ChannelSSH, Previous: Previous(s.LastLogin[RootUser])}
		return nil
	})
}

// TakeRootLogins reads the root logins recorded since the last take. Once the caller has them
// in the audit log, done removes them. Until then they stay, so a crash between the two
// repeats an entry and never loses one. New logins go on being recorded in between.
func TakeRootLogins(dir string) ([]RootLogin, func() error, error) {
	// No login directory means the core has never written a cache, so no login can have been
	// recorded. Making the lock here would create the directory with the wrong owner.
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, func() error { return nil }, nil
	}
	lines, done, err := takeLines(dir, RootLoginsFile)
	if err != nil {
		return nil, nil, err
	}
	st, _ := ReadState(dir) // unreadable: the logins are audited without the key sshd's line named
	var out []RootLogin
	var held []string
	for _, text := range lines {
		var l RootLogin
		if err := json.Unmarshal([]byte(text), &l); err != nil {
			l = RootLogin{Bad: text}
		}
		if l.Key == "" && l.PID > 0 {
			l.Key = keyOfConnection(st, l.PID, RootUser, l.Time)
			if l.Key == "" && young(l.Time) {
				held = append(held, text) // sshd's line may not have been read yet: next take
				continue
			}
		}
		out = append(out, l)
	}
	return out, holdBack(dir, RootLoginsFile, held, done), nil
}
