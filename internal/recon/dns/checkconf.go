package dns

import (
	"os"
	"os/user"
	"strconv"
)

// checkconfError is unbound-checkconf refusing a config. Its output can quote the custom text
// and what that text pointed at, so the commit shows it only to an actor who may set that text
// (Redacted is what anyone else sees) (A-2060).
type checkconfError struct {
	what string
	out  string
	err  error
}

func (e *checkconfError) Error() string {
	if e.out == "" {
		return "unbound-checkconf refuses " + e.what + ": " + e.err.Error()
	}
	return "unbound-checkconf refuses " + e.what + ": " + e.out
}

func (e *checkconfError) Unwrap() error { return e.err }

// Redacted is the refusal without unbound-checkconf's words.
func (e *checkconfError) Redacted() error {
	return &redactedError{"unbound-checkconf refuses " + e.what + ". What it printed is shown only to an account with the dns-raw permission"}
}

type redactedError struct{ msg string }

func (e *redactedError) Error() string { return e.msg }

// checkFile writes a file for unbound-checkconf into the resolver's directory.
func (s *Subsystem) checkFile(pattern, content string) (string, error) {
	return s.checkFileIn(s.o.Dir, pattern, content)
}

// checkFileIn writes a file for unbound-checkconf to read, owned by the resolver's account when
// there is one, since the check runs as it.
func (s *Subsystem) checkFileIn(dir, pattern, content string) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	name := f.Name()
	fail := func(err error) (string, error) {
		f.Close()
		os.Remove(name)
		return "", err
	}
	if s.o.User != "" {
		if u, err := user.Lookup(s.o.User); err == nil {
			uid, _ := strconv.Atoi(u.Uid)
			gid, _ := strconv.Atoi(u.Gid)
			if err := f.Chown(uid, gid); err != nil {
				return fail(err)
			}
		}
	}
	if _, err := f.WriteString(content); err != nil {
		return fail(err)
	}
	return name, f.Close()
}
