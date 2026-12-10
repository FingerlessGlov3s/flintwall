package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"flintwall.org/flintwall/internal/login"
)

// errSecondFactor is why the rescue shell refuses a login of an account with TOTP that wasn't by key or at the console, or has no session record.
var errSecondFactor = errors.New("this account has a second factor, which only the core can check, and it isn't answering: log in with an SSH key, or at the console")

// rescueHomeName is the rescue shell's home's name under shell.HomeBase, one per account.
func rescueHomeName(user string) string { return "rescue-" + user }

// rescueEnv is the rescue shell's whole environment: root's, with the home made for it. HISTFILE is the
// file the profile script names too (A-1345).
func rescueEnv(home, user, term string) []string {
	return []string{"HOME=" + home, "HISTFILE=" + home + "/.shell_history", "USER=root", "LOGNAME=root", "TERM=" + term,
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "FLINTWALL_SHELL_FOR=" + user}
}

// lookupLogin finds the session record of the login this process belongs to (A-806).
type lookupLogin func(user string) (login.SessionRecord, bool)

// ownLogin is lookupLogin for this process, from the records in dir.
func ownLogin(dir string) lookupLogin {
	return func(user string) (login.SessionRecord, bool) { return login.FindSessionRecord(dir, os.Getpid(), user) }
}

// rescueLoginOK decides from the login's session record alone (A-806). The record is
// written by the PAM helper or the console's login program, as root, and only root can write it,
// so a key, or the console, is enough, and anything else needs the code nobody can check now. With
// no record the login is refused: every login has one, so a missing one means something failed,
// and the environment sshd left is not trusted in its place.
func rescueLoginOK(needsCode bool, user string, lookup lookupLogin) error {
	if !needsCode {
		return nil
	}
	if r, ok := lookup(user); ok && (r.Method == login.MethodPublicKey || r.Channel == login.ChannelConsole) {
		return nil
	}
	return errSecondFactor
}

// writeRescueNote appends the rescue shell's line to rescue.log in dir and syncs it, and the
// directory too, as the file may be new. The shell starts only once this returns nil (A-1001):
// with the core down this line is the only record that it ran.
func writeRescueNote(dir, note string) error {
	f, err := os.OpenFile(filepath.Join(dir, "rescue.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(note); err != nil {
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
	if runtime.GOOS != "linux" {
		return nil // a directory can't be synced off Linux; the shell needs Linux anyway
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// noteRescue is the rescue shell's record, before the shell. It writes the line to rescue.log, synced
// (A-1001). If it can't, the shell is still allowed, so a full disk doesn't need the console to get
// out of, but it is made loud and kept (A-1001): the operator is told it isn't recorded, sys writes a
// line to the system log at once, and a record is held in the login cache directory for the core to
// take into its audit log when it is back. With the core down no alarm can be raised; the core
// writes the record when it starts. Every failed step is said, so nothing is silent.
func noteRescue(dir, name string, uid uint32, now time.Time, stderr io.Writer, sys func(string) error) {
	note := fmt.Sprintf("%s rescue shell for %s (uid %d), the core not answering\n", now.UTC().Format(time.RFC3339), name, uid)
	werr := writeRescueNote(dir, note)
	if werr == nil {
		return
	}
	fmt.Fprintf(stderr, "WARNING: this rescue shell for %s is NOT RECORDED in rescue.log: %v\n", name, werr)
	msg := fmt.Sprintf("flint-auth: rescue shell for %s (uid %d) opened at %s with the core not answering and rescue.log unwritable (%v): unaudited",
		name, uid, now.UTC().Format(time.RFC3339), werr)
	if err := sys(msg); err != nil {
		fmt.Fprintf(stderr, "WARNING: the system log can't be written either: %v\n", err)
	}
	rec := login.RescueRecord{Time: now, User: name, UID: uid, Error: werr.Error()}
	if err := login.RecordRescueShell(dir, rec); err != nil {
		fmt.Fprintf(stderr, "WARNING: the held record for the core's audit log can't be written either (%v): %s at %s is on the system log only, if that worked\n",
			err, name, now.UTC().Format(time.RFC3339))
		return
	}
	fmt.Fprintln(stderr, "A record is held for the core's audit log, which takes it when the core is back. Free the space, then check rescue.log and the audit log.")
}
