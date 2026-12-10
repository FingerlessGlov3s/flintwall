// Command flint-auth is what login needs, reading the login cache the core writes, so nobody
// is locked out when the core is down (A-125):
//
//	flint-auth keys USER [CLIENT PORT LADDR LPORT]        sshd's AuthorizedKeysCommand, with %u %C
//	flint-auth principals USER [CLIENT PORT LADDR LPORT]  sshd's AuthorizedPrincipalsCommand
//	flint-auth pam                                        pam_exec expose_authtok: the password check
//	flint-auth login [USER]                               the console's login program, for getty -n -l
//	flint-auth rescue-shell                               a root shell when the core isn't answering
//	flint-auth rescue-log [limit=N] [text=T] [topic=A,B]  the log when it isn't, for a group that reads /log
//	flint-auth boot-steps [FILE]                          the boot steps the core hasn't shown, on the consoles (A-845)
//
// It prints nothing it doesn't have to. A refusal says why on stderr, which sshd and PAM log,
// and the person trying sees only that it failed.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/login"
)

const usage = `flint-auth keys|principals USER [CLIENT PORT LADDR LPORT] | pam | login [USER] | rescue-shell | rescue-log [limit=N] [text=T] [topic=A,B] | boot-steps [FILE] | ctrl-alt-del [FILE]`

func main() {
	getenv := os.Getenv
	if setuidRun() {
		if !keepsRoot(os.Args[1:]) {
			if err := dropPrivileges(); err != nil {
				fmt.Fprintln(os.Stderr, "flint-auth: can't drop the setuid root it was started with:", err)
				os.Exit(1)
			}
		} else {
			getenv = setuidEnv(os.Getenv)
		}
	}
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, getenv))
}

func cacheDir(getenv func(string) string) string {
	if d := getenv("FLINTWALL_LOGIN_DIR"); d != "" {
		return d
	}
	return "/var/lib/flintwall/login"
}

// holdPath is the hold on logins while a keep-auth carry is decided (A-1940). The setuid commands
// see no environment, so theirs is always the default.
func holdPath(getenv func(string) string) string {
	if p := getenv("FLINTWALL_LOGIN_HOLD"); p != "" {
		return p
	}
	return login.HoldPath
}

// loginsHeld says whether logins are held now, and says why on stderr when they are, or when a hold
// has run out and logins go on: neither is silent (A-1940). what names the login, for the log line.
func loginsHeld(getenv func(string) string, what string, stderr io.Writer) bool {
	h := login.ReadHold(holdPath(getenv), login.BootClock)
	switch h.State {
	case login.Held:
		bad := ""
		if h.Bad != "" {
			bad = " (the hold's file can't be read, so it holds: " + login.Clean(h.Bad) + ")"
		}
		fmt.Fprintf(stderr, "flint-auth: %s refused: %s, for %d s after boot at most%s\n", what, login.HoldRefusal, int64(h.Until), bad)
		return true
	case login.Lapsed:
		fmt.Fprintf(stderr, "flint-auth: %s: the hold on logins ran out at %d s after boot with the users and keys carried over from the newer version not yet applied, so this login is checked against the users the login cache has now\n", what, int64(h.Until))
	}
	return false
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	dir := cacheDir(getenv)
	now := time.Now()
	switch args[0] {
	case "keys", "principals":
		if len(args) < 2 {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		// Held: no keys and no principals, so nobody, root included, gets in by key (A-1940).
		if loginsHeld(getenv, args[0]+" for "+login.Clean(args[1]), stderr) {
			return 1
		}
		c, err := login.Open(dir, false)
		if err != nil {
			// Fail closed: no cache, no keys.
			fmt.Fprintln(stderr, "flint-auth: the login cache can't be read:", err)
			return 1
		}
		source := ""
		if len(args) > 2 {
			// sshd expands %C into one argument: client address, client port, local address,
			// local port. The source is the first.
			if f := strings.Fields(args[2]); len(f) > 0 {
				source = f[0]
			}
		}
		lines := c.KeyLines(args[1], source, now)
		if args[0] == "principals" {
			lines = c.PrincipalLines(args[1], source, now)
		}
		for _, l := range lines {
			fmt.Fprintln(stdout, l)
		}
		return 0
	case "pam":
		return pam(dir, stdin, stderr, getenv, now)
	case "login":
		user := ""
		for _, a := range args[1:] {
			if a != "--" && !strings.HasPrefix(a, "-") {
				user = a
			}
		}
		return consoleLogin(dir, user, stderr, getenv)
	case "rescue-shell":
		return rescueShell(dir, stderr, getenv)
	case "rescue-log":
		return rescueLog(dir, args[1:], stdout, stderr, getenv)
	case "boot-steps":
		return bootStepsPending(args[1:], stdin, stdout)
	case "ctrl-alt-del":
		file := "/run/flintwall/console.env"
		if len(args) > 1 {
			file = args[1]
		}
		return ctrlAltDel(file, getenv("FLINTWALL_REBOOT"), stderr)
	}
	fmt.Fprintln(stderr, usage)
	return 2
}

// ctrlAltDel is init's ctrlaltdel entry: the kernel hands the keys to init, with
// kernel.ctrl-alt-del at 0, and this reboots, or doesn't, as /system/console ctrl-alt-del says,
// which the core writes to file. With no file, it reboots, as the default does.
func ctrlAltDel(file, reboot string, stderr io.Writer) int {
	what := "reboot"
	if data, err := os.ReadFile(file); err == nil {
		for _, l := range strings.Split(string(data), "\n") {
			if v, ok := strings.CutPrefix(l, "CTRL_ALT_DEL="); ok {
				what = strings.TrimSpace(v)
			}
		}
	}
	if what != "reboot" {
		fmt.Fprintln(stderr, "flint-auth: Ctrl-Alt-Del pressed, and /system/console ctrl-alt-del is", what)
		return 0
	}
	if reboot == "" {
		reboot = "/sbin/reboot"
	}
	if err := execProgram(reboot); err != nil {
		fmt.Fprintln(stderr, "flint-auth:", err)
		return 1
	}
	return 0
}

// pam is the password check, as pam_exec runs it with expose_authtok: the password on stdin,
// ending at a NUL, and the user and source in PAM_USER and PAM_RHOST. In the account stage
// there's no password, and it checks the account may log in at all. Root is refused any
// password, and in the account stage is held to root-login (A-300).
//
// Every refusal, in either stage, and every login the account stage lets through, is recorded
// for the audit log, with how it was made and from where, never the password (A-805). A good
// login also leaves a session record under sshd's process for the connection, its parent here,
// which is how the core learns the session was by key or by password (A-806).
func pam(dir string, stdin io.Reader, stderr io.Writer, getenv func(string) string, now time.Time) int {
	user, source := getenv("PAM_USER"), getenv("PAM_RHOST")
	channel := login.ChannelSSH
	if getenv("PAM_SERVICE") == "login" {
		channel = login.ChannelConsole
	}
	from := source
	if a, err := login.ParseSource(source); err == nil {
		from = a.String()
	}
	c, err := login.Open(dir, true)
	if err != nil {
		fmt.Fprintln(stderr, "flint-auth: the login cache can't be read:", err)
		return 1
	}
	rec := login.LoginRecord{Time: now, User: recordedName(c, user), Channel: channel, From: login.Clean(from), Result: "failed"}
	refuse := func(reason string) int {
		rec.Reason = login.Clean(reason)
		if rec.User == "" {
			rec.Reason = "no such user"
		}
		recordLogin(dir, rec, stderr)
		fmt.Fprintf(stderr, "flint-auth: %s from %s: %s\n", login.Clean(user), login.Clean(source), reason)
		return 1
	}
	// Held, in either stage: a password is not checked, and a key that got this far is not let
	// through (A-1940).
	if loginsHeld(getenv, "the "+channel+" login of "+login.Clean(user), stderr) {
		// The hold's reason even for a name the cache hasn't got now: during the hold it may have the
		// other version's users, so "no such user" would say something untrue.
		rec.Reason = login.HoldRefusal
		recordLogin(dir, rec, stderr)
		return 1
	}
	if getenv("PAM_TYPE") == "account" {
		info := getenv("SSH_AUTH_INFO_0")
		rec.Method, rec.Key = login.AuthInfoMethod(info), login.AuthInfoKey(info)
		// The auth stage's mark is taken whatever sshd says, so it never outlives this login.
		pw, markErr := takePasswordMark(dir, os.Getppid())
		if rec.Method == login.MethodUnknown {
			switch {
			case markErr != nil:
				// Can't be told: unknown, which the core takes as a password.
				fmt.Fprintf(stderr, "flint-auth: %s from %s: the password mark can't be read: %v\n", login.Clean(user), login.Clean(source), markErr)
			case pw:
				rec.Method = login.MethodPassword
			default:
				// No password passed on this connection, and keys are the only other way in.
				rec.Method = login.MethodPublicKey
			}
		}
		if user == login.RootUser {
			if reason := rootAccount(c, dir, channel, source, stderr, getenv, now); reason != "" {
				rec.Reason = reason
				recordLogin(dir, rec, stderr)
				return 1
			}
			return 0
		}
		u, ok := c.User(user)
		if !ok || !u.CanUse(channel) {
			return refuse("may not log in on " + channel)
		}
		// A lockout holds keys and certificates too (A-124, A-417). The keys helper leaves a locked
		// user's keys out, and this stage, which runs for every SSH login, refuses one that got past
		// it, from the source the failures were counted against. The console's lockouts never apply.
		if channel == login.ChannelSSH && c.LockedFrom(user, source, now) {
			return refuse("refused, as it's locked out from there")
		}
		rec.Result = "success"
		if channel == login.ChannelSSH && rec.Method == login.MethodPublicKey && rec.Key == "" {
			// sshd 10.x gives this stage no key: the core adds the one sshd's log line names (A-413).
			rec.PID = os.Getppid()
		}
		recordLogin(dir, rec, stderr)
		sr := login.SessionRecord{Time: now, User: u.Name, Channel: channel, From: rec.From, Method: rec.Method, Key: rec.Key}
		if err := writeSessionRecord(dir, os.Getppid(), sr); err != nil {
			// The core then takes the login as made by password, which fails closed.
			fmt.Fprintf(stderr, "flint-auth: %s from %s: the session record can't be written: %v\n", user, source, err)
		}
		return 0
	}
	rec.Method = login.MethodPassword
	pw, err := io.ReadAll(io.LimitReader(stdin, 4096))
	if err != nil {
		return 1
	}
	if i := bytes.IndexByte(pw, 0); i >= 0 {
		pw = pw[:i]
	}
	pw = bytes.TrimRight(pw, "\r\n")
	err = c.CheckPassword(login.Request{User: user, Password: pw, Source: source, Channel: channel, Now: now})
	for i := range pw {
		pw[i] = 0
	}
	if err != nil {
		return refuse(refusalReason(err))
	}
	// The account stage learns the login was by password from this mark alone, so a password
	// whose mark can't be left isn't let through: it would look like a key (A-806).
	if channel == login.ChannelSSH {
		if err := markPassword(dir, os.Getppid()); err != nil {
			return refuse("the password login can't be marked: " + err.Error())
		}
	}
	return 0
}

// The session record's calls, which the tests replace off Linux, where there's no /proc.
var (
	markPassword       = login.MarkPassword
	takePasswordMark   = login.TakePasswordMark
	writeSessionRecord = login.WriteSessionRecord
)

// recordedName is the name a login record keeps: the account's, if the cache has it or it's root.
// Any other name isn't kept, as it can be a password typed at the name prompt.
func recordedName(c *login.Cache, name string) string {
	if name == login.RootUser {
		return name
	}
	if u, ok := c.User(name); ok {
		return u.Name
	}
	return ""
}

// consoleRecord is the login record for a password tried at the console's login program.
func consoleRecord(c *login.Cache, name string, err error, now time.Time) login.LoginRecord {
	rec := login.LoginRecord{Time: now, User: recordedName(c, name), Channel: login.ChannelConsole, Method: login.MethodPassword, Result: "success"}
	if err != nil {
		rec.Result, rec.Reason = "failed", refusalReason(err)
		if rec.User == "" {
			rec.Reason = "no such user"
		}
	}
	return rec
}

// heldConsoleLogin is the console's answer while logins are held (A-1940): the screen says so, and the
// attempt's record is a refusal. It says whether logins are held.
func heldConsoleLogin(c *login.Cache, name string, getenv func(string) string, now time.Time, out, stderr io.Writer) (login.LoginRecord, bool) {
	if !loginsHeld(getenv, "the console login of "+login.Clean(name), stderr) {
		return login.LoginRecord{}, false
	}
	fmt.Fprintln(out, "Logins are held for a moment at start, until the users and keys carried over from the newer version are applied. Try again in a few seconds.")
	rec := consoleRecord(c, name, &login.Refusal{Reason: login.HoldRefusal}, now)
	rec.Reason = login.HoldRefusal // not "no such user": the cache's users aren't this version's yet
	return rec, true
}

// refusalReason is why a login was refused, for its record.
func refusalReason(err error) string {
	var r *login.Refusal
	if errors.As(err, &r) {
		return login.Clean(r.Reason)
	}
	return login.Clean(err.Error())
}

// recordLogin writes a login record. One that can't be written is said on stderr, and doesn't
// stop the login: a full disk mustn't lock everyone out, and the core audits the session anyway.
func recordLogin(dir string, rec login.LoginRecord, stderr io.Writer) {
	if err := login.RecordLogin(dir, rec); err != nil {
		fmt.Fprintf(stderr, "flint-auth: the login record can't be written: %v\n", err)
	}
}

// rootAccount is the account stage for root, which sshd runs once root's key is accepted:
// only over SSH, only while root-login=key, and only once the login is on record, so none goes
// unaudited (A-300, A-413). A password never gets here, as the auth stage refuses it.
// It returns why it refused, or nothing.
func rootAccount(c *login.Cache, dir, channel, source string, stderr io.Writer, getenv func(string) string, now time.Time) string {
	if err := c.RootAccount(channel); err != nil {
		fmt.Fprintf(stderr, "flint-auth: root from %s: %v\n", source, err)
		return err.Error()
	}
	from := source
	if a, err := login.ParseSource(source); err == nil {
		from = a.String()
	}
	rec := login.RootLogin{Time: now, From: from, Key: login.AuthInfoKey(getenv("SSH_AUTH_INFO_0"))}
	// sshd 10.x gives the account stage no key, so name the connection: the core finds the key
	// sshd's own log line names for it (A-413).
	rec.PID = os.Getppid()
	if err := login.RecordRootLogin(dir, rec); err != nil {
		fmt.Fprintf(stderr, "flint-auth: root from %s: refused, as the login can't be recorded: %v\n", source, err)
		return "the login can't be recorded"
	}
	fmt.Fprintf(stderr, "flint-auth: root logged in over SSH from %s, key %s\n", from, rec.Key)
	return ""
}

func readLine(r *bufio.Reader) (string, error) {
	s, err := r.ReadString('\n')
	if err != nil && (s == "" || !errors.Is(err, io.EOF)) {
		return "", err
	}
	return strings.TrimRight(s, "\r\n"), nil
}
