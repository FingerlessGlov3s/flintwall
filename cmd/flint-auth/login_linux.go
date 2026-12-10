//go:build linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/shell"
)

// consoleLogin is the console's login program, run by getty -n -l in place of /bin/login, which
// can't read argon2id. It asks for a name and password, checks them against the cache as SSH's
// helper does, without lockouts, as the console is the way in that can't be locked (system.md),
// and starts the account's shell, the CLI, as that user.
func consoleLogin(dir, name string, stderr io.Writer, getenv func(string) string) int {
	in := bufio.NewReader(os.Stdin)
	out := os.Stdout
	// The last user's hold on this terminal ends here, before anything is asked.
	if err := resetTTY(os.Stdin, ttyGroup()); err != nil {
		fmt.Fprintln(stderr, "flint-auth login: the terminal can't be taken back from its last user:", err)
	}
	for attempt := 0; attempt < 3; attempt++ {
		if name == "" || attempt > 0 {
			// The login screen (A-845), each time a name is asked, so Enter on its own shows the core's
			// state as it is now. /system/note login-banner is on it, before anything is asked, as
			// sshd's Banner is.
			sc := screen{Version: imageVersion("/usr/share/flintwall/manifest"), Core: coreStateOf("/proc", "/run/flintwall/api.sock"),
				Colour: ttyColour("/run/flintwall/console.env")}
			sc.Host, _ = os.Hostname()
			if c, err := login.Open(dir, false); err == nil {
				sc.Banner = c.Users.Banner
			}
			sc.write(out)
			n, err := readLine(in)
			if err != nil {
				return 1
			}
			name = n
		}
		if name == "" {
			attempt--
			continue
		}
		fmt.Fprint(out, "Password: ")
		pw, err := readSecret(in)
		fmt.Fprintln(out)
		if err != nil {
			return 1
		}
		c, err := login.Open(dir, true)
		if err != nil {
			fmt.Fprintln(out, "The login cache can't be read, so nobody can log in here. The boot menu's rescue shell is the way in.")
			fmt.Fprintln(stderr, "flint-auth login:", err)
			return 1
		}
		now := time.Now()
		// Held at start until the carried users are in (A-1940): the password isn't checked against a
		// cache that has the wrong users. Said on the screen, as the console is where someone waits.
		if refused, ok := heldConsoleLogin(c, name, getenv, now, out, stderr); ok {
			for i := range pw {
				pw[i] = 0
			}
			recordLogin(dir, refused, stderr)
			time.Sleep(3 * time.Second)
			continue
		}
		err = c.CheckPassword(login.Request{User: name, Password: pw, Channel: login.ChannelConsole, Now: now})
		for i := range pw {
			pw[i] = 0
		}
		rec := consoleRecord(c, name, err, now)
		recordLogin(dir, rec, stderr)
		if err == nil {
			// The CLI this becomes keeps this process's pid, so the session record is under it.
			sr := login.SessionRecord{Time: now, User: rec.User, Channel: login.ChannelConsole, Method: login.MethodPassword}
			if err := login.WriteSessionRecord(dir, os.Getpid(), sr); err != nil {
				fmt.Fprintln(stderr, "flint-auth login: the session record can't be written:", err)
			}
			return startShell(name, out, getenv)
		}
		fmt.Fprintln(stderr, "flint-auth login:", login.Clean(name), err)
		time.Sleep(3 * time.Second)
		fmt.Fprintln(out, "Login incorrect")
	}
	return 1
}

// readSecret reads a line with echo off.
func readSecret(in *bufio.Reader) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	t, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err == nil {
		quiet := *t
		quiet.Lflag &^= unix.ECHO
		unix.IoctlSetTermios(fd, unix.TCSETS, &quiet)
		defer unix.IoctlSetTermios(fd, unix.TCSETS, t)
	}
	s, err := readLine(in)
	return []byte(s), err
}

// ttyFile is a terminal device whose owner and mode can be set.
type ttyFile interface {
	Chown(uid, gid int) error
	Chmod(mode os.FileMode) error
}

// resetTTY gives a terminal back to root with the group tty and mode 0620, as getty and login(1)
// leave one. startShell gives the terminal to the user and then becomes their shell, so nothing
// of ours runs at logout: the next console login does this before it prompts. Without it the
// device stays owned by the last uid, which a lingering process of theirs can still read and
// write, and which a later account may be given. The mode is set first so a failed
// chown still closes it.
func resetTTY(t ttyFile, gid int) error {
	merr := t.Chmod(0o620)
	if err := t.Chown(0, gid); err != nil {
		return err
	}
	return merr
}

// ttyGroup is the gid of the group tty, or 0 when there is none.
func ttyGroup() int {
	if g, err := user.LookupGroup("tty"); err == nil {
		if n, err := strconv.Atoi(g.Gid); err == nil {
			return n
		}
	}
	return 0
}

// startShell becomes the user and runs their shell, as login(1) does: the terminal theirs,
// their groups, their home, and a login shell's argv[0].
func startShell(name string, out io.Writer, getenv func(string) string) int {
	u, err := user.Lookup(name)
	if err != nil {
		fmt.Fprintln(out, "No account for", name, "yet: the core writes it after the commit that adds the user.")
		return 1
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if uid == 0 {
		fmt.Fprintln(out, "root doesn't log in here.")
		return 1
	}
	shell := shellOf(name)
	os.Stdin.Chown(uid, gid)
	os.Stdin.Chmod(0o620)
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return fail(out, err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fail(out, err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fail(out, err)
	}
	os.Chdir(u.HomeDir)
	term := getenv("TERM")
	if term == "" {
		term = "vt100"
	}
	env := []string{"HOME=" + u.HomeDir, "USER=" + name, "LOGNAME=" + name, "SHELL=" + shell, "TERM=" + term,
		"PATH=/usr/bin:/bin", "FLINT_VIA=console"}
	err = syscall.Exec(shell, []string{"-" + filepath.Base(shell)}, env)
	return fail(out, err)
}

func fail(out io.Writer, err error) int {
	fmt.Fprintln(out, "Login failed:", err)
	return 1
}

// shellOf reads the account's shell from the account files.
func shellOf(name string) string {
	data, err := os.ReadFile("/etc/passwd")
	if err == nil {
		for _, l := range splitLines(string(data)) {
			f := splitColon(l)
			if len(f) == 7 && f[0] == name {
				return f[6]
			}
		}
	}
	return "/usr/bin/flint"
}

// rescueShell is the CLI's rescue set's shell, for a user the cache allows it, when the core
// isn't answering and so can't relay /system/shell (A-125). It's installed setuid root, and
// decides on nothing but the real uid, which the kernel sets: that account must be in the
// cache, enabled, and in a group with shell, which is root on the box anyway (A-126). While the
// core answers, it refuses, as /system/shell is then the way, and audited by the core.
func rescueShell(dir string, stderr io.Writer, getenv func(string) string) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "flint-auth rescue-shell isn't installed setuid root")
		return 1
	}
	// The cache's users are not this version's to trust yet (A-1940).
	if loginsHeld(getenv, "the rescue shell", stderr) {
		return 1
	}
	c, err := login.Open(dir, false)
	if err != nil {
		fmt.Fprintln(stderr, "the login cache can't be read:", err)
		return 1
	}
	uid := uint32(os.Getuid())
	var who *login.User
	for i := range c.Users.Users {
		if c.Users.Users[i].UID == uid && uid != 0 {
			who = &c.Users.Users[i]
		}
	}
	if who == nil || who.Disabled || !who.Shell {
		fmt.Fprintln(stderr, "this account may not have a shell")
		return 1
	}
	if err := rescueLoginOK(who.SecondFactor, who.Name, ownLogin(dir)); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	socket := getenv("FLINT_SOCKET")
	if socket == "" {
		socket = "/run/flintwall/api.sock"
	}
	if coreAnswers(socket) {
		fmt.Fprintln(stderr, "the core is answering: use /system/shell, which it relays and audits")
		return 1
	}
	// Root's home for it is under /run, root's alone, never a name in /tmp anyone could make
	// first (A-807). Made before the note, so a refusal is said before anything else happens.
	home, err := shell.PrepareHome(shell.HomeBase, rescueHomeName(who.Name))
	if err != nil {
		fmt.Fprintln(stderr, "the rescue shell's home can't be made safely:", err)
		return 1
	}
	// The line is the last thing before the shell. With the core down it's the only record
	// (A-1001); if rescue.log can't take it, the shell still starts, loudly (A-1001).
	noteRescue(dir, who.Name, uid, time.Now(), stderr, systemLog)
	fmt.Fprint(stderr, "Rescue shell, as root. The core isn't answering, so this isn't relayed or listed, only logged.\n")
	if err := syscall.Setgid(0); err != nil {
		return fail(stderr, err)
	}
	if err := syscall.Setuid(0); err != nil {
		return fail(stderr, err)
	}
	err = syscall.Exec("/bin/bash", []string{"-bash"}, rescueEnv(home, who.Name, getenv("TERM")))
	return fail(stderr, err)
}

// rescueLog is the CLI rescue set's log, with the core not answering: the account's group must read
// /log, from the login cache, so the console with the core down gives no more than the core would
// (A-522). Setuid root, as logd's socket is root's, and nothing is taken from the environment.
func rescueLog(dir string, args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "flint-auth rescue-log isn't installed setuid root")
		return 1
	}
	if loginsHeld(getenv, "the rescue log", stderr) {
		return 1
	}
	c, err := login.Open(dir, false)
	if err != nil {
		fmt.Fprintln(stderr, "the login cache can't be read:", err)
		return 1
	}
	if err := rescueLogAllowed(c, uint32(os.Getuid()), ownLogin(dir)); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if coreAnswers("/run/flintwall/api.sock") {
		fmt.Fprintln(stderr, "the core is answering: use /log")
		return 1
	}
	if err := rescueLogRead(logdSocket, args, stdout); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func coreAnswers(socket string) bool {
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		Dial: func(string, string) (net.Conn, error) { return net.DialTimeout("unix", socket, 2*time.Second) }}}
	resp, err := client.Get("http://flintwall/rest/status")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode < 500
}
