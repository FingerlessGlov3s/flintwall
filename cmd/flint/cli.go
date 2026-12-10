package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/cli"
	"flintwall.org/flintwall/internal/login"
)

// firstWord peeks at the first character of the first line that isn't blank or a comment, to
// tell a script of /path lines from one of M2's commands.
func firstWord(br *bufio.Reader) byte {
	for n := 256; ; n *= 2 {
		data, err := br.Peek(n)
		complete := err != nil && err != bufio.ErrBufferFull
		lines := strings.Split(string(data), "\n")
		// The last line may be cut short, and a cut line still shows its first character, so it counts:
		// a first line longer than the peek (an upload's base64 chunk is far over 64 KiB) is a /path
		// line like any other. A cut line with nothing in it yet, or a comment, says nothing.
		for _, l := range lines {
			if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
				return t[0]
			}
		}
		if complete || n >= 1<<16 {
			return 0
		}
	}
}

// sessionFacts are how this session came in: sshd's SSH_CONNECTION, with the box's own address
// and port as local, and, with ExposeAuthInfo, the method and key in SSH_USER_AUTH, or the
// console's login program's FLINT_VIA.
func sessionFacts() (via, source, local, auth, key string) {
	via = "cli"
	if v := os.Getenv("FLINT_VIA"); v != "" {
		via = v
	}
	if conn := os.Getenv("SSH_CONNECTION"); conn != "" {
		via = "ssh"
		f := strings.Fields(conn)
		source = f[0]
		if len(f) == 4 {
			local = net.JoinHostPort(f[2], f[3])
		}
	}
	if path := os.Getenv("SSH_USER_AUTH"); path != "" {
		if data, err := os.ReadFile(path); err == nil {
			for _, l := range strings.Split(string(data), "\n") {
				// One line per method that succeeded, the last being what let the session in.
				if m, _, _ := strings.Cut(l, " "); m == "password" || m == "publickey" || m == "keyboard-interactive" {
					auth = m
				}
				if rest, ok := strings.CutPrefix(l, "publickey "); ok {
					if k, err := login.ParsePublicKey(rest); err == nil {
						key = k.Fingerprint()
					} else if k, err := login.ParseCertificate(rest); err == nil {
						key = k.Fingerprint() + " (certificate)"
					}
				}
			}
		}
	}
	return via, source, local, auth, key
}

// runCLI runs the CLI: one command, a script, or a session on a terminal.
func runCLI(socket string, jsonOut bool, commands []string, script io.Reader, stdout, stderr io.Writer) int {
	via, source, local, auth, key := sessionFacts()
	o := cli.Options{Socket: socket, Stdout: stdout, Stderr: stderr, Via: via, Source: source, Local: local, Auth: auth, Key: key, JSON: jsonOut,
		CoreState: coreState}
	if home := os.Getenv("HOME"); home != "" && home != "/" {
		o.History = filepath.Join(home, ".flint_history")
	}
	// The web terminal's CLI: the core made its session and says it in the environment (A-3489).
	if id := os.Getenv("FLINTWALL_SESSION"); id != "" {
		o.Session, o.Candidate = id, os.Getenv("FLINTWALL_CANDIDATE")
		noNewPrivs()
	}
	interactive := commands == nil && script == nil
	if interactive {
		t, err := cli.OpenTerminal(os.Stdin, stdout)
		if err != nil {
			fmt.Fprintln(stderr, "error: the terminal can't be used:", err)
			return cli.ExitError
		}
		defer t.Close()
		o.Term = t
		// The terminal is raw: line ends need a carriage return too, which OPOST gives.
	}
	if script != nil {
		o.Stdin = script
	} else {
		o.Stdin = os.Stdin
	}
	if !interactive {
		o.Interrupt = interruptTools()
	}
	c, err := cli.New(o)
	if errors.Is(err, cli.ErrCoreDown) {
		return rescue(o, stdout, stderr)
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return cli.CodeOf(err)
	}
	defer c.Close()
	switch {
	case interactive:
		return c.Loop()
	case script != nil:
		return c.Script(script)
	}
	for _, line := range commands {
		if err := c.Run(line); err != nil {
			cli.ErrorLine(stderr, err)
			return cli.CodeOf(err)
		}
	}
	return cli.ExitOK
}

// interruptTools gives SIGINT to a running tool, as Ctrl-C on the CLI's own terminal does, so ssh -t
// with a command, or a script, stops a ping and gets its summary (A-520). With no tool running to
// take it, SIGINT ends flint as it always did.
func interruptTools() <-chan struct{} {
	intr := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	go func() {
		for range sig {
			select {
			case intr <- struct{}{}:
			case <-time.After(200 * time.Millisecond):
				os.Exit(130)
			}
		}
	}()
	return intr
}

func coreState() string {
	path := "/usr/libexec/flintwall/core-state"
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	out, _ := exec.Command(path).CombinedOutput()
	return strings.TrimSpace(string(out))
}

// rescue is what's left when the core isn't answering (A-125): say so, show core-state, and
// offer what works without the core.
func rescue(o cli.Options, stdout, stderr io.Writer) int {
	fmt.Fprintln(stderr, "The core isn't answering, so configuration and status from it can't be reached.")
	if s := coreState(); s != "" {
		fmt.Fprintln(stdout, s)
	}
	if o.Term == nil {
		return cli.ExitError
	}
	fmt.Fprintln(stdout, "Rescue: resource shows the box's state, log the newest log lines (limit=, text=, topic=), shell gives a root shell if your group allows one, retry tries the core again, and quit leaves.")
	for {
		l, err := o.Term.ReadLine("<RESCUE> > ", cli.Handlers{})
		if err != nil {
			return cli.ExitError
		}
		word, rest, _ := strings.Cut(strings.TrimSpace(l.Text), " ")
		if word != "log" && word != "/log" && strings.TrimSpace(rest) != "" {
			fmt.Fprintln(stdout, "only log takes arguments here")
			continue
		}
		switch word {
		case "log", "/log":
			// flint-auth reads it, setuid, as logd's socket is root's, and only for a group that
			// reads /log, from the login cache: no more than the core would show (A-522).
			cmd := exec.Command("/usr/libexec/flintwall/flint-auth", append([]string{"rescue-log"}, strings.Fields(rest)...)...)
			cmd.Stdout, cmd.Stderr = stdout, stdout
			cmd.Run()
		case "resource", "/system/resource":
			fmt.Fprint(stdout, resource())
		case "shell", "/system/shell":
			o.Term.Restore()
			cmd := exec.Command("/usr/libexec/flintwall/flint-auth", "rescue-shell")
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
			cmd.Run()
			o.Term.Raw()
		case "retry":
			if c, err := cli.New(o); err == nil {
				defer c.Close()
				return c.Loop()
			}
			fmt.Fprintln(stdout, "still not answering")
		case "quit", "exit", "/quit":
			return cli.ExitError
		case "":
		default:
			fmt.Fprintln(stdout, "only resource, log, shell, retry and quit work without the core")
		}
	}
}

// resource is uptime, load and memory, read straight from the kernel.
func resource() string {
	var b strings.Builder
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		fmt.Fprintf(&b, "uptime seconds: %s\n", strings.Fields(string(data))[0])
	}
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		fmt.Fprintf(&b, "load: %s\n", strings.Join(strings.Fields(string(data))[:3], " "))
	}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, l := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(l, "MemTotal:") || strings.HasPrefix(l, "MemAvailable:") {
				fmt.Fprintln(&b, l)
			}
		}
	}
	return b.String()
}
