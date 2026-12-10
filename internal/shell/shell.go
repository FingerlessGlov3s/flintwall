// Package shell starts /system/shell's root shell on a pseudo-terminal the core holds, so the
// session can be relayed to the CLI, listed, audited, and ended with its owner (A-126).
package shell

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Options say what to run.
type Options struct {
	Shell   string        // bash
	Rows    int           // the terminal's size, from the CLI
	Cols    int           //
	TERM    string        // from the CLI, with a safe default
	Timeout time.Duration // TMOUT, 0 for none
	User    string        // who asked, for the shell's environment
	// Home is HOME, and holds HISTFILE, under HomeBase so history doesn't outlive a reboot
	// (A-139). Start makes it with PrepareHome, and refuses one it can't make safely (A-807).
	// Empty is no home: HOME is /, which is root's, and history goes nowhere.
	Home string
	// OwnHome says Home is the user's own home, not one for this shell to make: Start checks with
	// CheckUserHome that it is UID's (a real directory, not a link, no one else's) and uses it as it is,
	// and the terminal's end leaves it (A-3510). It needs Creds.
	OwnHome bool

	// Program, when set, is run in place of the root shell on the same kind of terminal: the CLI for the web
	// terminal (A-3489). It is run with Args and Env as given (nothing else), and with the uid and gid
	// in UID and GID and no supplementary groups when Creds is set. The hang-up, drain and kill
	// behaviour is the shell's.
	Program string
	Args    []string
	Env     []string
	Creds   bool
	UID     int
	GID     int
}

// Proc is a running shell.
type Proc struct {
	PTY  *os.File // the master side
	cmd  *exec.Cmd
	done chan struct{}
	err  error
}

// Wait waits for the shell to end.
func (p *Proc) Wait() error {
	<-p.done
	return p.err
}

// Pid is the program's process id.
func (p *Proc) Pid() int {
	if p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

// Done closes when the shell has ended.
func (p *Proc) Done() <-chan struct{} { return p.done }

// Kill ends the shell and everything it started: its session gets a hangup, as a terminal
// going away would give it, and anything still there a moment later is killed.
func (p *Proc) Kill() {
	hangup(p.cmd)
	select {
	case <-p.done:
	case <-time.After(2 * time.Second):
		kill(p.cmd)
	}
}

// Resize tells the shell its terminal has a new size.
func (p *Proc) Resize(rows, cols int) error { return resize(p.PTY, rows, cols) }

// ErrUnsupported is what a platform with no pseudo-terminals answers.
var ErrUnsupported = errors.New("a shell needs Linux")

func env(o Options) []string {
	term := o.TERM
	if term == "" || len(term) > 64 {
		term = "vt100"
	}
	// The same file the image's profile script names (A-1345), so one history is where the shell-audit work
	// looks for it, whichever sets it first.
	home, hist := o.Home, o.Home+"/.shell_history"
	if home == "" {
		home, hist = "/", "/dev/null"
	}
	e := []string{"TERM=" + term, "HOME=" + home, "HISTFILE=" + hist, "USER=root", "LOGNAME=root",
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "SHELL=" + o.Shell, "FLINTWALL_SHELL_FOR=" + o.User,
		"PS1=" + rootPrompt(o.User, colorTerm(term))}
	if o.Timeout > 0 {
		e = append(e, "TMOUT="+strconv.Itoa(int(o.Timeout.Seconds())))
	}
	return e
}

// rootPrompt is bash's prompt for the root shell: red where the terminal shows colour, so it's
// never mistaken for the CLI (A-459). The colour codes sit inside \[ \], so bash gives them no
// width when it works out where the cursor is.
func rootPrompt(user string, color bool) string {
	p := "[root@\\h (shell for " + user + ")] \\w #"
	if color {
		return `\[\e[1;31m\]` + p + `\[\e[0m\] `
	}
	return p + " "
}

// colorTerm reports whether a terminal type shows colour, as the CLI decides it.
func colorTerm(term string) bool {
	return term != "" && term != "dumb" && !strings.HasPrefix(term, "vt1")
}

// OutputLimit is how much of a command's output Run keeps (A-1002). The rest is read and
// dropped, so the core's memory doesn't grow with it and the command isn't stopped by a full pipe.
const OutputLimit = 4 << 20

// waitDelay is how long Run waits, after the shell has ended or been killed, for whatever still
// holds its output to let go, before it closes the pipe itself and returns.
const waitDelay = 5 * time.Second

// Result is what a command did: its output, up to OutputLimit, how many bytes after that were
// dropped, and its exit status.
type Result struct {
	Output  []byte
	Status  int
	Dropped int64
}

// Run runs one command as the shell would, with no terminal, for /system/shell command=. It runs
// in a process group of its own, and when ctx ends the whole group is killed, not only the shell,
// and the call returns within waitDelay even if something outside the group holds the output.
// The environment is env's alone, stdin is empty, and the directory is /.
func Run(ctx context.Context, o Options, command string) (Result, error) {
	if command == "" {
		return Result{}, errors.New("no command")
	}
	cmd := exec.CommandContext(ctx, o.Shell, "-c", command)
	cmd.Env = env(o)
	cmd.Dir = "/"
	cmd.Stdin = nil
	ownGroup(cmd)
	cmd.WaitDelay = waitDelay
	out := &capped{limit: OutputLimit}
	cmd.Stdout, cmd.Stderr = out, out
	err := cmd.Run()
	r := Result{Output: out.buf.Bytes(), Dropped: out.dropped, Status: -1}
	if ctx.Err() != nil {
		return r, fmt.Errorf("stopped, %v", context.Cause(ctx))
	}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		r.Status = ee.ExitCode()
	case errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil:
		// The shell ended, and something it left running still held the output: that is
		// left running, as it would be from a terminal, and the output is what came before.
		r.Status = cmd.ProcessState.ExitCode()
	case err != nil:
		return r, err
	default:
		r.Status = 0
	}
	return r, nil
}

// capped keeps the first limit bytes written to it and counts the rest.
type capped struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	limit   int
	dropped int64
}

func (c *capped) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	keep := min(len(p), max(c.limit-c.buf.Len(), 0))
	c.buf.Write(p[:keep])
	c.dropped += int64(len(p) - keep)
	return len(p), nil
}

var _ io.Closer = (*os.File)(nil)
