package commit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/shell"
)

// ShellSession is a running /system/shell.
type ShellSession struct {
	ID   string
	Proc *shell.Proc
	// drained is closed by Drained, when whoever relays the terminal has read all its output. The
	// terminal is kept open for that after the shell ends.
	drained chan struct{}
	once    sync.Once
}

// Drained says the terminal's output has been read to its end, so it can be closed. The relay calls
// it when its copy ends. Without it the terminal is closed shellDrainGrace after the shell ends.
func (s *ShellSession) Drained() { s.once.Do(func() { close(s.drained) }) }

// shellDrainGrace is how long a finished shell's terminal stays open for its output to be read.
const shellDrainGrace = 2 * time.Second

func (e *Engine) shellOptions(a Actor) shell.Options {
	o := shell.Options{Shell: e.opts.Shell, User: a.User, Timeout: 15 * time.Minute}
	if o.Shell == "" {
		o.Shell = "/bin/bash"
	}
	_, cfg := e.Running()
	r, _ := cfg.Row(system.ShellPath, schema.SingletonID)
	switch v := r.Get("idle-timeout").Str(); v {
	case "":
	case "unlimited":
		o.Timeout = 0
	default:
		if d, err := schema.ParseDuration(v); err == nil {
			o.Timeout = time.Duration(d)
		}
	}
	return o
}

// MayOpenShell is OpenShell's two gates, with nothing started or audited: the shell permission and the web
// session's setting. A caller that has more to check about the request asks this first, so a caller who is
// refused is told so, and not told what its request lacked.
func (e *Engine) MayOpenShell(a Actor) error {
	if err := a.require(PermShell, system.ShellPath); err != nil {
		return err
	}
	return e.webShellGate(a)
}

// OpenShell starts a root shell for a CLI session, on a terminal the core holds (A-126). It
// needs the shell permission, which is root on the box. The shell is a session of its own,
// under the CLI session, so it's listed, audited and ended with it: killed, or its owner
// gone, and it gets a hangup.
func (e *Engine) OpenShell(a Actor, rows, cols int, term string) (*ShellSession, error) {
	if err := a.require(PermShell, system.ShellPath); err != nil {
		return nil, err
	}
	if err := e.webShellGate(a); err != nil {
		return nil, err
	}
	if a.Session == "" {
		return nil, refuse(ErrInvalid, "E-SESSION", "session", system.ShellPath, "a shell belongs to a CLI session: send "+"X-Flintwall-Session")
	}
	child, err := e.childSession(a, a.Session, "shell")
	if err != nil {
		return nil, err
	}
	o := e.shellOptions(a)
	o.Rows, o.Cols, o.TERM = rows, cols, term
	base := e.opts.ShellHomeBase
	if base == "" {
		base = shell.HomeBase
	}
	o.Home = filepath.Join(base, "session-"+strings.ToLower(child.ID))
	// On the record before the shell exists (A-1000). With the log unwritable it runs all the same, loudly (A-1003).
	entry := a.entry("shell.start")
	entry.Session, entry.Result = child.ID, "started"
	entry.Detail = fmt.Sprintf("root shell for %s, under CLI session %s", a.User, a.Session)
	if err := e.auditShell(a, entry); err != nil {
		e.endChild(child.ID)
		return nil, refuse(ErrFailure, "E-SHELL", "audit", system.ShellPath, "no shell: its start can't be put on the audit record: "+err.Error())
	}
	p, err := shell.Start(o)
	if err != nil {
		e.endChild(child.ID)
		end := a.entry("shell.end")
		end.Session, end.Result, end.Detail = child.ID, "failed", "didn't start: "+err.Error()
		e.mustAudit(end)
		return nil, refuse(ErrFailure, "E-SHELL", "start", system.ShellPath, "the shell couldn't start: "+err.Error())
	}
	started := e.now()
	sess := &ShellSession{ID: child.ID, Proc: p, drained: make(chan struct{})}
	go func() {
		select {
		case <-p.Done():
		case <-child.done:
			p.Kill()
		}
		p.Wait()
		// What the shell printed last is still in the terminal: it is read before the terminal closes.
		select {
		case <-sess.drained:
		case <-time.After(shellDrainGrace):
		}
		p.PTY.Close()
		// The home was this shell's alone, and nothing reads it again.
		os.RemoveAll(o.Home)
		e.endChild(child.ID)
		end := a.entry("shell.end")
		end.Session, end.Result = child.ID, "success"
		end.Detail = "after " + schema.FormatDuration(e.now().Sub(started).Round(time.Second))
		e.mustAudit(end)
	}()
	return sess, nil
}

// webShellGate refuses the root shell to a web session unless the web service's web-shell is on (A-328).
// It is off by default, so a script injected into the web UI, or a stolen cookie, is not root on the box.
// A session started under a web session, such as a terminal, is held by it too. Anything else is not.
func (e *Engine) webShellGate(a Actor) error {
	if !e.webBound(a) {
		return nil
	}
	_, cfg := e.Running()
	if r, ok := cfg.Row(system.WebServicePath, schema.SingletonID); ok && r.Get("web-shell").Bool() {
		return nil
	}
	return refuse(ErrForbidden, "E-SHELL", "web-shell", system.ShellPath, "a root shell is not available from the web UI: turn on web-shell on the web service to allow it")
}

// maxShellCommand is the schema's limit on command=, checked here too, as RunAction hands the
// command over before the schema sees it.
const maxShellCommand = 4096

// RunShellCommand is /system/shell command=: one command as the shell would run it. Its text is
// on the audit record, synced, before it runs, and if the log can't be written it runs all the same, loudly (A-1003); its exit status
// follows in an entry of its own with the same run id (A-1000). A start with no end on the record
// is a command that was running, or about to, when the core stopped.
func (e *Engine) RunShellCommand(ctx context.Context, a Actor, command string) (map[string]any, error) {
	if err := a.require(PermShell, system.ShellPath); err != nil {
		return nil, err
	}
	if err := e.webShellGate(a); err != nil {
		return nil, err
	}
	if command == "" {
		return nil, refuse(ErrInvalid, "E-SHELL", "command", system.ShellPath, "no command")
	}
	if len(command) > maxShellCommand {
		return nil, refuse(ErrInvalid, "E-SHELL", "command", system.ShellPath, fmt.Sprintf("a command is at most %d bytes, this one is %d", maxShellCommand, len(command)))
	}
	run := schema.NewID()
	entry := a.entry("shell.command")
	entry.Result = "started"
	entry.Detail = fmt.Sprintf("run %s: %q", run, command)
	if err := e.auditShell(a, entry); err != nil {
		return nil, refuse(ErrFailure, "E-SHELL", "audit", system.ShellPath, "not run: the command can't be put on the audit record: "+err.Error())
	}
	started := e.now()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	r, err := shell.Run(ctx, e.shellOptions(a), command)
	end := a.entry("shell.command-end")
	end.Result = "success"
	end.Detail = fmt.Sprintf("run %s exited %d after %s", run, r.Status, schema.FormatDuration(e.now().Sub(started).Round(time.Second)))
	if r.Dropped > 0 {
		end.Detail += fmt.Sprintf(", output truncated: %d bytes dropped", r.Dropped)
	}
	if err != nil {
		end.Result, end.Detail = "failed", fmt.Sprintf("run %s: %v", run, err)
	}
	e.mustAudit(end)
	if err != nil {
		return nil, refuse(ErrFailure, "E-SHELL", "command", system.ShellPath, err.Error())
	}
	return map[string]any{"output": string(r.Output), "exit-status": r.Status, "output-truncated": r.Dropped > 0, "dropped-bytes": r.Dropped}, nil
}

// shellRows is /system/shell's active-sessions.
func (e *Engine) shellRows() []string {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	out := []string{}
	for _, s := range e.sessions {
		if s.Via == "shell" {
			out = append(out, fmt.Sprintf("%s from %s since %s, CLI session %s", s.User, s.Source, s.Started.Format(time.RFC3339), s.Parent))
		}
	}
	sort.Strings(out)
	return out
}

// SessionCount counts sessions on one channel, for status.
func (e *Engine) SessionCount(via string) int {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	n := 0
	for _, s := range e.sessions {
		if s.Via == via {
			n++
		}
	}
	return n
}
