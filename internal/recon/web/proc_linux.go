//go:build linux

package web

import (
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

type execProc struct {
	cmd  *exec.Cmd
	done chan struct{}
	once sync.Once
	code int
}

// startProcess runs flintwall-web as the web account with no capabilities (setuid from root clears
// them), the sockets as inherited files from fd 3, and the core's death as its own (Pdeathsig). The
// program sets no_new_privs on itself before it reads anything.
func startProcess(spec ProcSpec) (Proc, error) {
	cmd := exec.Command(spec.Binary)
	cmd.Env = append([]string{"PATH=/usr/bin:/bin"}, spec.Env...)
	cmd.ExtraFiles = spec.Files
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setsid: true}
	if spec.UID >= 0 && os.Getuid() == 0 {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(spec.UID), Gid: uint32(spec.GID), Groups: []uint32{}}
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &execProc{cmd: cmd, done: make(chan struct{})}
	go func() {
		cmd.Wait()
		if cmd.ProcessState != nil {
			p.code = cmd.ProcessState.ExitCode()
		}
		close(p.done)
	}()
	return p, nil
}

// ExitCode is how the process ended, once Done has closed.
func (p *execProc) ExitCode() int { return p.code }

func (p *execProc) PID() int              { return p.cmd.Process.Pid }
func (p *execProc) Done() <-chan struct{} { return p.done }
func (p *execProc) Reload() error         { return p.cmd.Process.Signal(syscall.SIGHUP) }
func (p *execProc) Stop() {
	p.once.Do(func() {
		p.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.done:
		default:
			go func() {
				// A process that ignores SIGTERM is killed.
				<-afterSecond()
				p.cmd.Process.Kill()
			}()
		}
	})
}

func afterSecond() <-chan time.Time { return time.After(3 * time.Second) }
