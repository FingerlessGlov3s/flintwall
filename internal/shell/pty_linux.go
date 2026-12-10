//go:build linux

package shell

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// Start starts a login shell on a new pseudo-terminal, as root, in its own session with the
// terminal as its controlling one, so job control and Ctrl-C work as they would on a console.
func Start(o Options) (*Proc, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	fd := int(master.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		master.Close()
		return nil, err
	}
	n, err := unix.IoctlGetUint32(fd, unix.TIOCGPTN)
	if err != nil {
		master.Close()
		return nil, err
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		master.Close()
		return nil, err
	}
	defer slave.Close()
	if o.Rows > 0 && o.Cols > 0 {
		resize(master, o.Rows, o.Cols)
	}
	if o.OwnHome {
		if !o.Creds || o.Home == "" {
			master.Close()
			return nil, errors.New("refused: a user's own home needs the user's credentials")
		}
		if _, err := CheckUserHome(filepath.Dir(o.Home), filepath.Base(o.Home), o.UID); err != nil {
			master.Close()
			return nil, err
		}
	} else if o.Home != "" {
		if _, err := PrepareHome(filepath.Dir(o.Home), filepath.Base(o.Home)); err != nil {
			master.Close()
			return nil, err
		}
	}
	prog, args, environ := o.Shell, []string{"-l"}, env(o)
	if o.Program != "" {
		prog, args, environ = o.Program, o.Args, o.Env
	}
	cmd := exec.Command(prog, args...)
	cmd.Env = environ
	cmd.Dir = "/"
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if o.Creds {
		// The terminal is the user's own, and the program runs as the user with no group but the
		// primary one (Groups empty calls setgroups with none).
		if err := slave.Chown(o.UID, o.GID); err != nil {
			master.Close()
			return nil, err
		}
		if o.Home != "" {
			if err := os.Chown(o.Home, o.UID, o.GID); err != nil {
				master.Close()
				return nil, err
			}
		}
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(o.UID), Gid: uint32(o.GID), Groups: []uint32{}}
	}
	if err := cmd.Start(); err != nil {
		master.Close()
		return nil, err
	}
	p := &Proc{PTY: master, cmd: cmd, done: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

func resize(f *os.File, rows, cols int) error {
	if rows <= 0 || cols <= 0 || rows > 1000 || cols > 1000 {
		return fmt.Errorf("a terminal of %dx%d", cols, rows)
	}
	return unix.IoctlSetWinsize(int(f.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: uint16(rows), Col: uint16(cols)})
}

// hangup sends SIGHUP to the shell's whole session, as a terminal going away would.
func hangup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		syscall.Kill(-cmd.Process.Pid, syscall.SIGHUP)
		syscall.Kill(-cmd.Process.Pid, syscall.SIGCONT)
	}
}

// ownGroup puts a command in a process group of its own, and makes its context's end kill the
// whole group, so a background child goes with the shell (A-1002).
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		kill(cmd)
		return nil
	}
}

func kill(cmd *exec.Cmd) {
	if cmd.Process != nil {
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
