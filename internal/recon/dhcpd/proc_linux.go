//go:build linux

package dhcpd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"flintwall.org/flintwall/internal/safefs"
)

// proc runs one Kea server in its own process group, as Kea's user with only the capabilities it
// needs, so a restart of the core leaves it serving: a core that starts with it up takes it over
// by its pid file.
type proc struct {
	family int
	o      *Options
	mu     sync.Mutex
	pid    int
	onExit func()
}

func newProc(family int, o *Options, onExit func()) *proc {
	return &proc{family: family, o: o, onExit: onExit}
}

func (p *proc) bin() string {
	if p.family == 6 {
		return p.o.Kea6
	}
	return p.o.Kea4
}

func (p *proc) name() string { return fmt.Sprintf("kea-dhcp%d", p.family) }

func (p *proc) confPath() string { return filepath.Join(p.o.Paths.RunDir, p.name()+".conf") }

// pidFile is where Kea writes its pid: the config's base name, then its own name.
func (p *proc) pidFile() string {
	return filepath.Join(p.o.Paths.RunDir, p.name()+"."+p.name()+".pid")
}

func (p *proc) isKea(pid int) bool {
	if pid <= 0 || syscall.Kill(pid, 0) != nil {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return false
	}
	args := strings.Split(string(b), "\x00")
	return len(args) > 0 && filepath.Base(args[0]) == p.name() && strings.Contains(string(b), p.confPath())
}

// running is Kea's pid, if it's up.
func (p *proc) running() (int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.isKea(p.pid) {
		return p.pid, true
	}
	if b, err := safefs.ReadFile(p.pidFile(), 64); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && p.isKea(n) {
			p.pid = n
			return n, true
		}
	}
	return 0, false
}

func (p *proc) env() []string {
	pa := p.o.Paths
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"KEA_CONTROL_SOCKET_DIR=" + pa.RunDir, "KEA_PIDFILE_DIR=" + pa.RunDir, "KEA_LOCKFILE_DIR=" + pa.RunDir,
		"KEA_LOG_FILE_DIR=" + pa.RunDir, "KEA_DHCP_DATA_DIR=" + pa.DataDir, "KEA_LEGAL_LOG_DIR=" + pa.LegalDir,
		"KEA_HOOK_SCRIPTS_PATH=" + pa.RunDir, "KEA_HOOKS_PATH=" + pa.HooksDir, "KEA_LFC_EXECUTABLE=" + p.o.LFC}
}

func (p *proc) attr() *syscall.SysProcAttr {
	a := &syscall.SysProcAttr{Setpgid: true}
	if p.o.uid > 0 {
		a.Credential = &syscall.Credential{Uid: uint32(p.o.uid), Gid: uint32(p.o.gid)}
		// Binding port 67 or 547, and DHCPv4's raw sockets and the ping check, are all it needs.
		a.AmbientCaps = []uintptr{10 /* CAP_NET_BIND_SERVICE */, 13 /* CAP_NET_RAW */}
	}
	return a
}

// check runs Kea's own parser on a config, as its user, with the directories it will have.
func (p *proc) check(ctx context.Context, conf string) error {
	cmd := exec.CommandContext(ctx, p.bin(), "-t", conf)
	cmd.Env, cmd.SysProcAttr = p.env(), p.attr()
	cmd.SysProcAttr.Setpgid = false
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s refuses it: %s", p.name(), keaError(string(out), err))
	}
	return nil
}

// keaError picks the line that says what's wrong out of Kea's output.
func keaError(out string, err error) string {
	var last string
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if strings.Contains(l, "ERROR") || strings.HasPrefix(l, "Syntax check failed") || strings.HasPrefix(l, "Error encountered") {
			last = l
		}
	}
	if last == "" {
		last = strings.TrimSpace(out)
	}
	if last == "" && err != nil {
		last = err.Error()
	}
	return last
}

func (p *proc) start(ctx context.Context) error {
	if _, up := p.running(); up {
		return nil
	}
	safefs.Remove(p.pidFile())
	// Kea's output, in its user's directory: a fresh file, never one through a link (A-1960).
	logf, err := safefs.Create(filepath.Join(p.o.Paths.RunDir, p.name()+".out"), 0o640, -1, -1)
	if err != nil {
		return err
	}
	cmd := exec.Command(p.bin(), "-c", p.confPath())
	cmd.Env, cmd.SysProcAttr = p.env(), p.attr()
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		logf.Close()
		return err
	}
	logf.Close()
	pid := cmd.Process.Pid
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	ctl := Control{Socket: p.o.Paths.Socket(p.family)}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-exited:
			out, _ := safefs.ReadTail(filepath.Join(p.o.Paths.RunDir, p.name()+".out"), 64<<10)
			return fmt.Errorf("%s stopped as it started: %v: %s", p.name(), err, keaError(string(out), err))
		default:
		}
		c, cancel := context.WithTimeout(ctx, time.Second)
		_, err := ctl.Status(c)
		cancel()
		if err == nil {
			p.mu.Lock()
			p.pid = pid
			p.mu.Unlock()
			go func() {
				err := <-exited
				p.o.Log.Warn(p.name()+" stopped", "error", err)
				if p.onExit != nil {
					p.onExit()
				}
			}()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	syscall.Kill(pid, syscall.SIGKILL)
	return errors.New(p.name() + " didn't answer on its control socket within 15 seconds")
}

func (p *proc) stop() error {
	pid, up := p.running()
	if !up {
		return nil
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return err
	}
	for i := 0; i < 250 && p.isKea(pid); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if p.isKea(pid) {
		syscall.Kill(pid, syscall.SIGKILL)
	}
	p.mu.Lock()
	p.pid = 0
	p.mu.Unlock()
	return nil
}
