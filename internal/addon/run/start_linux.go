//go:build linux

package run

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"flintwall.org/flintwall/internal/addon/sandbox"
	"flintwall.org/flintwall/internal/recon/addon"
	"golang.org/x/sys/unix"
)

// start makes the addon's cgroup with its limits, and starts fw-addon-run straight into it, so no
// process of the addon is ever outside its limits. Must hold mu.
func (r *Runner) start(p *proc) error {
	if err := r.landlockCheck(); err != nil {
		return refuse(err)
	}
	rec, ok := r.o.Host.Get(p.name)
	if !ok {
		return refuse(fmt.Errorf("%s isn't installed", p.name))
	}
	m := rec.Parsed()
	if len(m.Processes) == 0 {
		return refuse(fmt.Errorf("%s has no process", p.name))
	}
	if err := r.o.Host.PrepareData(p.name); err != nil {
		return err
	}
	cg := filepath.Join(r.o.CgroupRoot, p.name)
	if err := os.MkdirAll(cg, 0o755); err != nil {
		return err
	}
	// Controllers for the addons' cgroups, made available down from the root. A controller missing
	// shows as a cgroup file that can't be written below, which refuses the start.
	os.WriteFile(filepath.Join(filepath.Dir(r.o.CgroupRoot), "cgroup.subtree_control"), []byte("+memory +pids +cpu +io"), 0o644)
	os.WriteFile(filepath.Join(r.o.CgroupRoot, "cgroup.subtree_control"), []byte("+memory +pids +cpu +io"), 0o644)
	if n, err := clearCgroup(cg, 5*time.Second); err != nil {
		return err
	} else if n > 0 {
		r.o.Log.Warn("an addon's processes from an earlier run of the core were still running, and were killed before it started",
			"topic", "addon", "object", "addon:"+p.name, "addon", p.name, "processes", n)
	}
	warn, err := writeCgroup(cg, p.want.Limits)
	if err != nil {
		return err
	}
	if p.limitWarn = warn; warn != "" {
		r.o.Log.Warn("addon limit not applied as set", "topic", "addon", "object", "addon:"+p.name, "addon", p.name, "warning", warn)
	}
	// Before anything of the addon's is in the cgroup: a bind it isn't approved for is refused
	// (A-799). A kernel that can't is a start refused, not an addon unheld.
	tcp, udp := BindPorts(m)
	if err := AttachBindHook(cg, tcp, udp); err != nil {
		return err
	}
	sock := ""
	if r.o.Socket != nil {
		var err error
		if sock, err = r.o.Socket(p.name); err != nil {
			return fmt.Errorf("its API socket: %w", err)
		}
	}
	// Every process, each in the same sandbox but for its binary (A-719).
	var specs []sandbox.Spec
	for _, pr := range m.Processes {
		in := NetInput(m, r.o.PingGID)
		in.Name, in.UID, in.PkgDir, in.DataDir, in.Socket = p.name, rec.UID, r.o.Host.PkgDir(p.name, rec.Version), r.o.Host.DataDir(p.name), sock
		in.Process, in.Args, in.Limits = pr.Binary, pr.Args, p.want.Limits
		spec, err := sandbox.Build(in)
		if err != nil {
			return refuse(fmt.Errorf("process %s: %w", pr.Name, err))
		}
		specs = append(specs, spec)
	}
	fd, err := unix.Open(cg, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	oomBefore := oomKills(cg)
	kill := func() error { return os.WriteFile(filepath.Join(cg, "cgroup.kill"), []byte("1"), 0o644) }
	g := newGroup(len(specs), func() { kill() })
	var cmds []*exec.Cmd
	for i, spec := range specs {
		label := p.name
		if len(specs) > 1 {
			label += "/" + m.Processes[i].Name
		}
		stdout, stderr := logWriter(r.o.Log, label, "stdout"), logWriter(r.o.Log, label, "stderr")
		cmd, err := sandbox.Command(r.o.Helper, spec, fd, stdout, stderr)
		if err == nil {
			err = cmd.Start()
		}
		if err != nil {
			stdout.Close()
			stderr.Close()
			if len(cmds) > 0 {
				// Those started go with the cgroup; their own goroutines reap them, and as the group
				// never fills, it tells nothing: this start's failure is the one exit.
				kill()
			}
			return fmt.Errorf("process %s: %w", m.Processes[i].Name, err)
		}
		cmds = append(cmds, cmd)
		go func() {
			err := cmd.Wait()
			stdout.Close()
			stderr.Close()
			code, signaled := 0, false
			if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok {
				code, signaled = ws.ExitStatus(), ws.Signaled()
				if signaled {
					code = int(ws.Signal())
				} else if code > 128 && code < 160 {
					// fw-addon-run reports the addon killed by a signal as 128+n.
					code, signaled = code-128, true
				}
			}
			reason := sandbox.ExitReason(code, signaled, oomBefore, oomKills(cg))
			if err != nil && cmd.ProcessState == nil {
				reason = err.Error()
			}
			if len(specs) > 1 {
				reason = m.Processes[i].Name + ": " + reason
			}
			if first, done := g.exited(reason); done {
				r.exited(p, first)
			}
		}()
	}
	p.running = true
	p.stop = func() error {
		var errs []error
		for _, c := range cmds {
			if err := c.Process.Signal(syscall.SIGTERM); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	p.kill = kill
	p.stats = func() addon.RunStatus {
		return addon.RunStatus{Memory: readInt(filepath.Join(cg, "memory.current")), Pids: readInt(filepath.Join(cg, "pids.current")),
			CPU: cpuUsage(filepath.Join(cg, "cpu.stat"))}
	}
	return nil
}

func readInt(path string) int64 {
	b, _ := os.ReadFile(path)
	n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return n
}

func oomKills(cg string) int {
	b, _ := os.ReadFile(filepath.Join(cg, "memory.events"))
	return sandbox.ParseMemoryEvents(string(b))
}

func cpuUsage(path string) int64 {
	b, _ := os.ReadFile(path)
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, " "); ok && k == "usage_usec" {
			n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			return n
		}
	}
	return 0
}

// landlockCheck refuses a start on a kernel whose Landlock is below the ABI the sandbox needs
// (ADDON-LL-1, A-1331). The supervisor raises the refusal as the addon's "not started" alarm.
func (r *Runner) landlockCheck() error {
	abi := sandbox.LandlockABI
	if r.o.LandlockABI != nil {
		abi = r.o.LandlockABI
	}
	return sandbox.LandlockRefusal(abi())
}
