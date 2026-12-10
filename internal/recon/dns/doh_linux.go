package dns

import (
	"os/exec"
	"os/user"
	"strconv"
	"syscall"

	"flintwall.org/flintwall/internal/safefs"
)

// spawnDoH starts the forwarder in a session of its own, as user if there is one, logging to a
// file, and doesn't wait for it: a restart of the core leaves it running.
func spawnDoH(self, conf, logPath, as string) (int, error) {
	uid, gid := -1, -1
	if as != "" {
		if u, err := user.Lookup(as); err == nil {
			uid, _ = strconv.Atoi(u.Uid)
			gid, _ = strconv.Atoi(u.Gid)
		}
	}
	// A fresh file, its owner set on the descriptor (A-1960).
	logf, err := safefs.Create(logPath, 0o644, uid, gid)
	if err != nil {
		return 0, err
	}
	defer logf.Close()
	cmd := exec.Command(self, "doh-forwarder", "-config", conf)
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if uid >= 0 {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	// Reaped here while the core lives; after that, by init.
	go cmd.Wait()
	return pid, nil
}
