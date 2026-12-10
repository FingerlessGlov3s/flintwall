//go:build linux

package iphone

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// OSHost is the box: usbmuxd and idevicepair from the image, run as the unprivileged account.
type OSHost struct{}

func (OSHost) Installed() bool {
	for _, p := range []string{Usbmuxd, Idevpair} {
		if st, err := os.Stat(p); err != nil || st.IsDir() {
			return false
		}
	}
	return true
}

func account() (uid, gid int, err error) {
	u, err := user.Lookup(Account)
	if err != nil {
		return 0, 0, fmt.Errorf("the image has no %s account: %w", Account, err)
	}
	uid, _ = strconv.Atoi(u.Uid)
	gid, _ = strconv.Atoi(u.Gid)
	if uid == 0 {
		return 0, 0, errors.New("the pairing account is root's: refusing to run as it")
	}
	return uid, gid, nil
}

// node is a phone's USB device node given to the account, and what it was before.
var node struct {
	sync.Mutex
	path     string
	uid, gid int
	mode     os.FileMode
}

// Prepare gives the account its record directory and the phone's device node, and nothing else of USB. The
// run directory stays root's: the daemon's socket and pid file are made by root before it drops, and the
// account needs only to reach the socket. The directory above the daemon's own is set to its
// owner alone every time, as the daemon opens its own up each start.
func (OSHost) Prepare(bus, dev int) error {
	uid, gid, err := account()
	if err != nil {
		return err
	}
	for _, d := range []string{StateDir, RecordsDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := os.Chown(d, uid, gid); err != nil {
			return err
		}
	}
	if err := os.Chmod(StateDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(RunDir, 0o755); err != nil {
		return err
	}
	if err := os.Chown(RunDir, 0, 0); err != nil {
		return err
	}
	if err := os.Chmod(RunDir, 0o755); err != nil {
		return err
	}
	path := fmt.Sprintf("/dev/bus/usb/%03d/%03d", bus, dev)
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("the phone's USB node: %w", err)
	}
	node.Lock()
	defer node.Unlock()
	if node.path != "" && node.path != path {
		giveNodeBack() // an earlier phone's, which a replug has renumbered
	}
	if node.path == "" {
		node.path, node.mode = path, st.Mode().Perm()
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			node.uid, node.gid = int(sys.Uid), int(sys.Gid)
		}
	}
	if err := os.Chown(path, uid, gid); err != nil {
		return fmt.Errorf("giving the phone's USB node to the pairing account: %w", err)
	}
	return os.Chmod(path, 0o660)
}

// giveNodeBack puts the device node back as it was. The caller holds node's lock.
func giveNodeBack() {
	if node.path == "" {
		return
	}
	os.Chown(node.path, node.uid, node.gid)
	os.Chmod(node.path, node.mode)
	node.path = ""
}

func sockPath() string { return filepath.Join(RunDir, socketRel) }
func pidPath() string  { return filepath.Join(RunDir, pidRel) }

func (OSHost) cred() (*syscall.SysProcAttr, error) {
	uid, gid, err := account()
	if err != nil {
		return nil, err
	}
	return &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}, nil
}

func env() []string {
	return []string{"PATH=/usr/bin:/usr/sbin:/bin:/sbin", "HOME=" + StateDir, "XDG_CONFIG_HOME=" + StateDir,
		"USBMUXD_SOCKET_ADDRESS=UNIX:" + sockPath()}
}

func (h OSHost) StartMux(ctx context.Context) error {
	// usbmuxd begins as root to open its socket and drops to the account itself (-U), -p leaves out the
	// preflight pairing attempt a bare daemon would make (it would raise the phone's Trust prompt on its
	// own), and it forks once it is listening.
	cmd := exec.CommandContext(ctx, Usbmuxd, "-U", Account, "-p", "-S", sockPath(), "-P", pidPath())
	cmd.Env = env()
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("usbmuxd: %w: %s", err, firstLine(out.String()))
	}
	return nil
}

// StopMux stops only a process the pid file names whose command line is usbmuxd's.
func (OSHost) StopMux(ctx context.Context) error {
	node.Lock()
	giveNodeBack()
	node.Unlock()
	b, err := os.ReadFile(pidPath())
	if err != nil {
		return nil // nothing was started
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		os.Remove(pidPath())
		return nil
	}
	cl, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || !bytes.HasPrefix(cl, []byte(Usbmuxd+"\x00")) {
		os.Remove(pidPath()) // gone, or the number is another program's now: leave it
		return nil
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
			os.Remove(pidPath())
			os.Remove(sockPath())
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return errors.New("usbmuxd did not stop within five seconds")
}

func (OSHost) MuxRunning() bool {
	b, err := os.ReadFile(pidPath())
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		return false
	}
	cl, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	return err == nil && bytes.HasPrefix(cl, []byte(Usbmuxd+"\x00"))
}

// Find looks for an Apple USB device with this serial in sysfs and gives its bus and device number, which a
// phone that resets its connection gets anew.
func (OSHost) Find(serial string) (bus, dev int, ok bool) {
	if serial == "" {
		return 0, 0, false
	}
	ms, _ := filepath.Glob("/sys/bus/usb/devices/*/serial")
	for _, p := range ms {
		d := filepath.Dir(p)
		if strings.Contains(filepath.Base(d), ":") {
			continue
		}
		rd := func(n string) string { b, _ := os.ReadFile(filepath.Join(d, n)); return strings.TrimSpace(string(b)) }
		if rd("serial") != serial || !strings.EqualFold(rd("idVendor"), AppleVendor) {
			continue
		}
		bus, _ = strconv.Atoi(rd("busnum"))
		dev, _ = strconv.Atoi(rd("devnum"))
		return bus, dev, bus > 0 && dev > 0
	}
	return 0, 0, false
}

func (h OSHost) Pair(ctx context.Context, verb, udid string) (string, error) {
	if verb != "validate" && verb != "pair" {
		return "", errors.New("unknown verb")
	}
	attr, err := h.cred()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	args := []string{verb}
	if udid != "" {
		args = append([]string{"-u", udid}, args...)
	}
	cmd := exec.CommandContext(ctx, Idevpair, args...)
	cmd.Env, cmd.SysProcAttr = env(), attr
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	return out.String(), err
}

// HasRecord says whether the box holds a pairing record for the phone with this id: the daemon's record
// directory has <id>.plist. The tool's answer is not believed without it.
func (OSHost) HasRecord(udid string) bool {
	if udid == "" || strings.ContainsAny(udid, "/\\") {
		return false
	}
	st, err := os.Stat(filepath.Join(RecordsDir, udid+".plist"))
	return err == nil && st.Mode().IsRegular()
}
