//go:build linux

package e2e

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/logd/logdtest"
)

// syslogLine is one syslog datagram: <priority>, a time, then "program[pid]: message".
var syslogLine = regexp.MustCompile(`^<\d+>(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d )?(?:\S+ )?([A-Za-z0-9_.-]+)(?:\[(\d+)\])?: ?(.*)$`)

// useLogd gives the core what a box has: sshd logging to syslog, and flintwall-logd holding what
// it logs. The core reads sshd's "Accepted publickey" line from logd to learn a key login's
// fingerprint (A-413), as sshd's PAM account stage can't tell it (SSH_AUTH_INFO_0 is empty there
// on OpenSSH 10.3, A-806). The test gives /dev/log, in its own mount namespace, to a listener that
// takes each datagram's sender from the kernel's credentials, as logd does, and passes it to a
// stand-in logd (logdtest) with the sender's real pid and uid; the lines are sshd's own. The
// message alone is also appended to sshd.log, as sshd's -E would have written it, for the core's
// penalty reading and for the test's checks of sshd's refusals. sshd and the core are restarted.
func (l *lab) useLogd() {
	t := l.t
	l.logd = logdtest.Start(t)
	sock := filepath.Join(l.work, "devlog")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	must(t, err)
	must(t, os.Chmod(sock, 0o666))
	raw, err := conn.SyscallConn()
	must(t, err)
	var serr error
	must(t, raw.Control(func(fd uintptr) { serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1) }))
	must(t, serr)
	// The box's /dev/log is the listener's. Where the VM has none, an empty file stands in for it
	// to be mounted over, and is removed again.
	if _, err := os.Lstat("/dev/log"); err != nil {
		f, err := os.Create("/dev/log")
		must(t, err)
		f.Close()
		t.Cleanup(func() { os.Remove("/dev/log") })
	}
	must(t, unix.Mount(sock, "/dev/log", "", unix.MS_BIND, ""))
	t.Cleanup(func() { unix.Unmount("/dev/log", unix.MNT_DETACH) })
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 8192)
		oob := make([]byte, 256)
		for {
			conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
			var pid, uid = 0, -1
			if msgs, err := syscall.ParseSocketControlMessage(oob[:oobn]); err == nil {
				for _, m := range msgs {
					if cred, err := syscall.ParseUnixCredentials(&m); err == nil {
						pid, uid = int(cred.Pid), int(cred.Uid)
					}
				}
			}
			m := syslogLine.FindStringSubmatch(string(bytes.TrimRight(buf[:n], "\x00\n")))
			if m == nil {
				continue
			}
			if f, err := os.OpenFile(l.sshdLog.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
				f.WriteString(m[3] + "\n")
				f.Close()
			}
			e := logd.Entry{Source: "syslog", Program: m[1], PID: pid, Message: m[3], Time: time.Now()}
			if p, err := strconv.Atoi(m[2]); err == nil && pid == 0 {
				e.PID = p
			}
			if uid >= 0 {
				e.UID = &uid
			}
			l.logd.Submit([]logd.Entry{e})
		}
	}()
	t.Cleanup(func() { conn.Close(); wg.Wait() })

	// sshd again, logging to syslog now; and the core, reading logd.
	l.sshd.Process.Kill()
	l.sshd.Wait()
	os.Remove(filepath.Join(l.work, "sshd.pid"))
	os.Remove(l.sshdLog.path)
	l.syslog = true
	l.startSSHD()
	l.stopDaemon()
	l.start()
}
