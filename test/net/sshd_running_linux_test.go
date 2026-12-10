//go:build linux

package nettest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A-953: the core starts sshd when /system/service/ssh is enabled and it isn't running,
// stops it when enabled=no, and starts it again when enabled=yes comes back, though the config's
// text is the same both ways; a sshd that died is started again by the next pass. Read from the
// kernel's socket table in the box's namespace, on both families: never from the core's own
// status. The control is each step's opposite: listening while enabled, nothing while not.
func TestSSHDEnabledOffAndOn(t *testing.T) {
	requireLab(t)
	sshd := "/usr/sbin/sshd.pam"
	if _, err := os.Stat(sshd); err != nil {
		sshd = "/usr/sbin/sshd"
	}
	if _, err := os.Stat(sshd); err != nil {
		t.Fatal("this needs sshd, from openssh-server-pam or openssh-server")
	}
	b := newBox(t, "sshon")
	b.NS.Run("ip", "link", "add", "son0", "type", "dummy")
	b.NS.Run("ip", "addr", "add", "192.0.2.1/24", "dev", "son0")
	b.NS.Run("ip", "addr", "add", "2001:db8::1/64", "dev", "son0", "nodad")
	b.NS.Run("ip", "link", "set", "son0", "up")
	pidFile := filepath.Join(b.dir, "sshd.pid")
	cli := filepath.Join(b.bin, "flint")
	b.Args = append(b.Args, "--sshd-config", filepath.Join(b.dir, "sshd_config"), "--sshd-dir", filepath.Join(b.dir, "ssh"), "--sshd", sshd,
		"--auth-helper", cli, "--auth-helper-user", "root", "--sshd-pid-file", pidFile, "--sshd-log", filepath.Join(b.dir, "no-sshd.log"))
	// The sshd this test makes the core start, by its pid file, after checking it is that sshd.
	t.Cleanup(func() {
		if pid := livePID(pidFile); pid != 0 {
			if args, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline"); strings.Contains(string(args), filepath.Join(b.dir, "sshd_config")) {
				exec.Command("kill", strconv.Itoa(pid)).Run()
			}
		}
	})
	b.Start()
	const port = "2299"
	listening := func() (v4, v6 bool) {
		out, _ := b.NS.Try("ss", "-Hltn")
		for _, l := range strings.Split(out, "\n") {
			f := strings.Fields(l)
			if len(f) < 4 {
				continue
			}
			switch f[3] {
			case "0.0.0.0:" + port:
				v4 = true
			case "[::]:" + port:
				v6 = true
			}
		}
		return
	}
	wait := func(what string, want bool) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for {
			v4, v6 := listening()
			if v4 == want && v6 == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: listening on %s, IPv4 %v and IPv6 %v, wanted %v\n%s", what, port, v4, v6, want, b.Log())
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	set := func(fields obj) {
		t.Helper()
		x := b.Begin()
		x.Set("/system/service/ssh", "", fields)
		x.Commit()
	}
	set(obj{"port": []any{2299}})
	wait("enabled, at the first commit", true)
	set(obj{"disabled": true})
	wait("enabled=no", false)
	if pid := livePID(pidFile); pid != 0 {
		t.Errorf("enabled=no, and sshd's pid %d lives", pid)
	}
	set(obj{"disabled": false})
	wait("enabled=yes again", true)
	// It dies: the next pass starts it.
	pid := livePID(pidFile)
	if pid == 0 {
		t.Fatal("no live pid in the pid file with sshd listening")
	}
	if args, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline"); !strings.Contains(string(args), filepath.Join(b.dir, "sshd_config")) {
		t.Fatalf("pid %d isn't this test's sshd: %q", pid, args)
	}
	exec.Command("kill", "-9", strconv.Itoa(pid)).Run()
	wait("killed", false)
	rep := b.Action("/rest/system/drift/action/repair", obj{})
	t.Logf("repair: %v; alarms %v", rep, b.alarms())
	wait("after a pass, a sshd that died", true)
}

func livePID(file string) int {
	data, err := os.ReadFile(file)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(data)))
	if n <= 0 {
		return 0
	}
	if _, err := os.Stat("/proc/" + strconv.Itoa(n)); err != nil {
		return 0
	}
	return n
}
