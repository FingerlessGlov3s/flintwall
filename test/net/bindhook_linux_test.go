//go:build linux

package nettest

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	addonrun "flintwall.org/flintwall/internal/addon/run"
)

// T-BINDHOOK (A-799): the bind hook the runner attaches to an addon's cgroup,
// loaded into this kernel and attached to a cgroup of the test's, refuses a process in it a UDP or
// TCP port its manifest doesn't listen on, with EPERM, and allows the ports it does and port 0, on
// both families. The control for each refusal is the same bind from this process, outside the
// cgroup, which succeeds: the refusal is the hook's, not the port's. The listed ports here stand for
// a manifest's: the hook is built from them as the runner builds it from a manifest (BindPorts,
// unit tested with port-mapping's real one).

var bindhookChecks = []struct {
	name    string
	network string
	port    int
	allowed bool
}{
	{"udp4-listed", "udp4", 40100, true},
	{"udp6-listed", "udp6", 40100, true},
	{"tcp4-listed", "tcp4", 40101, true},
	{"tcp6-listed", "tcp6", 40101, true},
	{"udp4-any", "udp4", 0, true},
	{"udp6-any", "udp6", 0, true},
	{"udp4-wireguard", "udp4", 51820, false},
	{"udp6-wireguard", "udp6", 51820, false},
	{"udp4-nat-t", "udp4", 4500, false},
	{"udp6-vxlan", "udp6", 4789, false},
	{"udp4-tcp-port", "udp4", 40101, false},
	{"tcp6-udp-port", "tcp6", 40100, false},
}

// bindhookTry binds each check's port and reports what the kernel said, by name.
func bindhookTry() map[string]string {
	out := map[string]string{}
	for _, c := range bindhookChecks {
		host := "127.0.0.1"
		if c.network[3] == '6' {
			host = "::1"
		}
		addr := net.JoinHostPort(host, strconv.Itoa(c.port))
		var err error
		if c.network[:3] == "udp" {
			var pc net.PacketConn
			if pc, err = net.ListenPacket(c.network, addr); err == nil {
				pc.Close()
			}
		} else {
			var l net.Listener
			if l, err = net.Listen(c.network, addr); err == nil {
				l.Close()
			}
		}
		switch {
		case err == nil:
			out[c.name] = "ok"
		case errors.Is(err, syscall.EPERM):
			out[c.name] = "EPERM"
		default:
			out[c.name] = err.Error()
		}
	}
	return out
}

func TestAddonBindHook(t *testing.T) {
	if os.Getenv("FW_BINDHOOK_CHILD") != "" {
		data, _ := json.Marshal(bindhookTry())
		os.Stdout.Write(append(append([]byte("BINDHOOK "), data...), 10))
		return
	}
	requireLab(t)
	cg := filepath.Join("/sys/fs/cgroup", "fwtest-bindhook"+os.Getenv("FLINTWALL_NETTEST_RUN"))
	if err := os.Mkdir(cg, 0o755); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(cg) })
	if err := addonrun.AttachBindHook(cg, []uint16{40101}, []uint16{40100}); err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Open(cg, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run", "^TestAddonBindHook$", "-test.count=1")
	cmd.Env = append(os.Environ(), "FW_BINDHOOK_CHILD=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("the process in the cgroup: %v\n%s", err, out)
	}
	var in map[string]string
	i := bytes.Index(out, []byte("BINDHOOK "))
	if i < 0 || json.Unmarshal([]byte(firstLine(string(out[i+len("BINDHOOK "):]))), &in) != nil {
		t.Fatalf("the process in the cgroup said: %s", out)
	}
	outside := bindhookTry()
	for _, c := range bindhookChecks {
		want := "ok"
		if !c.allowed {
			want = "EPERM"
		}
		t.Logf("%-16s in the cgroup %-6s outside %s", c.name, in[c.name], outside[c.name])
		if in[c.name] != want {
			t.Errorf("%s in the cgroup: %s, want %s", c.name, in[c.name], want)
		}
		if outside[c.name] != "ok" {
			t.Errorf("the control, %s outside the cgroup: %s", c.name, outside[c.name])
		}
	}
}
