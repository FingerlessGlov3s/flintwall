//go:build linux

package nettest

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/addon/sandbox"
)

// T-PORTRANGE (the client port range): an addon's seccomp filter refuses IP_LOCAL_PORT_RANGE,
// the socket option that narrows the kernel's pick of a free port to one port, so that binding port
// 0 gives the port the addon chose, which the bind hook lets through. The child is this test binary
// run again, with the real filter put on it (sandbox.Install) or not. Without the filter, the control,
// the option is accepted by the kernel and the port 0 bind gets exactly the port asked for, on an
// IPv4 and an IPv6 socket: that is the premise, read from this kernel. With the filter the option
// answers EPERM on both families and the bind gets a random port.

const prWant = 45678

func portRangeTry() map[string]string {
	out := map[string]string{}
	for _, f := range []struct {
		name   string
		domain int
		sa     func() unix.Sockaddr
	}{
		{"ipv4", unix.AF_INET, func() unix.Sockaddr { return &unix.SockaddrInet4{} }},
		{"ipv6", unix.AF_INET6, func() unix.Sockaddr { return &unix.SockaddrInet6{} }},
	} {
		fd, err := unix.Socket(f.domain, unix.SOCK_DGRAM, 0)
		if err != nil {
			out[f.name] = "socket: " + err.Error()
			continue
		}
		serr := unix.SetsockoptInt(fd, unix.IPPROTO_IP, 51, prWant<<16|prWant)
		switch {
		case serr == nil:
			out[f.name+"-opt"] = "ok"
		case errors.Is(serr, syscall.EPERM):
			out[f.name+"-opt"] = "EPERM"
		default:
			out[f.name+"-opt"] = serr.Error()
		}
		if err := unix.Bind(fd, f.sa()); err != nil {
			out[f.name+"-port"] = "bind: " + err.Error()
		} else if sa, err := unix.Getsockname(fd); err == nil {
			switch s := sa.(type) {
			case *unix.SockaddrInet4:
				out[f.name+"-port"] = strconv.Itoa(s.Port)
			case *unix.SockaddrInet6:
				out[f.name+"-port"] = strconv.Itoa(s.Port)
			}
		}
		unix.Close(fd)
	}
	return out
}

func TestAddonLocalPortRange(t *testing.T) {
	if mode := os.Getenv("FW_PORTRANGE_CHILD"); mode != "" {
		if mode == "filtered" {
			if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
				os.Stdout.WriteString("PORTRANGE " + `{"error":"` + err.Error() + `"}` + "\n")
				return
			}
			if err := sandbox.Install(sandbox.Profile{}); err != nil {
				os.Stdout.WriteString("PORTRANGE " + `{"error":"` + err.Error() + `"}` + "\n")
				return
			}
		}
		data, _ := json.Marshal(portRangeTry())
		os.Stdout.Write(append(append([]byte("PORTRANGE "), data...), 10))
		return
	}
	requireLab(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(mode string) map[string]string {
		cmd := exec.Command(self, "-test.run", "^TestAddonLocalPortRange$", "-test.count=1")
		cmd.Env = append(os.Environ(), "FW_PORTRANGE_CHILD="+mode)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s child: %v\n%s", mode, err, out)
		}
		var in map[string]string
		i := strings.Index(string(out), "PORTRANGE ")
		if i < 0 || json.Unmarshal([]byte(firstLine(string(out)[i+len("PORTRANGE "):])), &in) != nil {
			t.Fatalf("%s child said: %s", mode, out)
		}
		if in["error"] != "" {
			t.Fatalf("%s child: %s", mode, in["error"])
		}
		return in
	}
	open, filtered := run("open"), run("filtered")
	t.Logf("without the filter: %v", open)
	t.Logf("with the filter: %v", filtered)
	want := strconv.Itoa(prWant)
	for _, fam := range []string{"ipv4", "ipv6"} {
		if open[fam+"-opt"] != "ok" || open[fam+"-port"] != want {
			t.Errorf("the control, %s without the filter: option %s, port %s, want ok and %s", fam, open[fam+"-opt"], open[fam+"-port"], want)
		}
		if filtered[fam+"-opt"] != "EPERM" {
			t.Errorf("%s with the filter: option %s, want EPERM", fam, filtered[fam+"-opt"])
		}
		if filtered[fam+"-port"] == want {
			t.Errorf("%s with the filter: the bind still got the chosen port %s", fam, want)
		}
	}
}
