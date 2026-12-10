package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A-2664: on a first boot, a management port recorded by hardware address is used under whatever name
// the kernel gave it; one that no port has is still given the first config, with the admin user and no
// management zone, and an alarm; and a box that has committed a config keeps the old behaviour. The
// fakes record what fw-platform was asked for, and the expectations are written here: the port the
// first config names is the one the kernel has, found through net-apply as it runs on a box.

const portMAC = "52:54:00:aa:bb:01"

// mgmtBox is a box whose only network device is dev, with the hardware address wantMAC. The net.conf
// records the port as mac:portMAC.
func mgmtBox(t *testing.T, dev, mac string) *netApplyBox {
	t.Helper()
	b := newNetApplyBox(t, dev)
	for _, d := range []string{"cfg/auth", "cfg/commits"} {
		if err := os.MkdirAll(filepath.Join(b.dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(b.dir, "sys", dev, "device"), 0o755); err != nil {
		t.Fatal(err)
	}
	b.write("sys/"+dev+"/address", mac+"\n")
	b.write("cfg/bootstrap/net.conf", "MGMT_PORT=mac:"+portMAC+"\nMGMT_IPV4=192.0.2.10/24\nMGMT_GATEWAY4=192.0.2.1\nMGMT_IPV6=2001:db8::10/64\nMGMT_GATEWAY6=2001:db8::1\n")
	b.write("cfg/auth/admin-password", "hash\n")
	// fw-platform first-config <port> ...: says which port it was asked for, and has a user row.
	b.write("bin/fw-platform", "#!/bin/sh\necho \"$2\" >"+b.slash("firstconfig.port")+"\necho '\"/system/user\"'\n")
	_ = os.Chmod(filepath.Join(b.dir, "bin", "fw-platform"), 0o755)
	return b
}

func (b *netApplyBox) boot() {
	b.t.Helper()
	b.run("net-apply", 0, b.slash("cfg/bootstrap/net.conf"))
}

func TestFirstBootUsesThePortFoundByItsAddress(t *testing.T) {
	// The control: the port is called what it was.
	for _, dev := range []string{"eth1", "eth0"} {
		b := mgmtBox(t, dev, portMAC)
		b.boot()
		if rc := b.run("core-prepare", 0); rc != 0 {
			t.Fatalf("%s: core-prepare held the core back: %d", dev, rc)
		}
		if got := strings.TrimSpace(b.read("firstconfig.port")); got != dev {
			t.Errorf("first config for %q, want %q (the kernel's name for the address)", got, dev)
		}
		if got := strings.TrimSpace(b.read("cfg/bootstrap/management-name")); got != dev {
			t.Errorf("management-name %q, want %q", got, dev)
		}
		if _, err := os.Stat(filepath.Join(b.dir, "run/management-port-missing")); err == nil {
			t.Errorf("%s: an alarm for a port that was found", dev)
		}
	}
}

func TestFirstBootWithNoPortFoundStillMakesTheFirstConfig(t *testing.T) {
	// The device has another address: no port has the recorded one.
	b := mgmtBox(t, "eth0", "52:54:00:cc:dd:02")
	b.boot()
	if rc := b.run("core-prepare", 0); rc != 0 {
		t.Fatalf("core-prepare held the core back: %d\n%s", rc, b.read("alarms.log"))
	}
	if got := strings.TrimSpace(b.read("firstconfig.port")); got != "none" {
		t.Errorf("first config for %q, want none (no management zone)", got)
	}
	if _, err := os.Stat(filepath.Join(b.dir, "cfg/bootstrap/first-config.json")); err != nil {
		t.Errorf("no first config written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(b.dir, "cfg/bootstrap/management-name")); err == nil {
		t.Errorf("a management name recorded for no port")
	}
	if !strings.Contains(b.read("alarms.log"), "management port mac:"+portMAC+" was not found") ||
		!strings.Contains(b.read("alarms.log"), "log in as admin") {
		t.Errorf("no alarm that says how to set the port:\n%s", b.read("alarms.log"))
	}
	if b.read("run/management-port-missing") == "" {
		t.Errorf("no marker for the status")
	}
	// The network stays closed: nothing was started.
	if strings.Contains(b.read("calls.log"), "ip link set") || strings.Contains(b.read("calls.log"), "nft") {
		t.Errorf("something was started with no port:\n%s", b.read("calls.log"))
	}
}

func TestCommittedBoxWithNoPortFoundGetsNoFirstConfig(t *testing.T) {
	b := mgmtBox(t, "eth0", "52:54:00:cc:dd:02")
	if err := os.MkdirAll(filepath.Join(b.dir, "cfg/commits/1"), 0o755); err != nil {
		t.Fatal(err)
	}
	b.write("cfg/commits/1/commit.json", "{}")
	b.boot()
	if rc := b.run("core-prepare", 0); rc != 0 {
		t.Fatalf("exit %d", rc)
	}
	if _, err := os.Stat(filepath.Join(b.dir, "cfg/bootstrap/first-config.json")); err == nil {
		t.Errorf("a first config written over a committed config")
	}
	if b.read("run/management-port-missing") == "" {
		t.Errorf("no alarm for the missing port")
	}
}

func TestCommittedBoxWhosePortWasRenamedIsHeldBack(t *testing.T) {
	b := mgmtBox(t, "eth0", portMAC)
	b.write("cfg/bootstrap/management-name", "eth1\n")
	b.write("cfg/bootstrap/first-config.json", "{}")
	b.boot()
	if rc := b.run("core-prepare", 0); rc != 1 {
		t.Errorf("core-prepare exit %d, want 1: the core is held back", rc)
	}
	if !strings.Contains(b.read("alarms.log"), "the management port was eth1 when the config was written, and it's eth0 now") {
		t.Errorf("no alarm:\n%s", b.read("alarms.log"))
	}
	// The control: the name unchanged lets it start.
	b.write("cfg/bootstrap/management-name", "eth0\n")
	if rc := b.run("core-prepare", 0); rc != 0 {
		t.Errorf("control: held back with the name unchanged: %d", rc)
	}
}

func TestStatusSaysTheManagementPortIsMissing(t *testing.T) {
	b := mgmtBox(t, "eth0", "52:54:00:cc:dd:02")
	b.write("bin/pidof", "#!/bin/sh\nexit 0\n")
	_ = os.Chmod(filepath.Join(b.dir, "bin", "pidof"), 0o755)
	b.boot()
	b.run("core-prepare", 0)
	// core-state, as login runs it (not root here, so only the lines that need no kernel).
	out := b.scriptOut("core-state")
	if !strings.Contains(out, "management port mac:"+portMAC+" was not found") {
		t.Errorf("the status doesn't say so:\n%s", out)
	}
	// The control: with the port found, it says nothing about one.
	ok := mgmtBox(t, "eth1", portMAC)
	ok.write("bin/pidof", "#!/bin/sh\nexit 0\n")
	_ = os.Chmod(filepath.Join(ok.dir, "bin", "pidof"), 0o755)
	ok.boot()
	ok.run("core-prepare", 0)
	if out := ok.scriptOut("core-state"); strings.Contains(out, "management port") {
		t.Errorf("control: a missing-port line with the port found:\n%s", out)
	}
}

func (b *netApplyBox) scriptOut(name string) string {
	b.t.Helper()
	cmd := exec.Command(b.sh, b.script(name))
	cmd.Env = append(os.Environ(), "PATH="+b.slash("bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, _ := cmd.CombinedOutput()
	return string(out)
}
