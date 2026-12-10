//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ctSh runs a shell command inside a container and returns its output and exit status. The status is
// the shell's own, read from a marker, as crun exec's exit code is the command's and a refused
// operation is an exit code, not an error of the test.
func (l *ctLab) sh(id, script string) (string, int) {
	l.t.Helper()
	out, _ := l.exec(id, "/bin/sh", "-c", "("+script+") 2>&1; echo RC=$?")
	i := strings.LastIndex(out, "RC=")
	if i < 0 {
		l.t.Fatalf("no exit status from %q in %s: %q", script, id, out)
	}
	rc, err := strconv.Atoi(strings.TrimSpace(out[i+3:]))
	if err != nil {
		l.t.Fatalf("exit status of %q: %q", script, out[i:])
	}
	return strings.TrimSpace(out[:i]), rc
}

// ctProcField reads a field of /proc/<pid>/status on the host, which is the kernel's word on what a
// process holds.
func ctProcField(t testing.TB, pid, field string) string {
	t.Helper()
	b, err := os.ReadFile("/proc/" + pid + "/status")
	if err != nil {
		t.Fatalf("/proc/%s/status: %v", pid, err)
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(ln, ":"); ok && k == field {
			return strings.TrimSpace(v)
		}
	}
	t.Fatalf("no %s in /proc/%s/status", field, pid)
	return ""
}

// capHex is the CapEff or CapBnd a set of capability numbers gives.
func capHex(bits ...uint) string {
	var v uint64
	for _, b := range bits {
		v |= 1 << b
	}
	return fmt.Sprintf("%016x", v)
}

// rowRefusal tries a row in a candidate of its own and says what the box answered: the add's error, or
// the commit's refusal. A row that was accepted returns "accepted". The candidate is thrown away.
func (l *ctLab) rowRefusal(path string, row obj) string {
	l.t.Helper()
	x := l.b.Begin()
	defer x.Discard()
	code, data := l.b.do("POST", "/rest"+path, x.id, row)
	if code != 201 {
		return fmt.Sprintf("%d %s", code, data)
	}
	r := x.CommitRaw()
	if r.Status == "applied" || r.Status == "no-change" {
		return "accepted"
	}
	return r.Status + " " + r.raw
}

// TestContainerPermissions is T-CT-11: what a container may and may not do, each refusal with the
// operation that works beside it as its control, read from the container and from the kernel. With
// every capability dropped it cannot open a raw socket or change its own network, write its root, run
// from a noexec mount, write past a quota or a read-only mount, read or write what is masked or
// read-only, find a device, make one, mount, enter a user namespace or set the clock; it sees only its
// own processes and none of the host's files, and no socket or file of the control plane or the
// manager. The kernel's view of its init (capabilities, no_new_privs, seccomp, ids) is what config
// asked for and no more. A capability it is given works and reaches only its own namespaces, and a
// forced CAP_SYS_ADMIN still cannot mount (the syscall filter). The refusals that never start a
// container are the box's: a refused capability, an unconfined filter, host root with host ids, and
// a mount of the host.
func TestContainerPermissions(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{
		"t1": l.toolRow("t1", nil),
		"p1": l.toolRow("p1", obj{"capabilities": []string{}, "address": "192.0.2.20", "address6": "2001:db8:1::20"}),
		"p2": l.toolRow("p2", obj{"capabilities": []string{"CAP_NET_ADMIN"}, "address": "192.0.2.21", "address6": "2001:db8:1::21"}),
		"p3": l.toolRow("p3", obj{"capabilities": []string{"CAP_SYS_ADMIN"}, "force-capability": true, "address": "192.0.2.22", "address6": "2001:db8:1::22"}),
	}, func(x *Tx) {
		x.Add("/firewall/policy", obj{"from": "APPS", "to": "WAN", "default-action": "accept"})
	})
	p1, p2, p3, t1 := ids["p1"], ids["p2"], ids["p3"], ids["t1"]

	// Storage for p1: a dataset with a 1 MiB quota, and one read-only. Mounts restart the container.
	pidBefore := fmt.Sprint(l.cstatus(p1)["pid"])
	x := l.b.Begin()
	mrw := x.Add("/container/mount", obj{"container": p1, "name": "data", "destination": "/data", "type": "dataset", "quota": "1M"})
	x.Add("/container/mount", obj{"container": p1, "name": "ro", "destination": "/ro", "type": "dataset", "read-only": true})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("mounts: %s\n%s", r.Status, r.raw)
	}
	eventually(t, 120*time.Second, "p1 runs again with its mounts", func() bool {
		st := l.cstatus(p1)
		return st["state"] == "running" && fmt.Sprint(st["pid"]) != pidBefore
	})

	// The kernel's view of each init, against what config asked, worked out here.
	for _, c := range []struct {
		name, id, caps string
	}{{"t1", t1, capHex(13)}, {"p1", p1, capHex()}, {"p2", p2, capHex(12)}, {"p3", p3, capHex(21)}} {
		pid := fmt.Sprint(l.cstatus(c.id)["pid"])
		for _, f := range []string{"CapEff", "CapPrm", "CapBnd"} {
			if got := ctProcField(t, pid, f); got != c.caps {
				t.Errorf("%s: %s is %s, config asks for %s", c.name, f, got, c.caps)
			}
		}
		if got := ctProcField(t, pid, "CapAmb"); got != capHex() && c.name != "t1" {
			t.Logf("%s: CapAmb %s", c.name, got)
		}
		if got := ctProcField(t, pid, "NoNewPrivs"); got != "1" {
			t.Errorf("%s: NoNewPrivs is %s", c.name, got)
		}
		if got := ctProcField(t, pid, "Seccomp"); got != "2" {
			t.Errorf("%s: Seccomp is %s, not a filter", c.name, got)
		}
		um, _ := os.ReadFile("/proc/" + pid + "/uid_map")
		f := strings.Fields(string(um))
		if len(f) != 3 || f[0] != "0" || f[2] != "65536" {
			t.Errorf("%s: uid_map %q", c.name, um)
		} else if base, _ := strconv.Atoi(f[1]); base < 1000000 {
			t.Errorf("%s: uid 0 in the container is %d on the host", c.name, base)
		}
		if mm := l.cstatus(c.id)["privilege-mismatch"]; mm != nil && fmt.Sprint(mm) != "" && fmt.Sprint(mm) != "[]" && fmt.Sprint(mm) != "map[]" {
			t.Errorf("%s: status says its privileges differ from config: %v", c.name, mm)
		}
	}
	// Control for the above: the kernel reads t1's init as holding CAP_NET_RAW, and p1's as nothing, so the
	// comparison can tell them apart (checked above by the values being different).
	if capHex(13) == capHex() {
		t.Fatal("test bug")
	}

	type check struct {
		what   string
		id     string
		script string
		allow  bool // the command is expected to succeed
	}
	checks := []check{
		// The root is read-only, /tmp is not and is noexec.
		{"write the read-only root", p1, `echo x > /etc/flintwall-test`, false},
		{"write /tmp", p1, `echo x > /tmp/f && cat /tmp/f`, true},
		{"run a binary copied to /tmp (noexec)", p1, `cp /bin/busybox /tmp/bb && /tmp/bb true`, false},
		{"run the image's own binary", p1, `/bin/busybox true`, true},
		// Mounts: the quota, read-only, noexec.
		// Random data: the pool compresses zeros to nothing, and a quota counts what is stored.
		{"write 512 KiB to the 1 MiB dataset", p1, `dd if=/dev/urandom of=/data/f bs=1k count=512 conv=fsync`, true},
		{"write 4 MiB to the 1 MiB dataset", p1, `dd if=/dev/urandom of=/data/big bs=1k count=4096 conv=fsync`, false},
		{"write to the read-only dataset", p1, `echo x > /ro/f`, false},
		{"list the read-only dataset", p1, `ls /ro`, true},
		{"run a binary copied to the dataset (noexec)", p1, `cp /bin/busybox /data/bb && /data/bb true`, false},
		// What the mounts are, read from the container's own mount table: the options the runtime gave
		// them, apart from what the dataset's own properties would stop anyway or an unprivileged id
		// can't do.
		{"/tmp is mounted noexec, nosuid and nodev", p1, `grep ' /tmp ' /proc/mounts | grep noexec | grep nosuid | grep -q nodev`, true},
		{"/data is mounted noexec", p1, `grep ' /data ' /proc/mounts | grep -q noexec`, true},
		{"/ro is mounted read-only", p1, `grep ' /ro ' /proc/mounts | grep -qE ' ro[ ,]|,ro[ ,]'`, true},
		{"/sys is mounted read-only", p1, `grep ' /sys ' /proc/mounts | grep -qE ' ro[ ,]|,ro[ ,]'`, true},
		// (This kernel has no /proc/kcore; keys and latency_stats are there, readable by anyone, so
		// masking them is what keeps their content out.)
		{"/proc/keys is a mount of its own (masked)", p1, `grep -q ' /proc/keys ' /proc/mounts`, true},
		{"/proc/latency_stats is a mount of its own (masked)", p1, `grep -q ' /proc/latency_stats ' /proc/mounts`, true},
		{"/proc/sys is mounted read-only", p1, `grep ' /proc/sys ' /proc/mounts | grep -qE ' ro[ ,]|,ro[ ,]'`, true},
		// Masked and read-only kernel files.
		{"read /proc/kcore", p1, `test "$(head -c 16 /proc/kcore 2>/dev/null | wc -c)" -ne 0`, false},
		{"read /proc/keys", p1, `test "$(wc -c < /proc/keys)" -ne 0`, false},
		{"read /proc/version", p1, `test "$(wc -c < /proc/version)" -gt 0`, true},
		{"write /proc/sys", p1, `echo 1 > /proc/sys/net/ipv4/ip_forward`, false},
		{"read /proc/sys", p1, `cat /proc/sys/net/ipv4/ip_forward`, true},
		{"write /sys", p1, `echo 1400 > /sys/class/net/eth0/mtu`, false},
		{"read /sys", p1, `cat /sys/class/net/eth0/mtu`, true},
		{"read /sys/firmware", p1, `test "$(ls /sys/firmware 2>/dev/null | wc -l)" -ne 0`, false},
		// Devices.
		{"find a device the default set lacks", p1, `for d in mem kmsg port sda vda net/tun fuse kvm; do test -e /dev/$d && exit 0; done; exit 1`, false},
		{"use the default devices", p1, `test -w /dev/null && test "$(head -c 4 /dev/urandom | wc -c)" -eq 4`, true},
		{"make a block device", p1, `mknod /tmp/sda b 8 0`, false},
		{"make a fifo", p1, `mkfifo /tmp/ff`, true},
		// Mounting, namespaces and the clock.
		{"mount a tmpfs", p1, `mount -t tmpfs none /mnt`, false},
		{"read the mounts", p1, `grep -q ' /tmp ' /proc/mounts`, true},
		{"enter a user namespace", p1, `unshare -U true`, false},
		{"find unshare", p1, `command -v unshare`, true},
		// busybox date exits 0 when the call fails, so the clock itself is read.
		{"set the clock", p1, `date -s 2001-01-01 >/dev/null 2>&1; test "$(date +%Y)" -eq 2001`, false},
		{"read the clock", p1, `test "$(date +%Y)" -ge 2026`, true},
		// Network capabilities: raw sockets and addresses.
		{"open a raw socket without CAP_NET_RAW", p1, `ping -c 1 -W 1 ` + ctWAN4, false},
		{"open a raw socket with CAP_NET_RAW", t1, `ping -c 1 -W 1 ` + ctWAN4, true},
		{"add an address without CAP_NET_ADMIN", p1, `ip addr add 192.0.2.77/32 dev eth0`, false},
		{"add an address with CAP_NET_ADMIN", p2, `ip addr add 192.0.2.77/32 dev eth0`, true},
		// The host: its processes, files and sockets.
		{"see the host's processes", p1, `test -e /proc/` + fmt.Sprint(os.Getpid()), false},
		{"see its own init", p1, `test -e /proc/1`, true},
		{"see the control plane's directory", p1, `test -e /run/flintwall -o -e /var/lib/flintwall -o -e /etc/flintwall`, false},
		{"see the manager's or the API's socket", p1, `find / -xdev -type s 2>/dev/null | grep -q .`, false},
		{"read the host's accounts", p1, `grep -q flintwall-ctr /etc/passwd`, false},
		{"read the image's own file", p1, `test -d /bin && test -s /etc/passwd`, true},
		// A forced CAP_SYS_ADMIN is a capability over the container's own namespaces: it mounts in its
		// own mount namespace, which the host does not see, and the filter still refuses a user namespace.
		{"mount a tmpfs with a forced CAP_SYS_ADMIN", p3, `mount -t tmpfs none /mnt && grep -q ' /mnt tmpfs' /proc/mounts`, true},
		{"enter a user namespace with a forced CAP_SYS_ADMIN", p3, `unshare -U true`, false},
		{"set the clock with a forced CAP_SYS_ADMIN", p3, `date -s 2001-01-01 >/dev/null 2>&1; test "$(date +%Y)" -eq 2001`, false},
	}
	for _, c := range checks {
		out, rc := l.sh(c.id, c.script)
		switch {
		case c.allow && rc != 0:
			t.Errorf("%s: it should work and exited %d: %s", c.what, rc, out)
		case !c.allow && rc == 0:
			t.Errorf("%s: it should be refused and worked: %s", c.what, out)
		default:
			t.Logf("%s: exit %d %s", c.what, rc, firstLine(out))
		}
	}
	// A refusal must be the kernel's, not a ping that was dropped on the way: the raw socket refusal says
	// permission, and the control's replies came back.
	if out, _ := l.sh(p1, `ping -c 1 -W 1 `+ctWAN4); strings.Contains(out, "transmitted") || !strings.Contains(strings.ToLower(out), "perm") {
		t.Errorf("p1's ping was not refused for its permission: %q", out)
	}
	if out, _ := l.sh(t1, `ping -c 1 -W 1 `+ctWAN4); !strings.Contains(out, "1 packets received") {
		t.Errorf("control: t1's ping got no reply: %q", out)
	}

	// What the one granted capability did stays in its namespace: p2's new address is on its eth0 and on
	// nothing of the box's.
	if a, _ := l.sh(p2, `ip -o addr show dev eth0`); !strings.Contains(a, "192.0.2.77") {
		t.Errorf("control: p2's added address isn't on its eth0: %s", a)
	}
	for _, dev := range []string{"ctnet-apps", fmt.Sprint(l.cstatus(p2)["veth-interface"])} {
		if strings.Contains(strings.Join(l.b.NS.Addrs(dev), " "), "192.0.2.77") {
			t.Errorf("p2's address appeared on the box's %s", dev)
		}
	}
	// The host side of the same quota and the read-only dataset, from zfs itself.
	zout, err := exec.Command("zfs", "get", "-H", "-r", "-p", "-o", "name,value", "refquota,setuid,devices", ctPool+"/ct/"+p1).Output()
	if err != nil {
		t.Fatalf("zfs get: %v", err)
	}
	var quotas []string
	for _, ln := range strings.Split(strings.TrimSpace(string(zout)), "\n") {
		f := strings.Fields(ln)
		if len(f) != 2 {
			continue
		}
		if f[1] == "1048576" {
			quotas = append(quotas, f[0])
		}
		// The parents (ct/<id>, vol) are never mounted: only the root clone and the mounts' own datasets count.
		if f[1] == "on" && (strings.HasSuffix(f[0], "/root") || strings.Contains(f[0], "/vol/")) {
			t.Errorf("setuid or devices are on for %s", f[0])
		}
	}
	if len(quotas) != 1 || !strings.Contains(quotas[0], "/vol/") {
		t.Errorf("the 1 MiB refquota is on %v, not on the one mount dataset", quotas)
	}
	_ = mrw
	// A tmpfs made by p3 inside its mount namespace is not in the host's.
	if mi, _ := os.ReadFile("/proc/self/mountinfo"); strings.Contains(string(mi), " /mnt ") && strings.Contains(string(mi), "tmpfs") && strings.Contains(string(mi), " - tmpfs none ") {
		t.Errorf("p3's tmpfs is visible in the host's mounts")
	}
	// The manager's socket exists on the host (the thing p1 could not see).
	if _, err := os.Stat(ctRunDir + "/manager.sock"); err != nil {
		t.Errorf("control: the manager's socket isn't where the container was told nothing of: %v", err)
	}

	// Refusals at the box, none of which start a container.
	base := func(extra obj) obj {
		r := l.toolRow("x", obj{"address": "192.0.2.30", "address6": "2001:db8:1::30", "name": "refused"})
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	for _, c := range []struct {
		what, code string
		row        obj
	}{
		{"a refused capability without force-capability", "E-CT-14", base(obj{"capabilities": []string{"CAP_SYS_ADMIN"}})},
		{"seccomp unconfined without force-unconfined", "E-CT-15", base(obj{"seccomp": "unconfined"})},
		{"host root with host ids", "E-CT-13", base(obj{"userns": "none", "user": "0"})},
		{"the host's network", "network", base(obj{"network": "host"})},
	} {
		got := l.rowRefusal("/container", c.row)
		if got == "accepted" || !strings.Contains(got, c.code) {
			t.Errorf("%s: wanted %s, the box said %.300s", c.what, c.code, got)
		}
	}
	if got := l.rowRefusal("/container/mount", obj{"container": p1, "name": "host", "destination": "/host", "type": "bind"}); got == "accepted" {
		t.Errorf("a mount of type bind (the host's files) was accepted")
	}
	// The control for the refusals: the same rows, as p3 holds, with the force given, are accepted (p3 ran).
	if st := l.cstatus(p3)["state"]; st != "running" {
		t.Errorf("control: p3, the row with the force given, is %v", st)
	}
	t.Logf("pids: t1 %v p1 %v p2 %v p3 %v", l.cstatus(t1)["pid"], l.cstatus(p1)["pid"], l.cstatus(p2)["pid"], l.cstatus(p3)["pid"])
}
