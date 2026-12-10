package oci

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/container/spec"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func full() spec.Container {
	return spec.Container{
		ID: "01J000000000000000000000CT", Name: "web", Image: "registry.example.org/apps/web:1@sha256:" + strings.Repeat("ab", 32),
		Hostname: "web", Command: []string{"/app/server"}, Args: []string{"--listen", ":8080"}, Workdir: "/app",
		RestartPolicy: "on-failure", RestartMax: 5, Backoff: time.Second, BackoffMax: time.Minute, StopSignal: "SIGTERM", StopTimeout: 10 * time.Second,
		User: "1000:1000", Groups: []uint32{27}, Userns: true, IDBase: 1065536, Caps: []string{"CAP_NET_BIND_SERVICE"},
		NoNewPrivs: true, Seccomp: "default", ReadOnlyRoot: true, TmpfsTmp: 16 << 20, RootQuota: 1 << 30,
		CPUMicro: 1500000, CPUWeight: 200, CPUSet: "2-3", MemoryMax: 256 << 20, MemoryHigh: 200 << 20, MemoryLow: 64 << 20,
		OOMGroup: true, OOMScoreAdj: 500, PidsMax: 256, NoFile: 1024, NoFileHard: 4096, IOWeight: 50,
		Sysctl: map[string]string{"net.core.somaxconn": "1024"},
		Net: &spec.Net{Network: "apps", Bridge: "ctnet-apps", Isolate: true, HostEnd: "ct1", MAC: "02:00:00:00:00:01",
			Address: netip.MustParseAddr("192.0.2.10"), Prefix4: 24, Gateway4: netip.MustParseAddr("192.0.2.1"),
			Address6: netip.MustParseAddr("2001:db8:1::10"), Zone: "APPS"},
		Mounts: []spec.Mount{
			{ID: "01J00000000000000000000M01", Name: "data", Destination: "/data", Type: "dataset", Quota: 1 << 30, NoExec: true, Mode: "0755"},
			{ID: "01J00000000000000000000M02", Name: "cache", Destination: "/cache", Type: "tmpfs", TmpfsSize: 16 << 20, NoExec: true, Mode: "0700"},
		},
		Env: []spec.Env{{Name: "MODE", Value: "prod"}, {Name: "DB_PASSWORD", Secret: "secret:01J00000000000000000000001", Delivery: "file"},
			{Name: "API_TOKEN", Secret: "secret:01J00000000000000000000002", Delivery: "env"}},
	}
}

func paths() Paths {
	return Paths{Rootfs: "/var/lib/fw-ct/ct/root", NetNS: "/run/flintwall/ctr/netns/01J000000000000000000000CT",
		UserNS:     "/run/flintwall/userns/fw-01J000000000000000000000CT",
		ResolvConf: "/run/flintwall/ctr/01J000000000000000000000CT/resolv.conf", Hosts: "/run/flintwall/ctr/01J000000000000000000000CT/hosts",
		Hostname: "/run/flintwall/ctr/01J000000000000000000000CT/hostname", Secrets: "/run/flintwall/ctr/01J000000000000000000000CT/secrets",
		Mounts: map[string]string{"01J00000000000000000000M01": "/var/lib/fw-ct/ct/vol/m01"}, IOFile: "io.weight"}
}

var img = ImageConfig{User: "nobody", Env: []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}, Entrypoint: []string{"/entry"}, Cmd: []string{"serve"}, WorkingDir: "/srv"}

func secrets(ref string) ([]byte, error) {
	if ref == "secret:01J00000000000000000000002" {
		return []byte("token-value"), nil
	}
	return nil, errors.New("unknown")
}

type users map[string][2]uint32

func (u users) User(n string) (uint32, uint32, bool) { v, ok := u[n]; return v[0], v[1], ok }
func (u users) Group(n string) (uint32, bool)        { v, ok := u[n]; return v[1], ok }

func gen(t *testing.T, s spec.Container) *Config {
	t.Helper()
	c, err := Generate(s, img, paths(), users{"nobody": {65534, 65534}}, secrets)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func golden(t *testing.T, name string, c *Config) {
	t.Helper()
	b, err := c.JSON()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join("testdata", name)
	if *update {
		os.MkdirAll("testdata", 0o755)
		os.WriteFile(file, b, 0o644)
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("%v (run with -update to write it)", err)
	}
	if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), b) {
		t.Errorf("%s differs from what's generated: run with -update and read the diff", name)
	}
}

func TestGoldenFull(t *testing.T) { golden(t, "full.json", gen(t, full())) }

func TestGoldenMinimal(t *testing.T) {
	s := spec.Container{ID: "01J00000000000000000000CT2", Name: "tiny", Hostname: "tiny", Userns: true, IDBase: 1131072,
		NoNewPrivs: true, Seccomp: "default", ReadOnlyRoot: true, CPUMicro: 1000000, CPUWeight: 100, MemoryMax: 256 << 20,
		OOMGroup: true, OOMScoreAdj: 500, PidsMax: 256, NoFile: 1024, NoFileHard: 4096}
	c, err := Generate(s, ImageConfig{Cmd: []string{"/bin/sleep", "infinity"}}, Paths{Rootfs: "/r"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "minimal.json", c)
}

func TestDeterministic(t *testing.T) {
	a, _ := gen(t, full()).JSON()
	for i := 0; i < 20; i++ {
		b, _ := gen(t, full()).JSON()
		if !bytes.Equal(a, b) {
			t.Fatal("two runs differ")
		}
	}
}

// Each setting reaches its field, and changes with its value.
func TestEachSettingReachesItsField(t *testing.T) {
	type check struct {
		name   string
		change func(*spec.Container)
		see    func(*Config) any
	}
	for _, c := range []check{
		{"command", func(s *spec.Container) { s.Command = []string{"/other"} }, func(c *Config) any { return c.Process.Args[0] }},
		{"args", func(s *spec.Container) { s.Args = []string{"x"} }, func(c *Config) any { return strings.Join(c.Process.Args, " ") }},
		{"workdir", func(s *spec.Container) { s.Workdir = "/w" }, func(c *Config) any { return c.Process.Cwd }},
		{"hostname", func(s *spec.Container) { s.Hostname = "h2" }, func(c *Config) any { return c.Hostname }},
		{"user", func(s *spec.Container) { s.User = "2000:3000" }, func(c *Config) any { return c.Process.User }},
		{"additional-groups", func(s *spec.Container) { s.Groups = []uint32{44} }, func(c *Config) any { return c.Process.User.AdditionalGIDs }},
		{"userns", func(s *spec.Container) { s.Userns = false; s.User = "1000:1000" }, func(c *Config) any { return len(c.Linux.Namespaces) }},
		{"id range", func(s *spec.Container) { s.IDBase = 1131072 }, func(c *Config) any { return c.Linux.UIDMappings[0].HostID }},
		{"capabilities", func(s *spec.Container) { s.Caps = []string{"CAP_NET_RAW"} }, func(c *Config) any { return c.Process.Capabilities.Ambient }},
		{"no-new-privileges", func(s *spec.Container) { s.NoNewPrivs = false }, func(c *Config) any { return c.Process.NoNewPrivileges }},
		{"seccomp", func(s *spec.Container) { s.Seccomp = "unconfined" }, func(c *Config) any { return c.Linux.Seccomp == nil }},
		{"read-only-root", func(s *spec.Container) { s.ReadOnlyRoot = false }, func(c *Config) any { return c.Root.Readonly }},
		{"tmpfs-tmp", func(s *spec.Container) { s.TmpfsTmp = 1 << 20 }, func(c *Config) any { return mountOpts(c, "/tmp") }},
		{"cpu-max", func(s *spec.Container) { s.CPUMicro = 500000 }, func(c *Config) any { return c.Linux.Resources.CPU.Quota }},
		{"cpu-weight", func(s *spec.Container) { s.CPUWeight = 7 }, func(c *Config) any { return c.Linux.Resources.Unified["cpu.weight"] }},
		{"cpu-set", func(s *spec.Container) { s.CPUSet = "1" }, func(c *Config) any { return c.Linux.Resources.CPU.Cpus }},
		{"memory-max", func(s *spec.Container) { s.MemoryMax = 512 << 20 }, func(c *Config) any { return c.Linux.Resources.Memory.Limit }},
		{"memory-high", func(s *spec.Container) { s.MemoryHigh = 100 << 20 }, func(c *Config) any { return c.Linux.Resources.Unified["memory.high"] }},
		{"memory-low", func(s *spec.Container) { s.MemoryLow = 1 << 20 }, func(c *Config) any { return c.Linux.Resources.Memory.Reservation }},
		{"memory-swap-max", func(s *spec.Container) { s.SwapMax = 1 << 20 }, func(c *Config) any { return c.Linux.Resources.Memory.Swap }},
		{"oom-group", func(s *spec.Container) { s.OOMGroup = false }, func(c *Config) any { return c.Linux.Resources.Unified["memory.oom.group"] }},
		{"oom-score-adj", func(s *spec.Container) { s.OOMScoreAdj = -5 }, func(c *Config) any { return c.Process.OOMScoreAdj }},
		{"pids-max", func(s *spec.Container) { s.PidsMax = 9 }, func(c *Config) any { return c.Linux.Resources.Pids.Limit }},
		{"nofile", func(s *spec.Container) { s.NoFile = 99 }, func(c *Config) any { return c.Process.Rlimits[0].Soft }},
		{"nofile-hard", func(s *spec.Container) { s.NoFileHard = 9999 }, func(c *Config) any { return c.Process.Rlimits[0].Hard }},
		{"io-weight", func(s *spec.Container) { s.IOWeight = 3 }, func(c *Config) any { return c.Linux.Resources.Unified["io.weight"] }},
		{"sysctl", func(s *spec.Container) { s.Sysctl = map[string]string{"net.core.somaxconn": "9"} }, func(c *Config) any { return c.Linux.Sysctl["net.core.somaxconn"] }},
		{"mount read-only", func(s *spec.Container) { s.Mounts[0].ReadOnly = true }, func(c *Config) any { return mountOpts(c, "/data") }},
		{"mount noexec", func(s *spec.Container) { s.Mounts[0].NoExec = false }, func(c *Config) any { return mountOpts(c, "/data") }},
		{"tmpfs mount size", func(s *spec.Container) { s.Mounts[1].TmpfsSize = 1 << 20 }, func(c *Config) any { return mountOpts(c, "/cache") }},
		{"tmpfs mount mode", func(s *spec.Container) { s.Mounts[1].Mode = "0750" }, func(c *Config) any { return mountOpts(c, "/cache") }},
		{"env value", func(s *spec.Container) { s.Env[0].Value = "dev" }, func(c *Config) any { return c.Process.Env }},
		{"env delivery", func(s *spec.Container) {
			s.Env[1].Delivery = "env"
			s.Env[1].Secret = "secret:01J00000000000000000000002"
		}, func(c *Config) any { return c.Process.Env }},
	} {
		before := gen(t, full())
		s := full()
		c.change(&s)
		after := gen(t, s)
		b1, _ := json.Marshal(c.see(before))
		b2, _ := json.Marshal(c.see(after))
		if bytes.Equal(b1, b2) {
			t.Errorf("%s: changing it changed nothing in its field (%s)", c.name, b1)
		}
	}
}

func mountOpts(c *Config, dst string) string {
	for _, m := range c.Mounts {
		if m.Destination == dst {
			return m.Type + " " + strings.Join(m.Options, ",")
		}
	}
	return "none"
}

// What must never be in any config, for every variation the tests make.
func TestNothingForbiddenIsEverWritten(t *testing.T) {
	variants := []spec.Container{full()}
	s := full()
	s.Userns, s.User, s.AllowRoot = false, "0", true
	variants = append(variants, s)
	s = full()
	s.Caps = []string{"CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_SYS_PTRACE"}
	variants = append(variants, s)
	s = full()
	s.Net = nil
	variants = append(variants, s)
	for i, v := range variants {
		p := paths()
		if v.Net == nil {
			p.NetNS = ""
		}
		c, err := Generate(v, img, p, users{"nobody": {65534, 65534}}, secrets)
		if err != nil {
			t.Fatalf("variant %d: %v", i, err)
		}
		b, _ := c.JSON()
		var raw map[string]any
		json.Unmarshal(b, &raw)
		if _, ok := raw["hooks"]; ok {
			t.Errorf("variant %d has hooks", i)
		}
		linux := raw["linux"].(map[string]any)
		for _, k := range []string{"netDevices", "devices", "intelRdt", "personality", "timeOffsets", "memoryPolicy", "mountLabel", "rootfsPropagation"} {
			if _, ok := linux[k]; ok {
				t.Errorf("variant %d has linux.%s", i, k)
			}
		}
		if c.Linux.Seccomp == nil {
			t.Errorf("variant %d has no seccomp section", i)
		}
		for _, ns := range c.Linux.Namespaces {
			// Only the manager's own: the network namespace, and the user namespace that owns it.
			if ns.Path != "" && !(ns.Type == "network" && ns.Path == p.NetNS) && !(ns.Type == "user" && ns.Path == p.UserNS) {
				t.Errorf("variant %d joins %s at %s", i, ns.Type, ns.Path)
			}
		}
		if len(c.Linux.Namespaces) < 6 {
			t.Errorf("variant %d has %d namespaces", i, len(c.Linux.Namespaces))
		}
		// Only the default devices, with everything else denied first.
		r := c.Linux.Resources.Devices
		if len(r) == 0 || r[0].Allow || r[0].Type != "" {
			t.Errorf("variant %d doesn't deny devices first", i)
		}
		for _, d := range r[1:] {
			if d.Major == nil || !slices.Contains([]int64{1, 5, 136}, *d.Major) {
				t.Errorf("variant %d allows device %+v", i, d)
			}
		}
		allowedSrc := []string{p.ResolvConf, p.Hosts, p.Hostname, p.Secrets, p.Mounts["01J00000000000000000000M01"]}
		for _, m := range c.Mounts {
			if m.Type == "bind" && !slices.Contains(allowedSrc, m.Source) {
				t.Errorf("variant %d binds %s from outside", i, m.Source)
			}
			if m.Type == "bind" && !(slices.Contains(m.Options, "nosuid") && slices.Contains(m.Options, "nodev")) {
				t.Errorf("variant %d binds %s without nosuid,nodev", i, m.Destination)
			}
		}
		for _, mp := range []string{"/proc/kcore", "/proc/keys", "/sys/firmware"} {
			if !slices.Contains(c.Linux.MaskedPaths, mp) {
				t.Errorf("variant %d doesn't mask %s", i, mp)
			}
		}
		if !slices.Contains(c.Linux.ReadonlyPaths, "/proc/sys") || mountOpts(c, "/sys") != "sysfs nosuid,noexec,nodev,ro" {
			t.Errorf("variant %d leaves /proc/sys or /sys writable", i)
		}
	}
}

func TestSecretsAreNeverInTheConfigForFiles(t *testing.T) {
	b, _ := gen(t, full()).JSON()
	if bytes.Contains(b, []byte("secret:01J00000000000000000000001")) {
		t.Error("a file secret's reference is in config.json")
	}
	if !bytes.Contains(b, []byte(`"DB_PASSWORD_FILE=/run/secrets/DB_PASSWORD"`)) {
		t.Error("no _FILE variable for a file secret")
	}
	if !bytes.Contains(b, []byte(`"API_TOKEN=token-value"`)) {
		t.Error("the env secret isn't in the environment, which is its control")
	}
	if mountOpts(gen(t, full()), SecretsDir) != "bind bind,ro,nosuid,nodev,noexec" {
		t.Error("secrets aren't bound read-only")
	}
}

func TestRootNeedsItsOwnIDsOrAllowRoot(t *testing.T) {
	s := full()
	s.Userns, s.User = false, "0"
	if _, err := Generate(s, img, paths(), nil, secrets); err == nil || !strings.Contains(err.Error(), "E-CT-13") {
		t.Errorf("root with the host's ids: %v", err)
	}
	s.User = ""
	if _, err := Generate(s, ImageConfig{Cmd: []string{"/x"}}, paths(), nil, secrets); err == nil {
		t.Error("an image with no User ran as the host's root")
	}
	s.AllowRoot = true
	if _, err := Generate(s, ImageConfig{Cmd: []string{"/x"}}, paths(), nil, secrets); err != nil {
		t.Errorf("allow-root: %v", err)
	}
	s = full()
	s.User = "0"
	if _, err := Generate(s, img, paths(), nil, secrets); err != nil {
		t.Errorf("root in its own ids: %v", err)
	}
	s.User = "70000"
	if _, err := Generate(s, img, paths(), nil, secrets); err == nil {
		t.Error("a uid past the container's range was taken")
	}
}

func TestImageUserByName(t *testing.T) {
	s := full()
	s.User = ""
	c := gen(t, s)
	if c.Process.User.UID != 65534 || c.Process.User.GID != 65534 {
		t.Errorf("nobody is %+v", c.Process.User)
	}
	if _, err := Generate(s, ImageConfig{User: "ghost", Cmd: []string{"/x"}}, paths(), users{}, secrets); err == nil {
		t.Error("a user not in the image was taken")
	}
}

func TestCommandAndImageDefaults(t *testing.T) {
	s := full()
	s.Command, s.Args, s.Workdir = nil, nil, ""
	c := gen(t, s)
	if strings.Join(c.Process.Args, " ") != "/entry serve" || c.Process.Cwd != "/srv" {
		t.Errorf("the image's entrypoint and cmd: %v in %s", c.Process.Args, c.Process.Cwd)
	}
	s.Args = []string{"other"}
	if c := gen(t, s); strings.Join(c.Process.Args, " ") != "/entry other" {
		t.Errorf("args replace cmd: %v", c.Process.Args)
	}
	s.Command, s.Args = []string{"/c"}, nil
	if c := gen(t, s); strings.Join(c.Process.Args, " ") != "/c" {
		t.Errorf("a command drops the image's cmd: %v", c.Process.Args)
	}
	if _, err := Generate(s, img, Paths{}, nil, nil); err == nil {
		t.Error("no rootfs was taken")
	}
}

func TestSeccompProfile(t *testing.T) {
	p := Profile(nil)
	if p.DefaultAction != "SCMP_ACT_ERRNO" || p.DefaultErrnoRet != 38 {
		t.Errorf("default %s %d", p.DefaultAction, p.DefaultErrnoRet)
	}
	allowedNames := map[string]bool{}
	for _, r := range p.Syscalls {
		if r.Action == "SCMP_ACT_ALLOW" && len(r.Args) == 0 {
			for _, n := range r.Names {
				allowedNames[n] = true
			}
		}
	}
	for _, n := range Refused {
		if allowedNames[n] {
			t.Errorf("%s is allowed", n)
		}
	}
	for _, n := range []string{"ptrace", "mount", "setns", "chroot", "clone", "clone3", "unshare"} {
		if allowedNames[n] {
			t.Errorf("%s is allowed with no capability or condition", n)
		}
	}
	for _, n := range []string{"read", "write", "execve", "openat", "socket", "futex", "epoll_wait"} {
		if !allowedNames[n] {
			t.Errorf("%s isn't allowed", n)
		}
	}
	// CLONE_NEWUSER is refused through clone and unshare, with every capability.
	for _, r := range Profile([]string{"CAP_SYS_ADMIN"}).Syscalls {
		if slices.Contains(r.Names, "clone") || slices.Contains(r.Names, "unshare") {
			if len(r.Args) != 1 || r.Args[0].Op != "SCMP_CMP_MASKED_EQ" || r.Args[0].Value != 0x10000000 || r.Args[0].ValueTwo != 0 {
				t.Errorf("%v isn't held to no CLONE_NEWUSER: %+v", r.Names, r.Args)
			}
		}
	}
	withAdmin := map[string]bool{}
	for _, r := range Profile([]string{"CAP_SYS_ADMIN"}).Syscalls {
		for _, n := range r.Names {
			withAdmin[n] = r.Action == "SCMP_ACT_ALLOW" && len(r.Args) == 0
		}
	}
	if !withAdmin["mount"] || withAdmin["bpf"] || withAdmin["kexec_load"] {
		t.Error("CAP_SYS_ADMIN's calls aren't right")
	}
	if !strings.HasPrefix(DefaultHash(), "sha256:") || DefaultHash() == ProfileHash(Profile([]string{"CAP_SYS_CHROOT"})) {
		t.Error("the profile's hash doesn't follow its content")
	}
}

// personality is allowed only for the values ordinary programs use. The expected set comes
// from the kernel's personality.h (PER_LINUX, PER_LINUX32, UNAME26, both, and 0xffffffff to ask),
// not from the profile. READ_IMPLIES_EXEC (0x0400000) and ADDR_NO_RANDOMIZE (0x0040000) are the
// controls: they weaken NX and ASLR, and no rule may let them through. mknod stays allowed, as
// mkfifo is mknod and it needs no capability for a fifo, a socket or a plain file; a device node needs
// CAP_MKNOD, which no container is given.
func TestSeccompPersonalityIsFiltered(t *testing.T) {
	want := map[uint64]bool{0: true, 0x8: true, 0x20000: true, 0x20008: true, 0xffffffff: true}
	got := map[uint64]bool{}
	for _, caps := range [][]string{nil, {"CAP_SYS_ADMIN"}} {
		for _, r := range Profile(caps).Syscalls {
			if !slices.Contains(r.Names, "personality") {
				continue
			}
			if r.Action != "SCMP_ACT_ALLOW" || len(r.Args) != 1 || r.Args[0].Index != 0 || r.Args[0].Op != "SCMP_CMP_EQ" {
				t.Fatalf("personality rule %+v isn't a single equality on argument 0", r)
			}
			got[r.Args[0].Value] = true
		}
	}
	if len(got) != len(want) {
		t.Errorf("personality values %v, want %v", got, want)
	}
	for v := range want {
		if !got[v] {
			t.Errorf("personality %#x isn't allowed", v)
		}
	}
	for _, bad := range []uint64{0x0400000, 0x0040000, 0x0400008, 0x0040000 | 0x8} {
		if got[bad] {
			t.Errorf("personality %#x is allowed", bad)
		}
	}
	allowedPlain := map[string]bool{}
	for _, r := range Profile(nil).Syscalls {
		if r.Action == "SCMP_ACT_ALLOW" && len(r.Args) == 0 {
			for _, n := range r.Names {
				allowedPlain[n] = true
			}
		}
	}
	if allowedPlain["personality"] {
		t.Error("personality is allowed with any argument")
	}
	if !allowedPlain["mknod"] || !allowedPlain["mknodat"] {
		t.Error("mknod went away: mkfifo needs it")
	}
}

// CT-IOWEIGHT-1: the weight goes to the file the kernel has: io.weight, or io.bfq.weight capped at its
// 1000, or nowhere. Each case reads the file it claims, and the first is the control.
func TestIOWeightGoesWhereTheKernelTakesIt(t *testing.T) {
	s := full()
	s.IOWeight = 5000
	for _, tc := range []struct{ file, key, want string }{
		{"io.weight", "io.weight", "default 5000"},
		{"io.bfq.weight", "io.bfq.weight", "default 1000"},
		{"", "io.weight", ""},
		{"", "io.bfq.weight", ""},
	} {
		got := Limits(s, tc.file).Unified[tc.key]
		if got != tc.want {
			t.Errorf("kernel file %q: %s reads %q, want %q", tc.file, tc.key, got, tc.want)
		}
	}
}

// With userns=none the host's root group is refused like the host's root user (S-9): an image's
// 1000:0, a uid with no group, and an additional group 0. 1000:1000 is the control, the same ids in the
// container's own range and with allow-root are the others.
func TestHostRootGroupNeedsAllowRoot(t *testing.T) {
	try := func(user string, own, allow bool, groups ...uint32) error {
		s := full()
		s.Userns, s.AllowRoot, s.User, s.Groups = own, allow, user, groups
		_, err := Generate(s, ImageConfig{Cmd: []string{"/x"}}, paths(), nil, secrets)
		return err
	}
	for _, user := range []string{"1000:0", "1000"} {
		if err := try(user, false, false); err == nil || !strings.Contains(err.Error(), "E-CT-13") {
			t.Errorf("user %q with the host's ids: %v", user, err)
		}
		if err := try(user, true, false); err != nil {
			t.Errorf("user %q in the container's own ids: %v", user, err)
		}
		if err := try(user, false, true); err != nil {
			t.Errorf("user %q with allow-root: %v", user, err)
		}
	}
	if err := try("1000:0", false, false); err == nil {
		t.Error("1000:0 with the host's ids was taken")
	}
	if err := try("1000:1000", false, false); err != nil {
		t.Errorf("control, 1000:1000: %v", err)
	}
	if err := try("1000:1000", false, false, 0); err == nil {
		t.Error("an additional group 0 with the host's ids was taken")
	}
	if err := try("1000:1000", false, false, 1000); err != nil {
		t.Errorf("control, additional group 1000: %v", err)
	}
}
