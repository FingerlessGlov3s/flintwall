// Package oci generates a container's OCI runtime config.json from its spec and its image's config.
// It's pure: the same inputs always give the same bytes. What it never writes is as important as
// what it does: no hooks, no netDevices, no device beyond the runtime's default set, no host
// namespace but the container's own network namespace, no bind mount from outside the paths the
// manager gives, and never a config without a seccomp section unless the operator forced it.
package oci

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/container/spec"
	ct "flintwall.org/flintwall/internal/schema/container"
)

// Version is the OCI runtime spec version written.
const Version = "1.2.0"

// ImageConfig is what an image's config says about running it. Information only: nothing in it can
// add a mount, a port or a capability.
type ImageConfig struct {
	User         string   `json:"User,omitempty"`
	Env          []string `json:"Env,omitempty"`
	Entrypoint   []string `json:"Entrypoint,omitempty"`
	Cmd          []string `json:"Cmd,omitempty"`
	WorkingDir   string   `json:"WorkingDir,omitempty"`
	ExposedPorts []string `json:"ExposedPorts,omitempty"`
	StopSignal   string   `json:"StopSignal,omitempty"`
}

// Paths are where the manager put things on the host for this container. Every bind mount's source
// is one of these, which TestNoBindFromOutside holds it to.
type Paths struct {
	Rootfs     string            // the root clone's mountpoint
	NetNS      string            // the network namespace's path, empty for loopback only
	UserNS     string            // the user namespace that owns NetNS, joined with userns=auto
	ResolvConf string            // generated, read-only
	Hosts      string            // generated, read-only
	Hostname   string            // generated, read-only
	Secrets    string            // a private tmpfs directory with the secret files, if any
	Mounts     map[string]string // a dataset mount's id to its mountpoint
	// CgroupParent is the parent cgroup under the cgroup root, with its leading slash; empty is CgroupParent's const.
	CgroupParent string
	// IOFile is the cgroup file io-weight is written to: io.weight, io.bfq.weight, or "" for none.
	IOFile string
}

// Lookup resolves a user or group name from the image's own /etc/passwd and /etc/group.
type Lookup interface {
	User(name string) (uid, gid uint32, ok bool)
	Group(name string) (gid uint32, ok bool)
}

// Secrets gives a secret's value by its reference, for delivery=env.
type Secrets func(ref string) ([]byte, error)

// Config is the runtime config.
type Config struct {
	OCIVersion string  `json:"ociVersion"`
	Process    Process `json:"process"`
	Root       Root    `json:"root"`
	Hostname   string  `json:"hostname"`
	Mounts     []Mount `json:"mounts"`
	Linux      Linux   `json:"linux"`
}

// Process is what runs.
type Process struct {
	Terminal        bool         `json:"terminal"`
	User            User         `json:"user"`
	Args            []string     `json:"args"`
	Env             []string     `json:"env"`
	Cwd             string       `json:"cwd"`
	Capabilities    Capabilities `json:"capabilities"`
	Rlimits         []Rlimit     `json:"rlimits"`
	NoNewPrivileges bool         `json:"noNewPrivileges"`
	OOMScoreAdj     int64        `json:"oomScoreAdj"`
}

// User is the process's ids.
type User struct {
	UID            uint32   `json:"uid"`
	GID            uint32   `json:"gid"`
	AdditionalGIDs []uint32 `json:"additionalGids,omitempty"`
}

// Capabilities are the five sets, always all present, so an empty one means none, never the
// runtime's default.
type Capabilities struct {
	Bounding    []string `json:"bounding"`
	Effective   []string `json:"effective"`
	Inheritable []string `json:"inheritable"`
	Permitted   []string `json:"permitted"`
	Ambient     []string `json:"ambient"`
}

// Rlimit is one resource limit.
type Rlimit struct {
	Type string `json:"type"`
	Hard uint64 `json:"hard"`
	Soft uint64 `json:"soft"`
}

// Root is the root filesystem.
type Root struct {
	Path     string `json:"path"`
	Readonly bool   `json:"readonly"`
}

// Mount is one mount.
type Mount struct {
	Destination string   `json:"destination"`
	Type        string   `json:"type"`
	Source      string   `json:"source"`
	Options     []string `json:"options,omitempty"`
}

// Linux is the Linux section.
type Linux struct {
	UIDMappings   []IDMapping       `json:"uidMappings,omitempty"`
	GIDMappings   []IDMapping       `json:"gidMappings,omitempty"`
	Sysctl        map[string]string `json:"sysctl,omitempty"`
	Resources     Resources         `json:"resources"`
	CgroupsPath   string            `json:"cgroupsPath"`
	Namespaces    []Namespace       `json:"namespaces"`
	MaskedPaths   []string          `json:"maskedPaths"`
	ReadonlyPaths []string          `json:"readonlyPaths"`
	Seccomp       *Seccomp          `json:"seccomp,omitempty"`
}

// IDMapping maps a range of ids.
type IDMapping struct {
	ContainerID uint32 `json:"containerID"`
	HostID      uint32 `json:"hostID"`
	Size        uint32 `json:"size"`
}

// Namespace is one namespace, new unless it has a path.
type Namespace struct {
	Type string `json:"type"`
	Path string `json:"path,omitempty"`
}

// Resources are the cgroup's limits.
type Resources struct {
	Devices []DeviceRule      `json:"devices"`
	Memory  Memory            `json:"memory"`
	CPU     CPU               `json:"cpu"`
	Pids    Pids              `json:"pids"`
	Unified map[string]string `json:"unified,omitempty"`
}

// DeviceRule is one device cgroup rule.
type DeviceRule struct {
	Allow  bool   `json:"allow"`
	Type   string `json:"type,omitempty"`
	Major  *int64 `json:"major,omitempty"`
	Minor  *int64 `json:"minor,omitempty"`
	Access string `json:"access"`
}

// Memory limits. Swap is memory and swap together, as the spec has it.
type Memory struct {
	Limit       int64 `json:"limit"`
	Reservation int64 `json:"reservation,omitempty"`
	Swap        int64 `json:"swap"`
}

// CPU limits.
type CPU struct {
	Quota  int64  `json:"quota"`
	Period uint64 `json:"period"`
	Cpus   string `json:"cpus,omitempty"`
}

// Pids limits.
type Pids struct {
	Limit int64 `json:"limit"`
}

// CgroupParent is the parent cgroup, under the cgroup root.
const CgroupParent = "/flintwall-containers"

// cgroupParent is the paths' parent cgroup, else the default.
func cgroupParent(p Paths) string {
	if p.CgroupParent != "" {
		return p.CgroupParent
	}
	return CgroupParent
}

// RuntimeID is crun's name for a container: its row id, so a rename changes nothing crun sees.
func RuntimeID(id string) string { return "fw-" + id }

// MaskedPaths are hidden inside every container.
var MaskedPaths = []string{"/proc/acpi", "/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/timer_list",
	"/proc/timer_stats", "/proc/sched_debug", "/proc/scsi", "/sys/firmware", "/sys/devices/virtual/powercap"}

// ReadonlyPaths are read-only inside every container. /sys is mounted read-only too.
var ReadonlyPaths = []string{"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"}

// defaultPath is PATH when the image gives none.
const defaultPath = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// SecretsDir is where file secrets appear.
const SecretsDir = "/run/secrets"

func i64(n int64) *int64 { return &n }

// defaultDevices are the OCI default set, which the runtime makes: null, zero, full, random,
// urandom, tty, ptmx and the ptys. Everything else is denied.
var defaultDevices = []DeviceRule{
	{Allow: false, Access: "rwm"},
	{Allow: true, Type: "c", Major: i64(1), Minor: i64(3), Access: "rwm"},
	{Allow: true, Type: "c", Major: i64(1), Minor: i64(5), Access: "rwm"},
	{Allow: true, Type: "c", Major: i64(1), Minor: i64(7), Access: "rwm"},
	{Allow: true, Type: "c", Major: i64(1), Minor: i64(8), Access: "rwm"},
	{Allow: true, Type: "c", Major: i64(1), Minor: i64(9), Access: "rwm"},
	{Allow: true, Type: "c", Major: i64(5), Minor: i64(0), Access: "rwm"},
	{Allow: true, Type: "c", Major: i64(5), Minor: i64(2), Access: "rwm"},
	{Allow: true, Type: "c", Major: i64(136), Access: "rwm"},
}

// Generate makes the runtime config.
func Generate(s spec.Container, img ImageConfig, p Paths, users Lookup, secrets Secrets) (*Config, error) {
	if p.Rootfs == "" {
		return nil, errors.New("no root filesystem")
	}
	proc, err := process(s, img, users, secrets)
	if err != nil {
		return nil, err
	}
	c := &Config{
		OCIVersion: Version,
		Process:    proc,
		Root:       Root{Path: p.Rootfs, Readonly: s.ReadOnlyRoot},
		Hostname:   s.Hostname,
	}
	if c.Mounts, err = mounts(s, p); err != nil {
		return nil, err
	}
	c.Linux = Linux{
		Sysctl:        s.Sysctl,
		Resources:     Limits(s, p.IOFile),
		CgroupsPath:   cgroupParent(p) + "/" + s.ID,
		MaskedPaths:   slices.Clone(MaskedPaths),
		ReadonlyPaths: slices.Clone(ReadonlyPaths),
	}
	for k := range s.Sysctl {
		if !slices.Contains(ct.SysctlAllowed, k) {
			return nil, fmt.Errorf("sysctl %s isn't a namespaced key a container may set", k)
		}
	}
	c.Linux.Namespaces = []Namespace{{Type: "pid"}, {Type: "ipc"}, {Type: "uts"}, {Type: "mount"}, {Type: "cgroup"}, {Type: "network", Path: p.NetNS}}
	if s.Userns {
		if s.IDBase == 0 {
			return nil, errors.New("userns=auto with no id range allocated")
		}
		// With a network, the manager made the network namespace inside the container's own user
		// namespace, which crun joins; a new one here wouldn't own the network namespace, and its
		// sysctls and network capabilities would be refused (found on the lab). The mappings are
		// the same ones, for crun's own use.
		if p.NetNS != "" && p.UserNS == "" {
			return nil, errors.New("userns=auto with a network needs the user namespace that owns it")
		}
		c.Linux.Namespaces = append(c.Linux.Namespaces, Namespace{Type: "user", Path: p.UserNS})
		m := []IDMapping{{ContainerID: 0, HostID: s.IDBase, Size: 65536}}
		c.Linux.UIDMappings, c.Linux.GIDMappings = m, m
	}
	if s.Seccomp != "unconfined" {
		c.Linux.Seccomp = Profile(s.Caps)
	}
	return c, nil
}

// JSON writes the config as crun reads it.
func (c *Config) JSON() ([]byte, error) { return json.MarshalIndent(c, "", "\t") }

func process(s spec.Container, img ImageConfig, users Lookup, secrets Secrets) (Process, error) {
	args := slices.Clone(img.Entrypoint)
	if s.Command != nil {
		args = slices.Clone(s.Command)
	}
	switch {
	case s.Args != nil:
		args = append(args, s.Args...)
	case s.Command == nil:
		// The image's Cmd follows its own Entrypoint, never a command config set.
		args = append(args, img.Cmd...)
	}
	if len(args) == 0 {
		return Process{}, errors.New("nothing to run: neither config nor the image gives a command")
	}
	cwd := img.WorkingDir
	if s.Workdir != "" {
		cwd = s.Workdir
	}
	if cwd == "" {
		cwd = "/"
	}
	if !path.IsAbs(cwd) {
		return Process{}, fmt.Errorf("working directory %q isn't absolute", cwd)
	}
	u, err := resolveUser(s, img, users)
	if err != nil {
		return Process{}, err
	}
	env, err := environment(s, img, secrets)
	if err != nil {
		return Process{}, err
	}
	caps := slices.Clone(s.Caps)
	sort.Strings(caps)
	for _, k := range caps {
		if !slices.Contains(ct.Capabilities, k) {
			return Process{}, fmt.Errorf("unknown capability %s", k)
		}
	}
	if caps == nil {
		caps = []string{}
	}
	return Process{
		User: u, Args: args, Env: env, Cwd: cwd,
		// Ambient too, so a non-root process holds what was granted without file capabilities, which
		// nosuid ignores anyway.
		Capabilities:    Capabilities{Bounding: caps, Effective: caps, Inheritable: caps, Permitted: caps, Ambient: caps},
		Rlimits:         []Rlimit{{Type: "RLIMIT_NOFILE", Hard: uint64(s.NoFileHard), Soft: uint64(s.NoFile)}},
		NoNewPrivileges: s.NoNewPrivs,
		OOMScoreAdj:     s.OOMScoreAdj,
	}, nil
}

// resolveUser works out the process's ids: config's user, else the image's, numeric or a name from
// the image's own files. uid 0 with the host's ids needs allow-root (E-CT-13, at start).
func resolveUser(s spec.Container, img ImageConfig, users Lookup) (User, error) {
	who := s.User
	if who == "" {
		who = img.User
	}
	var u User
	if who != "" {
		name, group, hasGroup := strings.Cut(who, ":")
		if n, err := strconv.ParseUint(name, 10, 32); err == nil {
			u.UID = uint32(n)
		} else if users != nil {
			uid, gid, ok := users.User(name)
			if !ok {
				return u, fmt.Errorf("user %q isn't in the image's /etc/passwd", name)
			}
			u.UID, u.GID = uid, gid
		} else {
			return u, fmt.Errorf("user %q isn't numeric, and the image's /etc/passwd can't be read", name)
		}
		if hasGroup {
			if n, err := strconv.ParseUint(group, 10, 32); err == nil {
				u.GID = uint32(n)
			} else if users != nil {
				gid, ok := users.Group(group)
				if !ok {
					return u, fmt.Errorf("group %q isn't in the image's /etc/group", group)
				}
				u.GID = gid
			} else {
				return u, fmt.Errorf("group %q isn't numeric", group)
			}
		}
	}
	if u.UID == 0 && !s.Userns && !s.AllowRoot {
		return u, errors.New("E-CT-13: the process would run as uid 0, the host's root with userns=none: set user, allow-root, or userns=auto")
	}
	// The host's root group is as much the host's as its root user (S-9): a numeric uid with no
	// group runs as gid 0, so it is refused the same way.
	if !s.Userns && !s.AllowRoot && (u.GID == 0 || slices.Contains(s.Groups, 0)) {
		return u, errors.New("E-CT-13: the process would run in group 0, the host's root group with userns=none: set user as uid:gid, allow-root, or userns=auto")
	}
	if u.UID >= 65536 && s.Userns {
		return u, fmt.Errorf("uid %d is outside the container's 65,536 ids", u.UID)
	}
	u.AdditionalGIDs = slices.Clone(s.Groups)
	return u, nil
}

func environment(s spec.Container, img ImageConfig, secrets Secrets) ([]string, error) {
	env := map[string]string{}
	var order []string
	set := func(k, v string) {
		if _, ok := env[k]; !ok {
			order = append(order, k)
		}
		env[k] = v
	}
	for _, kv := range img.Env {
		k, v, ok := strings.Cut(kv, "=")
		if ok && k != "" {
			set(k, v)
		}
	}
	if _, ok := env["PATH"]; !ok {
		k, v, _ := strings.Cut(defaultPath, "=")
		set(k, v)
	}
	set("HOSTNAME", s.Hostname)
	for _, e := range s.Env {
		switch {
		case e.Secret == "":
			set(e.Name, e.Value)
		case e.Delivery == "env":
			if secrets == nil {
				return nil, fmt.Errorf("secret for %s can't be resolved", e.Name)
			}
			v, err := secrets(e.Secret)
			if err != nil {
				return nil, fmt.Errorf("secret for %s: %w", e.Name, err)
			}
			set(e.Name, string(v))
		default:
			set(e.Name+"_FILE", SecretsDir+"/"+e.Name)
		}
	}
	out := make([]string, 0, len(order))
	for _, k := range order {
		out = append(out, k+"="+env[k])
	}
	return out, nil
}

// FileSecrets lists the variables delivered as files, which the manager writes into Paths.Secrets.
func FileSecrets(s spec.Container) []spec.Env {
	var out []spec.Env
	for _, e := range s.Env {
		if e.Secret != "" && e.Delivery != "env" {
			out = append(out, e)
		}
	}
	return out
}

func mounts(s spec.Container, p Paths) ([]Mount, error) {
	out := []Mount{
		{Destination: "/proc", Type: "proc", Source: "proc", Options: []string{"nosuid", "noexec", "nodev"}},
		{Destination: "/dev", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "strictatime", "mode=755", "size=65536k"}},
		{Destination: "/dev/pts", Type: "devpts", Source: "devpts", Options: []string{"nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"}},
		{Destination: "/dev/shm", Type: "tmpfs", Source: "shm", Options: []string{"nosuid", "noexec", "nodev", "mode=1777", "size=65536k"}},
		{Destination: "/dev/mqueue", Type: "mqueue", Source: "mqueue", Options: []string{"nosuid", "noexec", "nodev"}},
		{Destination: "/sys", Type: "sysfs", Source: "sysfs", Options: []string{"nosuid", "noexec", "nodev", "ro"}},
		{Destination: "/sys/fs/cgroup", Type: "cgroup", Source: "cgroup", Options: []string{"nosuid", "noexec", "nodev", "relatime", "ro"}},
	}
	if s.TmpfsTmp > 0 {
		out = append(out, Mount{Destination: "/tmp", Type: "tmpfs", Source: "tmpfs",
			Options: []string{"nosuid", "noexec", "nodev", "mode=1777", "size=" + strconv.FormatInt(s.TmpfsTmp, 10)}})
	}
	ro := []string{"bind", "ro", "nosuid", "nodev", "noexec"}
	for _, f := range []struct{ dst, src string }{{"/etc/resolv.conf", p.ResolvConf}, {"/etc/hosts", p.Hosts}, {"/etc/hostname", p.Hostname}} {
		if f.src != "" {
			out = append(out, Mount{Destination: f.dst, Type: "bind", Source: f.src, Options: ro})
		}
	}
	if len(FileSecrets(s)) > 0 {
		if p.Secrets == "" {
			return nil, errors.New("file secrets with no secrets directory")
		}
		out = append(out, Mount{Destination: SecretsDir, Type: "bind", Source: p.Secrets, Options: ro})
	}
	for _, m := range s.Mounts {
		opts := []string{"nosuid", "nodev"}
		if m.NoExec {
			opts = append(opts, "noexec")
		}
		if m.ReadOnly {
			opts = append(opts, "ro")
		}
		switch m.Type {
		case "tmpfs":
			mode := m.Mode
			if mode == "" {
				mode = "0755"
			}
			out = append(out, Mount{Destination: m.Destination, Type: "tmpfs", Source: "tmpfs",
				Options: append(opts, "size="+strconv.FormatInt(m.TmpfsSize, 10), "mode="+mode)})
		case "dataset":
			src, ok := p.Mounts[m.ID]
			if !ok || src == "" {
				return nil, fmt.Errorf("mount %s has no dataset mounted", m.Name)
			}
			out = append(out, Mount{Destination: m.Destination, Type: "bind", Source: src, Options: append([]string{"rbind"}, opts...)})
		default:
			return nil, fmt.Errorf("mount %s: unknown type %s", m.Name, m.Type)
		}
	}
	return out, nil
}

// Limits are a container's cgroup limits, as the config has them and as crun update takes them.
//
// ioFile is the cgroup file the kernel offers for the weight: io.weight, or io.bfq.weight where it has
// no io cost controller (the image's kernel), whose weights stop at 1000 and count only on disks that
// use the bfq scheduler; "" writes nothing, as no file takes it.
func Limits(s spec.Container, ioFile string) Resources {
	r := Resources{
		Devices: slices.Clone(defaultDevices),
		Memory:  Memory{Limit: s.MemoryMax, Reservation: s.MemoryLow, Swap: s.MemoryMax + s.SwapMax},
		// A 100 ms period, and the quota in µs of CPU time within it.
		CPU:  CPU{Quota: s.CPUMicro / 10, Period: 100000, Cpus: s.CPUSet},
		Pids: Pids{Limit: s.PidsMax},
		// What crun has no field for, written to cgroup v2's files directly.
		Unified: map[string]string{"cpu.weight": strconv.FormatInt(s.CPUWeight, 10), "memory.oom.group": "0"},
	}
	if s.OOMGroup {
		r.Unified["memory.oom.group"] = "1"
	}
	if s.MemoryHigh > 0 {
		r.Unified["memory.high"] = strconv.FormatInt(s.MemoryHigh, 10)
	}
	if s.IOWeight > 0 && ioFile != "" {
		w := s.IOWeight
		if ioFile == "io.bfq.weight" && w > 1000 {
			w = 1000
		}
		r.Unified[ioFile] = "default " + strconv.FormatInt(w, 10)
	}
	return r
}
