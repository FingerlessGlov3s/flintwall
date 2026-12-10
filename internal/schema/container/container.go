// Package container declares the optional containers component's objects (settings/containers.md):
// /container/settings, /container, /container/image, /container/network, /container/mount,
// /container/env and /container/registry. The base image carries this schema and nothing that runs
// a container: rows may exist and do nothing until the component is installed and enabled.
package container

import (
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// Paths of the containers component's objects.
const (
	SettingsPath = "/container/settings"
	Path         = "/container"
	ImagePath    = "/container/image"
	NetworkPath  = "/container/network"
	MountPath    = "/container/mount"
	EnvPath      = "/container/env"
	RegistryPath = "/container/registry"
)

const (
	live    = schema.Live
	restart = schema.Restart
	flap    = schema.Flap
	general = "General"
)

var (
	anyStr  = schema.String(1 << 16)
	anyList = schema.List(schema.String(1<<16), 0)
	// uploadName is an uploaded file's name: a component bundle or an image layout (A-1881).
	uploadName = func() schema.StringType {
		t := schema.Matching(255, `^[A-Za-z0-9][A-Za-z0-9._-]{0,250}\.(fwc|tar)$`, "must be a .fwc or .tar file's name, of letters, digits, dots, dashes and underscores")
		t.Sample = "containers-1.0.0.fwc"
		return t
	}()
)

func f(name string, t schema.Type, def any, impact schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Default: def, Impact: impact, Group: group, Help: help}
}

func node(fl schema.Field) schema.Field { fl.NodeSpecific = true; return fl }

func req(name string, t schema.Type, impact schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Required: true, Impact: impact, Group: group, Help: help}
}

func st(name string, t schema.Type, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: t, Help: help}
}

func arg(name string, t schema.Type, def any, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Default: def, Help: help}
}

func reqArg(name string, t schema.Type, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Required: true, Help: help}
}

// candArg names the candidate an action writes its rows into: it never changes config itself (A-696).
var candArg = schema.Field{Name: "candidate", Type: schema.String(64), Help: "The candidate configuration to write the changes into. Nothing changes until it is committed."}

// Settings is the component-wide row.
var Settings = schema.Object{
	Path: SettingsPath, Title: "Container settings", Kind: schema.Singleton,
	Help: "The optional containers component: off by default, and with no process, socket or firewall row while no container is enabled.",
	Fields: []schema.Field{
		f("disabled", schema.Bool, true, restart, general, "Keep the configuration, but don't run it. Off by default: with this on, the component is not mounted, no parent cgroup is made and flintwall-ctr does not run. yes stops every container. Rows stay."),
		f("pool-dataset", DatasetName, DefaultPool, restart, "Storage", "Where images and containers' datasets go. Can be on another pool, so container writes need not share the OS pool. Moving it is refused while the old dataset holds images or containers."),
		f("total-quota", schema.Size(1<<20, 1<<50), nil, live, "Storage", "ZFS quota on pool-dataset, descendants and snapshots included. Unset is none: strongly advised on a shared pool."),
		f("total-memory-max", schema.Or(schema.Size(16<<20, 1<<44), "auto"), "auto", live, "Limits", "memory.max on the parent cgroup. auto is what the memory budget leaves free, at most 25% of RAM."),
		f("total-cpu-max", schema.Or(CPUs, "auto"), "auto", live, "Limits", "cpu.max on the parent cgroup, in CPUs. auto is the CPU count minus one, at least 0.5, keeping a core for forwarding."),
		f("total-pids-max", schema.Int(16, 4194304), 4096, live, "Limits", "pids.max on the parent cgroup."),
		f("manager-memory-max", schema.Or(schema.Size(16<<20, 1<<32), "auto"), "auto", live, "Limits", "memory.max on the manager's own cgroup, holding flintwall-ctr, every shim and a pull's fetch child, so a log flood can't grow them without bound. auto is 64 MiB and 24 MiB for each enabled container, from the first lab round's measures (a shim about 15 MiB, the manager and a fetch child about as much)."),
		f("component-keep", schema.Int(0, 5), 1, live, "Component", "Older component versions kept for rollback."),
	},
	Status: []schema.StatusField{
		st("component-installed", anyStr, "yes when the signed component (crun and the container manager) is installed, otherwise no."),
		st("component-version", anyStr, "The installed component's version, from the signed index it came from."),
		st("crun-version", anyStr, "The version crun reports, which runs the containers."),
		st("component-signature", anyStr, "The key that signed the installed component version."),
		st("component-compatible", anyStr, "Whether the installed component supports this release of Flintwall. incompatible stops the containers but never the firewall."),
		st("component-kept", anyList, "Older component versions still on disk, which the rollback action can return to."),
		st("manager-running", anyStr, "Whether the container manager process is running, read from the process table. It is never running while no container is enabled."),
		st("containers-running", anyStr, "How many containers the manager reports as running."),
		st("image-pulls-running", anyStr, "Image pulls and loads in progress now. At most two run at once."),
		st("image-pulls-queued", anyStr, "Image pulls and loads waiting for one of the two slots."),
		st("pending-removal-datasets", anyList, "Datasets of a container whose row has gone, kept until the commit that removed it is final: a commit that is reverted brings the container back with them, and one that is final destroys them (except volumes kept on removal). Empty when nothing waits."),
		st("orphan-datasets", anyList, "Datasets kept after the container or the mount row that owned them was removed, by the exact name the destroy action of /container/mount takes."),
		st("pool-used", schema.Gauge("bytes"), "Space used on pool-dataset, from ZFS, including descendants and snapshots."),
		st("memory-current", schema.Gauge("bytes"), "Memory all containers use together now, from the parent cgroup."),
		st("memory-max-effective", anyStr, "The memory limit now set on the parent cgroup, which is what auto came to when total-memory-max is auto."),
		st("cpu-max-effective", anyStr, "The CPU limit now set on the parent cgroup, which is what auto came to when total-cpu-max is auto."),
		st("user-namespaces-max", anyStr, "How many user namespaces the kernel allows (user.max_user_namespaces). Each container with userns=auto needs one."),
		st("seccomp-profile-hash", anyStr, "SHA-256 of the default seccomp profile as it is sent to containers, to tell when it changes."),
		st("uploaded", anyList, "The files uploaded for install, update and load, with their sizes and times, and each upload in progress."),
		st("foreign-nft-table", anyList, "nftables tables on the box that are not Flintwall's, such as one a container runtime made. This should always be empty."),
	},
	Actions: []schema.Action{
		{Name: "upload", Scope: schema.ScopeObject, Upload: true, Help: "Puts a component bundle (.fwc) or an image layout (.tar) on the box in chunks, for install, update and load to name. Offset 0 starts the file; each later chunk's offset is where the file now ends, and a wrong one is refused with the size held, so a client carries on from there. A file is refused on its first bytes if it isn't of its kind. done=yes closes it. Over SSH, upload file=<name> with no data reads standard input and sends the chunks itself.", Args: []schema.Field{
			reqArg("file", uploadName, "The file's name on the box, ending in .fwc for a component bundle or .tar for an image layout."),
			arg("offset", schema.Int(0, 1<<33), 0, "Where this chunk starts in the file."),
			arg("data", schema.String(12<<20), nil, "The chunk, as base64, at most 8 MiB before encoding."),
			arg("done", schema.Bool, false, "This is the last chunk: close the file."),
			arg("sha256", schema.Matching(64, `^[0-9a-f]{64}$`, "must be a SHA-256 as 64 lower-case hex digits").WithSample("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), nil, "With done, the whole file's SHA-256 in hex: a file that doesn't match is deleted."),
		}},
		{Name: "remove-upload", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Deletes an uploaded file, and any partial upload of the same name.", Args: []schema.Field{
			reqArg("file", uploadName, "The file's name on the box."),
		}},
		{Primary: true, Name: "install", Run: schema.RunJob, Scope: schema.ScopeObject, Help: "Verify an uploaded component bundle's signature and every file, then make its version dataset.", Args: []schema.Field{
			reqArg("file", schema.String(4096), "The uploaded bundle's path under the upload directory."),
		}},
		{Name: "update", Run: schema.RunJob, Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Install a new version beside the current one, restart containers on it, and keep the old until component-keep.", Args: []schema.Field{
			reqArg("file", schema.String(4096), "The uploaded bundle's path under the upload directory."),
		}},
		{Name: "rollback", Run: schema.RunJob, Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Return to the newest kept version."},
		{Name: "uninstall", Run: schema.RunJob, Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Refused while enabled. Destroy the component's datasets.", Args: []schema.Field{
			arg("purge-data", schema.Bool, false, "Destroy images, containers' roots and every mount's data as well. Can't be undone."),
		}},
	},
}

// Container is one container.
var Container = schema.Object{
	Path: Path, Title: "Containers", Kind: schema.Collection, Key: "name",
	Help:     "A container: an OCI image run by crun in its own namespaces and cgroup, attached to a firewall zone through a /container/network.",
	Allocate: []schema.PoolName{schema.PoolCTVeth, schema.PoolCTUserns},
	Fields: []schema.Field{
		req("name", schema.Label, live, general, "The container's name, shown in lists, as its host end's alias and in its log tag. Kernel and ZFS names use the row's id, so a rename restarts nothing."),
		req("image", ImageWithDigest, restart, general, "registry/repo[:tag]@sha256:..., always with a digest, which a /container/image row must have."),
		f("command", schema.List(schema.String(4096), 256), nil, restart, "Process", "The program to run, as a list (program then fixed arguments). Replaces the image's Entrypoint. Unset uses the image's."),
		f("args", schema.List(schema.String(4096), 256), nil, restart, "Process", "The arguments given to the program, as a list. Replaces the image's Cmd. Unset uses the image's."),
		f("workdir", AbsPath, nil, restart, "Process", "The directory the program starts in. Replaces the image's WorkingDir, which is / if the image has none."),
		f("hostname", schema.Label, nil, restart, "Process", "The container's host name. Unset is its name."),
		f("start-on-boot", schema.Bool, true, live, "Lifecycle", "Start it when the box boots, once the firewall and interfaces are up."),
		f("restart-policy", schema.Enum("no", "on-failure", "always"), "on-failure", live, "Lifecycle", "When the manager starts it again after it ends: no never, on-failure only after a non-zero exit or a kill, always every time. A manual stop always holds until start."),
		f("restart-max", schema.Int(0, 1000), 5, live, "Lifecycle", "How many restarts in a row are tried before the state becomes failed, with an event. 0 is unlimited, and warns."),
		f("restart-backoff", schema.Duration(time.Second, time.Hour), "1s", live, "Lifecycle", "The first wait before a restart, doubling after each failed start up to restart-backoff-max, so a crash loop can't spin."),
		f("restart-backoff-max", schema.Duration(time.Second, time.Hour), "60s", live, "Lifecycle", "The longest wait between restarts."),
		f("stop-signal", schema.Enum("SIGTERM", "SIGINT", "SIGQUIT", "SIGHUP", "SIGUSR1", "SIGUSR2", "SIGWINCH", "SIGPWR"), "SIGTERM", live, "Lifecycle", "The signal sent to ask it to stop. It is killed with SIGKILL if still running after stop-timeout."),
		f("stop-timeout", schema.Duration(time.Second, time.Hour), "10s", live, "Lifecycle", "How long after stop-signal before SIGKILL. A container whose first process ignores that signal (a plain sleep, a shell) always takes the whole time to stop, and so costs it as downtime when a pair fails over; one that handles the signal stops at once."),
		f("user", UserSpec, nil, restart, "Isolation", "The user (uid, or uid:gid) the program runs as inside the container. Unset is the image's User, a number or a name in the image's own /etc/passwd. With userns=none, a uid with no gid runs in group 0, the host's root group, and needs allow-root."),
		f("allow-root", schema.Bool, false, restart, "Isolation", "Allow running as uid 0 or group 0 with userns=none, where they are the host's root user and root group. Dangerous: only for a container you fully trust."),
		f("additional-groups", schema.Set(schema.Int(0, 65535), 32), nil, restart, "Isolation", "Extra group ids (gids) the program also belongs to, inside the container."),
		f("userns", schema.Enum("none", "auto"), "auto", restart, "Isolation", "auto gives the container its own range of 65,536 ids above every host range. none shares the host's ids."),
		f("capabilities", schema.Set(Capability, 41), nil, restart, "Isolation", "Linux capabilities to give it. Every capability is dropped first, in all five sets, and only these are added back."),
		f("force-capability", schema.Bool, false, restart, "Isolation", "Allow a capability that validation would refuse, such as a dangerous one, with a warning."),
		f("no-new-privileges", schema.Bool, true, restart, "Isolation", "Stop any process in the container gaining privileges through exec, such as setuid programs."),
		f("seccomp", schema.Enum("default", "unconfined"), "default", restart, "Isolation", "The system-call filter. default is the component's allow-list. unconfined applies no filter and needs force-unconfined."),
		f("force-unconfined", schema.Bool, false, restart, "Isolation", "Allow seccomp=unconfined, which removes the system-call filter. Warns."),
		f("read-only-root", schema.Bool, true, restart, "Storage", "Mount the root filesystem read-only. Anything it must write goes to /container/mount rows or the /tmp tmpfs."),
		f("tmpfs-tmp", schema.Size(0, 1<<32), 16<<20, restart, "Storage", "A noexec, nosuid, nodev tmpfs on /tmp of this size. 0 is none. Counts against memory-max."),
		f("root-quota", schema.Size(16<<20, 1<<44), 1<<30, live, "Storage", "The most space the container's root filesystem clone may use (ZFS refquota). Applies without a restart."),
		f("cpu-max", CPUs, "1", live, "Limits", "The most CPU it may use, in CPUs (1 is one full core, 0.5 half) over a 100 ms period. Bounded by total-cpu-max."),
		f("cpu-weight", schema.Int(1, 10000), 100, live, "Limits", "Its share of the CPU when containers compete, against 100 for the default. Higher gets more."),
		f("cpu-set", CPUList, nil, live, "Limits", "CPUs it may run on, such as 2-3, to keep off the cores taking NIC interrupts."),
		f("memory-max", schema.Size(4<<20, 1<<44), 256<<20, live, "Limits", "The most memory it may use, in bytes. Above it the kernel's out-of-memory killer acts inside the container."),
		f("memory-high", schema.Size(4<<20, 1<<44), nil, live, "Limits", "A soft memory limit: above it the container is slowed and its memory reclaimed, before memory-max is reached. Must be below memory-max. Unset is none."),
		f("memory-low", schema.Size(0, 1<<44), nil, live, "Limits", "Memory the kernel protects from reclaim while the box is short of memory. Unset is none."),
		f("memory-swap-max", schema.Size(0, 1<<44), 0, live, "Limits", "The most swap it may use. 0 is no swap."),
		f("oom-group", schema.Bool, true, live, "Limits", "When the out-of-memory killer acts, kill every process in the container together, never just part of it."),
		f("oom-score-adj", schema.Int(-1000, 1000), 500, restart, "Limits", "How eagerly the kernel picks its processes to kill when the box is out of memory, from -1000 to 1000. Positive, so a container goes before the control plane."),
		f("pids-max", schema.Int(1, 65536), 256, live, "Limits", "The most processes and threads it may run at once."),
		f("nofile", schema.Int(64, 1048576), 1024, restart, "Limits", "The soft limit on open files per process (RLIMIT_NOFILE)."),
		f("nofile-hard", schema.Int(64, 1048576), 4096, restart, "Limits", "The hard limit on open files per process, which a program may not raise past."),
		f("io-weight", schema.Int(1, 10000), nil, live, "Limits", "Its share of disk I/O when containers compete, 1 to 10000. Written to io.weight where the kernel has the io cost controller, else to io.bfq.weight (capped at 1000), which only disks using the bfq scheduler honour; with neither file nothing enforces it. Unset is the kernel's default."),
		f("network", schema.Ref(NetworkPath), nil, restart, "Network", "The /container/network it's attached to. Unset is loopback only."),
		f("address", IPv4, nil, restart, "Network", "Its IPv4 address, in the network's subnet. Static, so a rule can name it."),
		f("address6", Address6, nil, restart, "Network", "Its IPv6 address, or a host part such as ::10 that follows the bridge's prefix. A rule names a following one by a dynamic-ipv6-host alias on the bridge."),
		f("mac-address", schema.MAC, nil, restart, "Network", "The MAC address of its eth0. Unset is a locally administered one made from the row's id."),
		f("dns", schema.List(schema.IP, 3), nil, restart, "Network", "Name servers written to its /etc/resolv.conf. Unset is the bridge's addresses, which /ip/dns/access must allow."),
		f("dns-search", schema.List(Domain, 6), nil, restart, "Network", "Search domains in its /etc/resolv.conf."),
		f("extra-hosts", schema.List(HostEntry, 64), nil, restart, "Network", "Lines added to its /etc/hosts, each as name=address."),
		f("sysctl", schema.List(SysctlEntry, 16), nil, restart, "Network", "Kernel settings inside the container, each as key=value. Only the namespaced keys on the allow-list are accepted."),
		f("log-target", schema.Enum("system", "none"), "system", live, "Logging", "Where its output goes: system is the system log, under topic container, and none discards it."),
		f("log-tag", schema.Matching(64, `^[A-Za-z0-9][A-Za-z0-9._/-]*$`, "must be letters, digits, dots, dashes, underscores and slashes"), nil, live, "Logging", "The syslog tag, set by the shim, never by the container. Unset is container/<name>."),
		f("syslog-facility", schema.Enum("daemon", "user", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"), "daemon", live, "Logging", "The syslog facility of its log lines."),
		f("log-rate-limit", schema.Int(0, 100000).In("count/s"), 100, live, "Logging", "Lines a second. More are dropped and counted. 0 is off."),
		f("log-max-line", schema.Size(256, 1<<20), 8192, live, "Logging", "The longest log line, in bytes. Longer lines are split. Control characters are escaped."),
		f("log-buffer", schema.Int(0, 10000), 200, live, "Logging", "How many recent lines are kept for the logs action."),
		f("health-probe", schema.Enum("exec", "tcp"), "exec", live, "Health", "exec runs health-command inside. tcp connects from the box to health-port, needing no tool in the image."),
		f("health-command", schema.List(schema.String(4096), 64), nil, live, "Health", "For exec: the command run inside the container, as a list. It is healthy when it exits 0. Empty means no check."),
		f("health-port", schema.Int(1, 65535), nil, live, "Health", "For tcp: the port connected to, on address, or on address6 if there is no address."),
		f("health-interval", schema.Duration(time.Second, time.Hour), "30s", live, "Health", "How often the check runs."),
		f("health-timeout", schema.Duration(time.Second, time.Hour), "5s", live, "Health", "How long a check may take before it counts as failed."),
		f("health-retries", schema.Int(1, 100), 3, live, "Health", "Failed checks in a row before the container is marked unhealthy."),
		f("health-start-period", schema.Duration(0, time.Hour), "30s", live, "Health", "Failed checks in this time after a start do not count, to let it start up."),
		f("health-action", schema.Enum("none", "restart", "stop"), "none", live, "Health", "What happens when it becomes unhealthy: none only reports it, restart restarts it, stop stops it."),
		f("update-policy", schema.Enum("manual", "notify", "auto"), "manual", live, "Updates", "manual: the digest changes only by commit. notify: an event when the tag moves. auto: a commit as a system user on the config primary, reverted if not healthy within update-health-wait."),
		f("update-check-interval", schema.Duration(time.Hour, 30*24*time.Hour), "24h", live, "Updates", "How often the image's tag is checked for a new digest, with update-policy notify or auto."),
		f("update-health-wait", schema.Duration(10*time.Second, time.Hour), "120s", live, "Updates", "With update-policy auto: the new image is reverted if it is not healthy within this."),
	},
	Status: []schema.StatusField{
		st("state", schema.StateWords("created=info,starting=info,running=ok,unhealthy=error,stopping=warning,stopped=off,held=warning,failed=error,image-missing=error,incompatible=error,disabled=off"), "created, starting, running, unhealthy, stopping, stopped, held, failed, image-missing, incompatible or disabled."),
		st("started-at", schema.Time, "When the current run started."), st("exited-at", schema.Time, "When it last stopped."), st("uptime", schema.Timespan("s"), "How long the current run has been going. Left out while it is not running."),
		st("next-restart-at", schema.Time, "When the next restart will happen, while it waits after a failed run."),
		st("image-reference", anyStr, "The image reference it was started from."),
		st("image-digest", anyStr, "The digest of the image that is running, which can differ from the configured image until a restart."),
		st("image-signature", anyStr, "The signature state of the image that is running: verified, unsigned or not-required."),
		st("update-available", anyStr, "The digest the image's tag points at now, shown when it differs from the pinned one."),
		st("update-check-error", schema.FromNetwork(anyStr), "Why the last check of the tag failed. Only checked with update-policy notify or auto."),
		st("update-health-wait-until", schema.Time, "With update-policy auto: the time by which a new image must be healthy, or it is reverted."),
		st("update-reverted", anyStr, "With update-policy auto: why the last update was reverted. That digest is not taken again."),
		st("pid", schema.ID, "The process id, on the host, of the container's first process."),
		st("restarts", anyStr, "Restarts by the manager since the last start."),
		st("last-exit-code", anyStr, "The exit status of the last run."),
		st("last-exit-reason", anyStr, "How the last run ended: exit (it stopped itself), signal, oom-killed (out of memory at memory-max) or health (stopped by health-action)."),
		st("health", anyStr, "The health check result: none (no check configured), starting, healthy or unhealthy."),
		st("health-since", schema.Time, "When health last changed."), st("health-last-output", schema.FromNetwork(anyStr), "What the last health check printed, cut short if long."),
		st("cpu-usage", anyStr, "Total CPU time used, in microseconds."), st("cpu-throttled", anyStr, "Total time its processes were held back by cpu-max, in microseconds."),
		st("memory-current", schema.Gauge("bytes"), "Memory in use now, in bytes."), st("memory-max", anyStr, "The memory limit the kernel is enforcing now."), st("memory-peak", schema.Gauge("bytes"), "The most memory used since it started, in bytes."),
		st("oom-kills", anyStr, "Times the kernel killed a process in it for running out of memory."), st("pids-current", anyStr, "Processes and threads running in it now."),
		st("io-read-bytes", schema.Counter("bytes"), "Bytes it has read from block devices."), st("io-write-bytes", schema.Counter("bytes"), "Bytes it has written to block devices."),
		st("root-used", anyStr, "Space its root filesystem clone uses, from ZFS."),
		st("network-name", anyStr, "The /container/network it is attached to."), st("zone", anyStr, "The firewall zone of that network's bridge."),
		st("address", anyStr, "Every IPv4 address in the container's own network now, read inside the container: its eth0's and those of any interface it made itself."), st("address6", anyStr, "The IPv6 addresses on its eth0 now, read inside the container."),
		st("veth-interface", anyStr, "The name of the host end of its virtual ethernet pair."),
		st("rx-bytes", schema.Counter("bytes"), "Bytes it has received."), st("tx-bytes", schema.Counter("bytes"), "Bytes it has sent."),
		st("capabilities-effective", anyStr, "The capabilities its first process holds now (CapEff)."), st("capabilities-bounding", anyStr, "The most capabilities its processes can ever hold (CapBnd)."),
		st("no-new-privileges-effective", anyStr, "Whether the kernel has no-new-privileges on for its first process."),
		st("seccomp-mode", anyStr, "The seccomp mode of its first process, as the kernel reports it: filter when a profile applies."),
		st("uid-map", anyStr, "How user ids inside map to host ids: inside start, host start, count."), st("gid-map", anyStr, "How group ids inside map to host ids: inside start, host start, count."),
		st("privilege-mismatch", anyList, "Where what the kernel shows differs from the privileges configured, such as extra capabilities. Should be empty."),
	},
	Actions: []schema.Action{
		{Primary: true, Name: "start", Scope: schema.ScopeRow, Help: "Start it, ending any hold left by a manual stop."},
		{Name: "stop", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Send stop-signal, wait stop-timeout, then kill it. It stays stopped, with no automatic restart, until start."},
		{Name: "restart", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Stop it, then start it again."},
		{Name: "logs", Needs: "read", Also: []schema.Need{{Perm: "backup-secrets"}}, ReadOnly: true, Audited: true, Shows: schema.ShowsTable, ShowsKey: "recent-logs", Columns: []string{"time", "stream", "text"}, Scope: schema.ScopeRow, Help: "Show its most recent output: the last lines of what the box keeps for it (log-buffer lines at most). It does not follow new output: run it again for the lines since.", Args: []schema.Field{arg("lines", schema.Int(1, 10000), 50, "How many of the most recent lines to show. 50 if unset.")}},
		{Name: "update", Run: schema.RunJob, Cancel: true, Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Pull the reference's tag, verify it, and write the new digest into the candidate, for the preview.", Args: []schema.Field{candArg}},
		{Name: "publish", Scope: schema.ScopeRow, Help: "Write a dest-nat and a /firewall/rule for one port into the candidate, commented with the container's name. They're ordinary rows from then on.", Args: []schema.Field{
			reqArg("protocol", schema.Enum("tcp", "udp"), "tcp or udp."),
			reqArg("port", schema.Int(1, 65535), "The port the container listens on."),
			arg("external-port", schema.Int(1, 65535), nil, "The port reached from outside, in the destination NAT. Unset is port."),
			reqArg("from-zone", schema.String(64).Suggesting("/firewall/zone", "name"), "The firewall zone whose hosts may reach it."),
			arg("family", schema.Enum("ipv4", "ipv6", "both"), "both", "Which of the container's addresses to publish: ipv4, ipv6 or both. both if unset."),
			candArg,
		}},
	},
}

// Image is one image in the local store.
var Image = schema.Object{
	Path: ImagePath, Title: "Container images", Kind: schema.Collection, Key: "digest",
	Help: "Images by digest. A row is config: the commit adding it doesn't pull. pull and load fetch an image into the store and write its row into the candidate.",
	Fields: []schema.Field{
		req("digest", Digest, live, general, "The image's sha256 digest (its manifest or index), which containers pin."),
		req("reference", Reference, live, general, "registry/repo[:tag], from a listed /container/registry."),
		f("source", schema.Enum("registry", "upload"), "registry", live, general, "Where the image came from: registry (pulled) or upload (loaded from a file with load, for a box with no registry access)."),
	},
	Status: []schema.StatusField{
		st("state", schema.StateWords("missing=error,pulling=info,verifying=info,unpacking=info,ready=ok,failed=error"), "missing (row exists, image not in the store), pulling, verifying, unpacking, ready or failed."),
		st("platform-digest", anyStr, "The digest of the linux/amd64 manifest actually used, when digest names a multi-platform index."),
		st("size", schema.Gauge("bytes"), "The image's compressed size, in bytes."), st("unpacked-size", schema.Gauge("bytes"), "Its size once unpacked, in bytes."), st("size-on-disk", schema.Gauge("bytes"), "Space it uses in the store, from ZFS, in bytes."),
		st("architecture", anyStr, "The CPU architecture the image is built for."),
		st("signature-state", schema.StateWords("verified=ok,unsigned=off,invalid=error,not-required=off"), "verified, unsigned, invalid or not-required (the registry's signature-policy does not ask for one)."),
		st("signed-by", anyStr, "The fingerprint of the registry's trusted-key that verified the signature."),
		st("pulled-at", schema.Time, "When the image was pulled or loaded."), st("used-by", anyList, "The containers that use it."),
		st("xattrs-dropped", schema.JSON(4096), "Extended file attributes in the image that were not kept when unpacking, counted by kind."),
		st("image-config", schema.JSON(1<<16), "The image's own Entrypoint, Cmd, User and ExposedPorts, shown for information. A container's command, args and user override them."),
		st("last-error", schema.FromNetwork(anyStr), "Why the last pull, load or check failed."),
	},
	Actions: []schema.Action{
		{Name: "pull", Run: schema.RunJob, Cancel: true, Scope: schema.ScopeObject, Help: "Resolve the reference, verify the signature and then each layer's digest, unpack, and write the row into the candidate. Starts nothing.", Args: []schema.Field{
			reqArg("reference", Reference, "The image to fetch: registry/repo[:tag] or registry/repo@sha256:..., on a registry in /container/registry."),
			candArg,
		}},
		{Name: "load", Run: schema.RunJob, Cancel: true, Scope: schema.ScopeObject, Help: "The same, from an uploaded OCI layout tar, which must carry the image's signature.", Args: []schema.Field{
			reqArg("file", schema.String(4096), "The path of the uploaded tar, under the upload directory."),
			reqArg("reference", Reference, "The reference to record it under. That registry's signature policy applies."),
			candArg,
		}},
		{Name: "verify", Scope: schema.ScopeRow, Help: "Check that the image is still in the store and that its registry still serves it with a signature one of the registry's trusted keys makes, and show the result."},
		{Name: "remove", Impact: schema.ImpactDestroys, Scope: schema.ScopeRow, Help: "Delete the image from the store, destroying its dataset. Refused while a container uses it."},
	},
}

// Network is a container attachment point: a bridge in a zone.
var Network = schema.Object{
	Path: NetworkPath, Title: "Container networks", Kind: schema.Collection, Key: "name",
	Help: "Where containers attach: an existing /interface/bridge in a firewall zone. The runtime never makes or changes a zone or a rule.",
	Fields: []schema.Field{
		req("name", schema.String(64), live, general, "The network's name, which a container's network field names."),
		req("interface", schema.IfName, restart, general, "The bridge in /interface/bridge to attach containers to. The bridge's own addresses are the containers' gateways, and its zone decides what they may reach."),
		f("isolate", schema.Bool, true, live, general, "Isolate the containers' bridge ports, so containers on this network reach the gateway but not each other at L2. Turning it off lets them talk with no firewall rule, and warns."),
		f("vlan", schema.Int(1, 4094), nil, restart, general, "The VLAN (1 to 4094) the containers' host ends belong to, untagged, on a bridge with VLAN filtering. Unset leaves them on the bridge's default."),
		f("force-physical-port", schema.Bool, false, live, general, "Allow a bridge that has physical ports of its own, which lets container traffic leave at L2 past the firewall. Warns."),
	},
	Status: []schema.StatusField{
		st("zone", anyStr, "The firewall zone of the bridge."),
		st("gateway", schema.List(schema.InterfaceAddress, 64), "The bridge's IPv4 addresses, which containers use as their gateway."),
		st("gateway6", schema.List(schema.InterfaceAddress, 64), "The bridge's IPv6 addresses, link-local included, which containers use as their gateway."),
		st("mtu-effective", anyStr, "The bridge's MTU, which the containers' host ends follow."),
		st("attached", schema.JSON(1<<20), "The containers attached now: each one's name, host end and addresses."),
	},
}

// Mount is one writable or persistent mount.
var Mount = schema.Object{
	Path: MountPath, Title: "Container mounts", Kind: schema.Collection,
	Help: "Writable or persistent storage for one container: a ZFS dataset of its own, or a tmpfs.",
	Fields: []schema.Field{
		req("container", schema.Ref(Path), restart, general, "The container."),
		req("name", schema.Label, live, general, "The mount's name, for display. The dataset is named by the row's id, so renaming does not move data."),
		req("destination", AbsPath, restart, general, "The absolute path inside the container where it is mounted."),
		f("type", schema.Enum("dataset", "tmpfs"), "dataset", restart, general, "dataset is a ZFS dataset of its own, kept across restarts. tmpfs is memory-backed and lost when the container stops."),
		{Name: "quota", Type: schema.Size(1<<20, 1<<50), Default: 1 << 30, Impact: live, Group: "Dataset", When: &schema.When{Field: "type", Is: []any{"dataset"}}, Help: "The most space the dataset may use, snapshots excluded (ZFS refquota)."},
		{Name: "reservation", Type: schema.Size(1<<20, 1<<50), Impact: live, Group: "Dataset", When: &schema.When{Field: "type", Is: []any{"dataset"}}, Help: "Space set aside for the dataset so the pool cannot run out under it (ZFS refreservation). Unset reserves none."},
		f("read-only", schema.Bool, false, restart, general, "Mount it read-only inside the container."),
		f("noexec", schema.Bool, true, restart, general, "Forbid running programs from it: mounted noexec, and ZFS exec is off."),
		{Name: "tmpfs-size", Type: schema.Size(1<<20, 1<<34), Default: 16 << 20, Impact: restart, Group: "tmpfs", When: &schema.When{Field: "type", Is: []any{"tmpfs"}}, Help: "The tmpfs size. What it holds counts against the container's memory-max."},
		f("owner", Owner, nil, live, general, "The uid:gid that owns its top directory when the dataset is first made, inside the container's id range. Unset is the container's user. Applies only at creation."),
		f("mode", Mode, "0755", live, general, "The permission mode of its top directory when the dataset is first made. Applies only at creation."),
		{Name: "compression", Type: schema.Enum("inherit", "none", "lz4", "zstd"), Default: "inherit", Impact: live, Group: "Dataset", When: &schema.When{Field: "type", Is: []any{"dataset"}}, Help: "ZFS compression for the dataset. inherit takes the pool's."},
		{Name: "recordsize", Type: schema.Size(4096, 1<<20), Impact: live, Group: "Dataset", When: &schema.When{Field: "type", Is: []any{"dataset"}}, Help: "ZFS recordsize in bytes, such as 16K for a database. Unset inherits the pool's."},
		f("keep-on-remove", schema.Bool, true, live, general, "Keep the dataset (and its data) when this row is removed. It is then listed in orphan-datasets of /container/settings until the destroy action removes it. Off destroys it once the commit that removed this row is final: not while a confirm timer is running, so a revert finds it whole. A mount row that is only disabled is not removed, and keeps its dataset. Changing the type to tmpfs leaves the dataset as a removal does: it is kept, or destroyed once the commit is final, when keep-on-remove is off. Removing a mount row restarts a running container."),
	},
	Status: []schema.StatusField{
		st("dataset", anyStr, "The ZFS dataset behind this mount."), st("used", anyStr, "Space the dataset uses, from ZFS."),
		st("quota-used-percent", anyStr, "How much of the quota is used, in percent. Nothing is raised as it fills: read it, or watch the pool."),
	},
	Actions: []schema.Action{
		{Name: "destroy", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Destroy a kept dataset whose row has gone. Can't be undone.", Args: []schema.Field{
			reqArg("dataset", schema.String(256), "The orphaned dataset to destroy, exactly as orphan-datasets of /container/settings shows it."),
		}},
	},
}

// Env is one environment variable.
var Env = schema.Object{
	Path: EnvPath, Title: "Container environment", Kind: schema.Collection,
	Help: "Environment variables for one container. A secret is write-only and never a value in config.",
	Fields: []schema.Field{
		req("container", schema.Ref(Path), restart, general, "The container this variable is set for."),
		req("name", EnvName, restart, general, "The variable's name, as the program sees it."),
		f("value", schema.String(32768), nil, restart, general, "A value that isn't secret. Shown in reads, exports and the commit log."),
		f("secret", schema.Secret, nil, restart, general, "Write-only. Config and the commit log hold only its reference."),
		f("delivery", schema.Enum("file", "env"), "file", restart, general, "For secret: file is /run/secrets/<name> on a private tmpfs with <name>_FILE in the environment. env puts it in the environment, where /proc and child processes can read it."),
		f("not-secret", schema.Bool, false, live, general, "This value isn't a secret, whatever its name says."),
	},
	Status: []schema.StatusField{
		st("secret-is-set", anyStr, "Whether a secret value is stored. The value itself is never shown."),
	},
}

// Registry is a registry images may come from.
var Registry = schema.Object{
	Path: RegistryPath, Title: "Container registries", Kind: schema.Collection, Key: "name",
	Help: "Where images may come from, and the keys their signatures must be by. No row means no pull.",
	Fields: []schema.Field{
		req("name", schema.String(64), live, general, "The registry's name."),
		req("host", RegistryHost, live, general, "Host name, with an optional port."),
		f("repository-prefix", schema.Matching(255, `^[a-z0-9][a-z0-9._/-]*$`, "must be a repository path prefix, such as apps/"), nil, live, general, "Only repositories under this path prefix, such as apps/, may be pulled from this registry. Unset allows all."),
		f("username", schema.String(255), nil, live, "Authentication", "The user name to log in to the registry with, for token or basic authentication."),
		f("password", schema.Secret, nil, live, "Authentication", "The registry password or access token. Write-only: it is never shown again."),
		f("auth-hosts", schema.Set(Hostname, 8), nil, live, "Authentication", "Other hosts the registry may name as its token server. Any host not listed here is refused."),
		f("signature-policy", schema.Enum("require", "warn", "none"), "require", live, "Signatures", "require refuses an image whose signature does not verify. warn pulls it with a warning. none checks nothing and needs force-no-signature."),
		f("force-no-signature", schema.Bool, false, live, "Signatures", "Allow signature-policy=none, which runs images with no signature check. Warns on every commit."),
		f("trusted-key", schema.Set(PublicKey, 16), nil, live, "Signatures", "Public keys images must be signed by: ECDSA P-256 or Ed25519, as PEM or base64 DER. List the old and new key together while rotating."),
		// /system/certificate is each box's own, so a name for one of its rows stays on the box that set it: it
		// is NodeSpecific and never blocks replication. ca-pem is the same CA by its content, which replicates.
		node(f("ca-certificate", schema.Ref("/system/certificate"), nil, live, "Transport", "The /system/certificate CA that a private registry's certificate must chain to. It stays on this box, so on a pair each box names its own; ca-pem gives the CA by content for both. Unset, with no ca-pem, uses the system's certificate authorities.")),
		f("ca-pem", schema.Text(1<<16), nil, live, "Transport", "The CA that a private registry's certificate must chain to, as PEM. A CA holds no key, so it is shared with the other box of a pair. Set this or ca-certificate, not both."),
		f("pull-timeout", schema.Duration(10*time.Second, 6*time.Hour), "600s", live, "Limits", "The longest a whole pull may take."),
		f("max-image-size", schema.Size(1<<20, 1<<44), 2<<30, live, "Limits", "The largest image allowed, by the manifest's compressed sizes. A bigger image is refused before download."),
		f("fetch-memory-max", schema.Size(8<<20, 1<<34), 128<<20, live, "Limits", "memory.max on the cgroup of the process that downloads this registry's images, one for each pull, with no swap. A pull that passes it is stopped and fails saying so."),
		f("max-unpacked-size", schema.Size(1<<20, 1<<46), 4<<30, live, "Limits", "The largest unpacked size allowed. The count runs during unpacking, which stops and removes the dataset if the limit is passed."),
	},
	Status: []schema.StatusField{
		st("last-contact", schema.Time, "When the registry was last reached."), st("last-error", schema.FromNetwork(anyStr), "Why the last contact or pull failed. A pull refused for size says which limit it passed."),
		st("password-is-set", anyStr, "Whether a password is stored. It is never shown."),
		st("key-fingerprints", anyList, "The SHA-256 fingerprint of each trusted-key's DER encoding."),
		st("pull-limit", anyStr, "The registry's rate-limit headers from the last response, if it sent any."),
	},
	Actions: []schema.Action{
		{Name: "test", Scope: schema.ScopeRow, Help: "Connect to the registry and authenticate, and show the error if it fails. Changes nothing."},
	},
}

// Validation is set here, as it reads defaults through a registry of these same objects.
func init() {
	Settings.Validate = validateSettings
	Container.Validate = validateContainer
	Image.Validate = validateImage
	Network.Validate = validateNetwork
	Mount.Validate = validateMount
	Env.Validate = validateEnv
	Registry.Validate = validateRegistry
}

// Objects returns the containers component's objects.
func Objects() []*schema.Object {
	return []*schema.Object{&Settings, &Container, &Image, &Network, &Mount, &Env, &Registry}
}
