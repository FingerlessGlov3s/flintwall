---
title: "Containers"
description: "A container: an OCI image run by crun in its own namespaces and cgroup, attached to a firewall zone through a /container/network."
object: "/container"
generated: true
---

Path: `/container`

A container: an OCI image run by crun in its own namespaces and cgroup, attached to a firewall zone through a /container/network.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | label, 1 to 63 characters |  | live | **required** The container's name, shown in lists, as its host end's alias and in its log tag. Kernel and ZFS names use the row's id, so a rename restarts nothing. |
| `image` | text, up to 600 characters |  | restart | **required** registry/repo[:tag]@sha256:..., always with a digest, which a /container/image row must have. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Process {#group-process}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `command` | list of text, up to 4096 characters, at most 256 |  | restart | The program to run, as a list (program then fixed arguments). Replaces the image's Entrypoint. Unset uses the image's. |
| `args` | list of text, up to 4096 characters, at most 256 |  | restart | The arguments given to the program, as a list. Replaces the image's Cmd. Unset uses the image's. |
| `workdir` | text, up to 1024 characters |  | restart | The directory the program starts in. Replaces the image's WorkingDir, which is / if the image has none. |
| `hostname` | label, 1 to 63 characters |  | restart | The container's host name. Unset is its name. |

### Network {#group-network}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `network` | reference to `/container/network` |  | restart | The /container/network it's attached to. Unset is loopback only. |
| `address` | IPv4 address |  | restart | Its IPv4 address, in the network's subnet. Static, so a rule can name it. |
| `address6` | text, up to 64 characters |  | restart | Its IPv6 address, or a host part such as ::10 that follows the bridge's prefix. A rule names a following one by a dynamic-ipv6-host alias on the bridge. |
| `mac-address` | MAC address |  | restart | The MAC address of its eth0. Unset is a locally administered one made from the row's id. |
| `dns` | list of address, at most 3 |  | restart | Name servers written to its /etc/resolv.conf. Unset is the bridge's addresses, which /ip/dns/access must allow. |
| `dns-search` | list of text, up to 253 characters, at most 6 |  | restart | Search domains in its /etc/resolv.conf. |
| `extra-hosts` | list of text, up to 320 characters, at most 64 |  | restart | Lines added to its /etc/hosts, each as name=address. |
| `sysctl` | list of text, up to 128 characters, at most 16 |  | restart | Kernel settings inside the container, each as key=value. Only the namespaced keys on the allow-list are accepted. |

### Storage {#group-storage}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `read-only-root` | yes or no | `true` | restart | Mount the root filesystem read-only. Anything it must write goes to /container/mount rows or the /tmp tmpfs. |
| `tmpfs-tmp` | size, 0 to 4294967296 bytes | `16777216` | restart | A noexec, nosuid, nodev tmpfs on /tmp of this size. 0 is none. Counts against memory-max. |
| `root-quota` | size, 16777216 to 17592186044416 bytes | `1073741824` | live | The most space the container's root filesystem clone may use (ZFS refquota). Applies without a restart. |

### Isolation {#group-isolation}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `user` | text, up to 21 characters |  | restart | The user (uid, or uid:gid) the program runs as inside the container. Unset is the image's User, a number or a name in the image's own /etc/passwd. With userns=none, a uid with no gid runs in group 0, the host's root group, and needs allow-root. |
| `allow-root` | yes or no | `false` | restart | Allow running as uid 0 or group 0 with userns=none, where they are the host's root user and root group. Dangerous: only for a container you fully trust. |
| `additional-groups` | list of int, 0 to 65535, no repeats, at most 32 |  | restart | Extra group ids (gids) the program also belongs to, inside the container. |
| `userns` | one of none, auto | `auto` | restart | auto gives the container its own range of 65,536 ids above every host range. none shares the host's ids. |
| `capabilities` | list of one of CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER, CAP_FSETID, CAP_KILL, CAP_SETGID, CAP_SETUID, CAP_SETPCAP, CAP_LINUX_IMMUTABLE, CAP_NET_BIND_SERVICE, CAP_NET_BROADCAST, CAP_NET_ADMIN, CAP_NET_RAW, CAP_IPC_LOCK, CAP_IPC_OWNER, CAP_SYS_MODULE, CAP_SYS_RAWIO, CAP_SYS_CHROOT, CAP_SYS_PTRACE, CAP_SYS_PACCT, CAP_SYS_ADMIN, CAP_SYS_BOOT, CAP_SYS_NICE, CAP_SYS_RESOURCE, CAP_SYS_TIME, CAP_SYS_TTY_CONFIG, CAP_MKNOD, CAP_LEASE, CAP_AUDIT_WRITE, CAP_AUDIT_CONTROL, CAP_SETFCAP, CAP_MAC_OVERRIDE, CAP_MAC_ADMIN, CAP_SYSLOG, CAP_WAKE_ALARM, CAP_BLOCK_SUSPEND, CAP_AUDIT_READ, CAP_PERFMON, CAP_BPF, CAP_CHECKPOINT_RESTORE, no repeats, at most 41 |  | restart | Linux capabilities to give it. Every capability is dropped first, in all five sets, and only these are added back. |
| `force-capability` | yes or no | `false` | restart | Allow a capability that validation would refuse, such as a dangerous one, with a warning. |
| `no-new-privileges` | yes or no | `true` | restart | Stop any process in the container gaining privileges through exec, such as setuid programs. |
| `seccomp` | one of default, unconfined | `default` | restart | The system-call filter. default is the component's allow-list. unconfined applies no filter and needs force-unconfined. |
| `force-unconfined` | yes or no | `false` | restart | Allow seccomp=unconfined, which removes the system-call filter. Warns. |

### Limits {#group-limits}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `cpu-max` | text, up to 10 characters | `1` | live | The most CPU it may use, in CPUs (1 is one full core, 0.5 half) over a 100 ms period. Bounded by total-cpu-max. |
| `cpu-weight` | int, 1 to 10000 | `100` | live | Its share of the CPU when containers compete, against 100 for the default. Higher gets more. |
| `cpu-set` | text, up to 128 characters |  | live | CPUs it may run on, such as 2-3, to keep off the cores taking NIC interrupts. |
| `memory-max` | size, 4194304 to 17592186044416 bytes | `268435456` | live | The most memory it may use, in bytes. Above it the kernel's out-of-memory killer acts inside the container. |
| `memory-high` | size, 4194304 to 17592186044416 bytes |  | live | A soft memory limit: above it the container is slowed and its memory reclaimed, before memory-max is reached. Must be below memory-max. Unset is none. |
| `memory-low` | size, 0 to 17592186044416 bytes |  | live | Memory the kernel protects from reclaim while the box is short of memory. Unset is none. |
| `memory-swap-max` | size, 0 to 17592186044416 bytes | `0` | live | The most swap it may use. 0 is no swap. |
| `oom-group` | yes or no | `true` | live | When the out-of-memory killer acts, kill every process in the container together, never just part of it. |
| `oom-score-adj` | int, -1000 to 1000 | `500` | restart | How eagerly the kernel picks its processes to kill when the box is out of memory, from -1000 to 1000. Positive, so a container goes before the control plane. |
| `pids-max` | int, 1 to 65536 | `256` | live | The most processes and threads it may run at once. |
| `nofile` | int, 64 to 1048576 | `1024` | restart | The soft limit on open files per process (RLIMIT_NOFILE). |
| `nofile-hard` | int, 64 to 1048576 | `4096` | restart | The hard limit on open files per process, which a program may not raise past. |
| `io-weight` | int, 1 to 10000 |  | live | Its share of disk I/O when containers compete, 1 to 10000. Written to io.weight where the kernel has the io cost controller, else to io.bfq.weight (capped at 1000), which only disks using the bfq scheduler honour; with neither file nothing enforces it. Unset is the kernel's default. |

### Lifecycle {#group-lifecycle}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `start-on-boot` | yes or no | `true` | live | Start it when the box boots, once the firewall and interfaces are up. |
| `restart-policy` | one of no, on-failure, always | `on-failure` | live | When the manager starts it again after it ends: no never, on-failure only after a non-zero exit or a kill, always every time. A manual stop always holds until start. |
| `restart-max` | int, 0 to 1000 | `5` | live | How many restarts in a row are tried before the state becomes failed, with an event. 0 is unlimited, and warns. |
| `restart-backoff` | duration, 1s to 1h | `1s` | live | The first wait before a restart, doubling after each failed start up to restart-backoff-max, so a crash loop can't spin. |
| `restart-backoff-max` | duration, 1s to 1h | `1m` | live | The longest wait between restarts. |
| `stop-signal` | one of SIGTERM, SIGINT, SIGQUIT, SIGHUP, SIGUSR1, SIGUSR2, SIGWINCH, SIGPWR | `SIGTERM` | live | The signal sent to ask it to stop. It is killed with SIGKILL if still running after stop-timeout. |
| `stop-timeout` | duration, 1s to 1h | `10s` | live | How long after stop-signal before SIGKILL. A container whose first process ignores that signal (a plain sleep, a shell) always takes the whole time to stop, and so costs it as downtime when a pair fails over; one that handles the signal stops at once. |

### Health {#group-health}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `health-probe` | one of exec, tcp | `exec` | live | exec runs health-command inside. tcp connects from the box to health-port, needing no tool in the image. |
| `health-command` | list of text, up to 4096 characters, at most 64 |  | live | For exec: the command run inside the container, as a list. It is healthy when it exits 0. Empty means no check. |
| `health-port` | int, 1 to 65535 |  | live | For tcp: the port connected to, on address, or on address6 if there is no address. |
| `health-interval` | duration, 1s to 1h | `30s` | live | How often the check runs. |
| `health-timeout` | duration, 1s to 1h | `5s` | live | How long a check may take before it counts as failed. |
| `health-retries` | int, 1 to 100 | `3` | live | Failed checks in a row before the container is marked unhealthy. |
| `health-start-period` | duration, 0s to 1h | `30s` | live | Failed checks in this time after a start do not count, to let it start up. |
| `health-action` | one of none, restart, stop | `none` | live | What happens when it becomes unhealthy: none only reports it, restart restarts it, stop stops it. |

### Logging {#group-logging}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `log-target` | one of system, none | `system` | live | Where its output goes: system is the system log, under topic container, and none discards it. |
| `log-tag` | text, up to 64 characters |  | live | The syslog tag, set by the shim, never by the container. Unset is container/\<name>. |
| `syslog-facility` | one of daemon, user, local0, local1, local2, local3, local4, local5, local6, local7 | `daemon` | live | The syslog facility of its log lines. |
| `log-rate-limit` | int, 0 to 100000 count/s | `100` | live | Lines a second. More are dropped and counted. 0 is off. |
| `log-max-line` | size, 256 to 1048576 bytes | `8192` | live | The longest log line, in bytes. Longer lines are split. Control characters are escaped. |
| `log-buffer` | int, 0 to 10000 | `200` | live | How many recent lines are kept for the logs action. |

### Updates {#group-updates}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `update-policy` | one of manual, notify, auto | `manual` | live | manual: the digest changes only by commit. notify: an event when the tag moves. auto: a commit as a system user on the config primary, reverted if not healthy within update-health-wait. |
| `update-check-interval` | duration, 1h to 30d | `1d` | live | How often the image's tag is checked for a new digest, with update-policy notify or auto. |
| `update-health-wait` | duration, 10s to 1h | `2m` | live | With update-policy auto: the new image is reverted if it is not healthy within this. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | created, starting, running, unhealthy, stopping, stopped, held, failed, image-missing, incompatible or disabled. |
| `started-at` | time | When the current run started. |
| `exited-at` | time | When it last stopped. |
| `uptime` | timespan | How long the current run has been going. Left out while it is not running. |
| `next-restart-at` | time | When the next restart will happen, while it waits after a failed run. |
| `image-reference` | text, up to 65536 characters | The image reference it was started from. |
| `image-digest` | text, up to 65536 characters | The digest of the image that is running, which can differ from the configured image until a restart. |
| `image-signature` | text, up to 65536 characters | The signature state of the image that is running: verified, unsigned or not-required. |
| `update-available` | text, up to 65536 characters | The digest the image's tag points at now, shown when it differs from the pinned one. |
| `update-check-error` | text, up to 65536 characters | Why the last check of the tag failed. Only checked with update-policy notify or auto. |
| `update-health-wait-until` | time | With update-policy auto: the time by which a new image must be healthy, or it is reverted. |
| `update-reverted` | text, up to 65536 characters | With update-policy auto: why the last update was reverted. That digest is not taken again. |
| `pid` | id | The process id, on the host, of the container's first process. |
| `restarts` | text, up to 65536 characters | Restarts by the manager since the last start. |
| `last-exit-code` | text, up to 65536 characters | The exit status of the last run. |
| `last-exit-reason` | text, up to 65536 characters | How the last run ended: exit (it stopped itself), signal, oom-killed (out of memory at memory-max) or health (stopped by health-action). |
| `health` | text, up to 65536 characters | The health check result: none (no check configured), starting, healthy or unhealthy. |
| `health-since` | time | When health last changed. |
| `health-last-output` | text, up to 65536 characters | What the last health check printed, cut short if long. |
| `cpu-usage` | text, up to 65536 characters | Total CPU time used, in microseconds. |
| `cpu-throttled` | text, up to 65536 characters | Total time its processes were held back by cpu-max, in microseconds. |
| `memory-current` | gauge | Memory in use now, in bytes. |
| `memory-max` | text, up to 65536 characters | The memory limit the kernel is enforcing now. |
| `memory-peak` | gauge | The most memory used since it started, in bytes. |
| `oom-kills` | text, up to 65536 characters | Times the kernel killed a process in it for running out of memory. |
| `pids-current` | text, up to 65536 characters | Processes and threads running in it now. |
| `io-read-bytes` | counter | Bytes it has read from block devices. |
| `io-write-bytes` | counter | Bytes it has written to block devices. |
| `root-used` | text, up to 65536 characters | Space its root filesystem clone uses, from ZFS. |
| `network-name` | text, up to 65536 characters | The /container/network it is attached to. |
| `zone` | text, up to 65536 characters | The firewall zone of that network's bridge. |
| `address` | text, up to 65536 characters | Every IPv4 address in the container's own network now, read inside the container: its eth0's and those of any interface it made itself. |
| `address6` | text, up to 65536 characters | The IPv6 addresses on its eth0 now, read inside the container. |
| `veth-interface` | text, up to 65536 characters | The name of the host end of its virtual ethernet pair. |
| `rx-bytes` | counter | Bytes it has received. |
| `tx-bytes` | counter | Bytes it has sent. |
| `capabilities-effective` | text, up to 65536 characters | The capabilities its first process holds now (CapEff). |
| `capabilities-bounding` | text, up to 65536 characters | The most capabilities its processes can ever hold (CapBnd). |
| `no-new-privileges-effective` | text, up to 65536 characters | Whether the kernel has no-new-privileges on for its first process. |
| `seccomp-mode` | text, up to 65536 characters | The seccomp mode of its first process, as the kernel reports it: filter when a profile applies. |
| `uid-map` | text, up to 65536 characters | How user ids inside map to host ids: inside start, host start, count. |
| `gid-map` | text, up to 65536 characters | How group ids inside map to host ids: inside start, host start, count. |
| `privilege-mismatch` | list of text, up to 65536 characters | Where what the kernel shows differs from the privileges configured, such as extra capabilities. Should be empty. |

## Actions

### `start` {#action-start}

Start it, ending any hold left by a manual stop.

### `stop` {#action-stop}

Send stop-signal, wait stop-timeout, then kill it. It stays stopped, with no automatic restart, until start.

### `restart` {#action-restart}

Stop it, then start it again.

### `logs` {#action-logs}

Show its most recent output: the last lines of what the box keeps for it (log-buffer lines at most). It does not follow new output: run it again for the lines since.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `lines` | int, 1 to 10000 | `50` | live | How many of the most recent lines to show. 50 if unset. |

### `update` {#action-update}

Pull the reference's tag, verify it, and write the new digest into the candidate, for the preview.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | The candidate configuration to write the changes into. Nothing changes until it is committed. |

### `publish` {#action-publish}

Write a dest-nat and a /firewall/rule for one port into the candidate, commented with the container's name. They're ordinary rows from then on.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `protocol` | one of tcp, udp |  | live | **required** tcp or udp. |
| `port` | int, 1 to 65535 |  | live | **required** The port the container listens on. |
| `external-port` | int, 1 to 65535 |  | live | The port reached from outside, in the destination NAT. Unset is port. |
| `from-zone` | text, up to 64 characters |  | live | **required** The firewall zone whose hosts may reach it. |
| `family` | one of ipv4, ipv6, both | `both` | live | Which of the container's addresses to publish: ipv4, ipv6 or both. both if unset. |
| `candidate` | text, up to 64 characters |  | live | The candidate configuration to write the changes into. Nothing changes until it is committed. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/container` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/container` | Stage a new row. |
| `GET` | `/rest/container/{selector}` | Read one row. |
| `PATCH` | `/rest/container/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/container/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/container/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/container/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/container/{selector}/action/start` | Run `start`. |
| `POST` | `/rest/container/{selector}/action/stop` | Run `stop`. |
| `POST` | `/rest/container/{selector}/action/restart` | Run `restart`. |
| `POST` | `/rest/container/{selector}/action/logs` | Run `logs`. |
| `POST` | `/rest/container/{selector}/action/update` | Run `update`. |
| `POST` | `/rest/container/{selector}/action/publish` | Run `publish`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/container/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/container/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/container` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "image": "registry.example.org/apps/tool:1.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/container/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `start` {#rest-action-start}

Takes no arguments: send no body, or `{}`.

#### `stop` {#rest-action-stop}

Takes no arguments: send no body, or `{}`.

#### `restart` {#rest-action-restart}

Takes no arguments: send no body, or `{}`.

#### `logs` {#rest-action-logs}

Every argument is optional; one is shown.

```json
{
  "lines": 1
}
```

#### `update` {#rest-action-update}

Every argument is optional; one is shown.

```json
{
  "candidate": "example"
}
```

#### `publish` {#rest-action-publish}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "protocol": "tcp",
  "port": 1,
  "from-zone": "example"
}
```

