// Package ha declares the HA pair's objects: /system/ha, /system/ha/vrrp, /system/ha/sync and the
// read-only /system/ha/status, with their validation. keepalived and conntrackd are generated from
// them by internal/ha, and the subsystem in internal/recon/ha runs both (settings/ha.md).
package ha

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// Paths of HA's objects.
const (
	Path       = "/system/ha"
	VRRPPath   = "/system/ha/vrrp"
	SyncPath   = "/system/ha/sync"
	StatusPath = "/system/ha/status"
)

// ActiveOnlyPaths are the object types an active-only entry may name (settings/ha.md, What runs on
// the standby).
var ActiveOnlyPaths = []string{
	"/interface/pppoe-client", "/interface/l2tp-client", "/interface/wireguard",
	"/ip/dhcp-client", "/ipv6/dhcp-client", "/ip/dhcp-server", "/ipv6/dhcp-server",
	"/ipv6/nd", "/ip/mdns-relay", "/routing/bgp/peer", "/container",
}

const (
	live    = schema.Live
	flap    = schema.Flap
	restart = schema.Restart
	general = "General"
)

func f(name string, t schema.Type, def any, impact schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Default: def, Impact: impact, Group: group, Help: help}
}

func node(fl schema.Field) schema.Field { fl.NodeSpecific = true; return fl }

// loginHelp is said on every setting and action that pairs the box: a secondary takes its users from the primary.
const loginHelp = " A config secondary takes its users, groups, tokens and keys from the primary, so this needs a group that holds every permission, never an API token, and the current password from a web session."

// login marks a field that pairs the box, moves its config role or its sync link (A-3932, A-3990).
func login(fl schema.Field) schema.Field {
	fl.Guard = schema.GuardLogin
	fl.Help += loginHelp
	return fl
}

// currentPassword is the argument a web session gives to a login-guarded action.
var currentPassword = schema.Field{Name: "current-password", Type: schema.String(256), SecretText: true,
	Help: "Your current password. A web session gives it to pair the box or move its config role; SSH and the console need none."}

func st(name string, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: schema.String(4096), Help: help, Watchable: true}
}

// stT is st with a declared type.
func stT(name string, t schema.Type, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: t, Help: help, Watchable: true}
}

func stList(name string, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: schema.List(schema.String(1024), 0), Help: help, Watchable: true}
}

// ActiveOnlyRef is one active-only entry: an object path from ActiveOnlyPaths, a colon, and a
// row's name, as /interface/pppoe-client:wan.
var ActiveOnlyRef = schema.Canonical(128, func(s string) (string, error) {
	p, name, ok := SplitActiveOnly(s)
	if !ok {
		return "", errors.New("must be <path>:<name>, such as /interface/pppoe-client:wan, with a path from: " + strings.Join(ActiveOnlyPaths, ", "))
	}
	return p + ":" + name, nil
}).WithSample("/interface/pppoe-client:wan")

// SplitActiveOnly reads an active-only entry.
func SplitActiveOnly(s string) (path, name string, ok bool) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return "", "", false
	}
	path, name = s[:i], s[i+1:]
	if name == "" || !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`).MatchString(name) {
		return "", "", false
	}
	for _, p := range ActiveOnlyPaths {
		if p == path {
			return path, name, true
		}
	}
	return "", "", false
}

var fingerprint = schema.Canonical(95, func(s string) (string, error) {
	s = strings.ToLower(strings.ReplaceAll(s, ":", ""))
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(s) {
		return "", errors.New("must be a SHA-256 fingerprint: 64 hex digits, colons allowed")
	}
	return s, nil
}).WithSample("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

var groupName = schema.Matching(32, `^[A-Za-z0-9][A-Za-z0-9_-]*$`, "must be 1 to 32 letters, digits, dashes and underscores")

// The pair as a whole.
var HA = schema.Object{
	Path: Path, Title: "HA", Kind: schema.Singleton,
	Help: "A two-box active/passive pair: VRRP moves the virtual addresses, conntrackd the firewall's state, and the replicator the shared config.",
	Fields: []schema.Field{
		login(f("disabled", schema.Bool, true, restart, general, "Keep the configuration, but don't run it. The HA pair is keepalived (VRRP), conntrackd (connection state sync) and the config replicator: yes means no HA process runs at all. Changing it restarts them.")),
		login(node(f("config-role", schema.Enum("primary", "secondary"), nil, live, general, "Which box takes shared config commits, primary or secondary. It is separate from which box is active in VRRP, and is changed only through promote-config."))),
		login(node(f("peer-certificate", fingerprint, nil, live, general, "The SHA-256 fingerprint of the peer's pinned certificate. Set by the pair action, not by hand."))),
		f("active-only", schema.Set(ActiveOnlyRef, 256), nil, live, general, "Objects that run on the active box only, each as <path>:<name>, such as /interface/pppoe-client:wan. They start when this box takes over and stop when it gives up the active role."),
		f("takeover-gate", schema.Bool, true, live, general, "Drop new forwarded connections while the box is standby, and at takeover until conntrackd has committed the synced connection state, so a flow is not mistaken for a new one."),
		f("failover-hold-down", schema.Int(0, 86400).In("s"), 300, live, "Failover", "Seconds after a check-driven failover during which no further check-driven failover happens, so the pair cannot flap. A manual failover ignores it."),
		f("split-brain-hold", schema.Int(1, 3600).In("s"), 5, live, "Failover", "Seconds both boxes may claim to be active before split-brain-action is taken."),
		f("split-brain-action", schema.Enum("fault-lower", "alarm-only"), "fault-lower", live, "Failover", "What to do when both boxes stay active. fault-lower: the lower-priority box faults itself until the peer stops being active. alarm-only: only raise the alarm. A lower box held in fault is let back by split-brain-settle."),
		f("split-brain-settle", schema.Int(0, 3600).In("s"), 30, live, "Failover", "Seconds the other box must be the one active box, with this one held in fault by a split, before the hold lifts by itself. It doubles each time a split returns soon after. 0 keeps the hold until the other box stops being active."),
		f("witness", schema.Ref("/routing/check"), nil, live, "Failover", "A /routing/check of a third host. A box that can reach neither its peer nor the witness goes to FAULT, which stops an isolated box taking over. Pick a host on the LAN side."),
		f("clock-skew-warn", schema.Int(0, 60000).In("ms"), 1000, live, "Failover", "Milliseconds of clock difference with the peer that raise a warning. 0 is off. A planned failover is refused above ten times this."),
		f("startup-delay", schema.Int(0, 3600).In("s"), 0, flap, "keepalived", "Seconds keepalived waits after starting before its first master election (vrrp_startup_delay)."),
		f("rt-priority", schema.Int(1, 99), nil, flap, "keepalived", "The realtime scheduling priority of the VRRP process, 1 to 99 (vrrp_rt_priority). Unset leaves it at normal scheduling."),
		f("nice", schema.Int(-20, 19), nil, flap, "keepalived", "The nice value of the VRRP process, -20 to 19 (vrrp_priority). Unset leaves it as it is."),
		f("keep-vip-on-stop", schema.Bool, false, restart, "keepalived", "Keep the virtual addresses on this box when keepalived stops, instead of removing them (--dont-release-vrrp)."),
		f("soak-time", schema.Int(0, 86400).In("s"), 900, live, "Updates", "Seconds the updated box runs as active during update-pair, to prove it, before the second box is updated."),
	},
	Actions: []schema.Action{
		{Name: "pair", Run: schema.RunJob, Scope: schema.ScopeObject, Guard: schema.GuardLogin, Help: "Exchange and pin certificates with the peer over the sync link. Give the peer's fingerprint, as its own box shows it, to confirm it." + loginHelp,
			Args: []schema.Field{{Name: "fingerprint", Type: fingerprint, Help: "The peer's fingerprint, as its own box shows it."}, currentPassword}},
		{Name: "unpair", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Stop HA on this box, keep its config as a standalone box's, and remove the peer's pin."},
		{Name: "renew-pair-certificate", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Make a new pair certificate and pin it on the peer. The old one is advice only past its end date: the link trusts the pinned fingerprint and keeps working, so renew before it ends to keep the alarm quiet."},
		{Name: "failover", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Hand the active role to the peer.", Args: []schema.Field{{Name: "force", Type: schema.Bool, Help: "Hand over even if the peer is unhealthy, held or unreachable, which can leave no box active."}}},
		{Name: "clear-failover", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Let this box take over again after failover."},
		{Name: "maintenance", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Hold this box out of the active role until cleared, across reboots.", Args: []schema.Field{{Name: "force", Type: schema.Bool, Help: "Hold this box out even if the peer is held, unhealthy or unreachable, which can leave no box active."}}},
		{Name: "clear-maintenance", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "End the maintenance hold."},
		{Name: "promote-config", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Guard: schema.GuardLogin, Help: "Make this box the config primary, with a new epoch. The other box becomes the secondary and takes its config." + loginHelp,
			Args: []schema.Field{currentPassword}},
		{Name: "resync-config", Run: schema.RunJob, Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Guard: schema.GuardLogin, Help: "Discard this box's shared config and take a snapshot from the primary." + loginHelp,
			Args: []schema.Field{currentPassword}},
		{Name: "update-pair", Run: schema.RunJob, Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Update both boxes one after the other, the standby first, sending the one release file to the peer. From the start until it ends or abort-update, commits are refused on this box, and on the peer while it hears this box, so not while this box reboots for its own update. Dry runs and HA config replication still go through.",
			Args: []schema.Field{{Name: "ack", Type: schema.Set(schema.Enum("no-watchdog", "degraded-pool", "addons-disabled", "encrypted-root"), 4),
				Help: "Acknowledgements for the warnings each box's own preflight raises, given to both boxes' installs. A box with no timer proved by a self-test needs no-watchdog, once; it is kept on each box, as an install on one box keeps it. Without one, a box whose preflight needs it stops the update at its install, and the message names it."}}},
		{Name: "abort-update", Scope: schema.ScopeObject, Help: "Lift the commit freeze and stop update-pair before its next step. What it has already done stays."},
	},
	Validate: validateHA,
}

var tcpStates = []string{"syn-sent", "syn-recv", "established", "fin-wait", "close-wait", "last-ack", "time-wait", "close", "listen"}

// The sync link, conntrackd and the replicator.
var Sync = schema.Object{
	Path: SyncPath, Title: "HA sync", Kind: schema.Singleton,
	Help: "The dedicated sync link: conntrackd's connection state sync, and the replicator's config and runtime streams.",
	Fields: []schema.Field{
		login(f("interface", schema.IfName, nil, restart, general, "The interface of the dedicated sync link between the two boxes. It sits in the built-in zone ha-sync, and must carry no virtual address and not be tracked.")),
		login(node(f("local-address", schema.IP, nil, restart, general, "This box's address on the sync link. Different on each box. Not link-local."))),
		login(node(f("peer-address", schema.IP, nil, restart, general, "The peer's address on the sync link, in the same subnet as local-address. Different on each box."))),
		f("port", schema.Int(1, 65535), 3780, restart, general, "The port conntrackd syncs connection state on: UDP, or the multicast group's."),
		f("sync-mode", schema.Enum("ftfw", "alarm", "notrack-replication"), "ftfw", restart, "conntrackd", "How connection state is synced. ftfw is reliable and the default. alarm resends the whole state periodically. notrack-replication is conntrackd's best-effort NOTRACK mode."),
		f("transport", schema.Enum("udp", "multicast", "tcp"), "udp", restart, "conntrackd", "How the sync messages travel: udp, multicast (needs multicast-group) or tcp. tcp works only with notrack-replication."),
		f("multicast-group", schema.IP, nil, restart, "conntrackd", "The multicast group address, used with transport=multicast."),
		f("checksum", schema.Bool, true, restart, "conntrackd", "Add a checksum to the sync messages, so a corrupted one is dropped."),
		f("conntrack-sync", schema.Bool, true, restart, general, "Run conntrackd to sync connection state. Off gives failover with config sync, but established connections do not survive it."),
		f("config-sync", schema.Bool, true, live, general, "Replicate the shared config from the primary to the secondary. The pair's channel runs either way, for heartbeats, the runtime stream and the checks made at connect."),
		f("config-port", schema.Int(1, 65535), 8731, restart, general, "The TCP port of the config replicator (TLS), listening on local-address only."),
		f("startup-resync", schema.Bool, true, restart, "conntrackd", "Ask the peer for its whole connection state when conntrackd starts (conntrackd StartupResync)."),
		f("commit-timeout", schema.Int(0, 86400).In("s"), nil, restart, "conntrackd", "Seconds conntrackd allows for committing the synced state into the kernel at takeover (CommitTimeout). Unset is automatic."),
		f("purge-timeout", schema.Int(0, 86400).In("s"), 60, restart, "conntrackd", "Seconds after which conntrackd removes an entry it has not heard about again (PurgeTimeout)."),
		f("ignore-protocol", schema.Set(schema.Enum("tcp", "udp", "icmp", "ipv6-icmp", "sctp", "dccp", "udplite", "gre"), 8), nil, restart, "Filter", "Protocols whose connections are not synced."),
		f("ignore-address", schema.Set(schema.HostAddress, 256), nil, restart, "Filter", "Addresses whose connections aren't synced, beside the automatic list. Never a VIP."),
		f("filter-state", schema.Set(schema.Enum(tcpStates...), 9), nil, restart, "Filter", "TCP states synced. Empty is every state."),
		f("filter-location", schema.Enum("kernel", "userspace"), "kernel", restart, "Filter", "Where the sync filter runs: in the kernel, which is cheaper, or in conntrackd."),
		f("expectation-sync", schema.Enum("auto", "yes", "no"), "auto", restart, "conntrackd", "Which connection-helper expectations (such as FTP data channels) are synced. auto: those of the helpers /firewall/helper rows use. yes: all helpers. no: none."),
		f("tcp-window-tracking", schema.Bool, false, restart, "conntrackd", "Sync TCP window tracking state too (conntrackd TCPWindowTracking). Off means flows recovered after failover are accepted liberally, with no sequence checks."),
		f("disable-external-cache", schema.Bool, false, restart, "conntrackd", "Put synced entries into the kernel at once, so there is no commit step at takeover (conntrackd DisableExternalCache). ftfw only."),
		f("disable-internal-cache", schema.Bool, false, restart, "conntrackd", "Do not keep conntrackd's own copy of this box's state (conntrackd DisableInternalCache). notrack-replication only."),
		f("resend-queue-size", schema.Int(1, 16777216).In("count"), 131072, restart, "conntrackd", "How many unacknowledged messages ftfw keeps for resending (conntrackd ResendQueueSize)."),
		f("ack-window", schema.Int(1, 65535).In("count"), 300, restart, "conntrackd", "How many messages ftfw sends before it expects an acknowledgement (conntrackd ACKWindowSize)."),
		f("refresh-time", schema.Int(1, 86400).In("s"), nil, restart, "conntrackd", "With alarm: seconds between resends of the whole state (conntrackd RefreshTime)."),
		f("cache-timeout", schema.Int(1, 86400).In("s"), nil, restart, "conntrackd", "With alarm: seconds an entry is kept without a refresh (conntrackd CacheTimeout)."),
		f("send-buffer", schema.Size(1024, 1<<30), nil, restart, "conntrackd", "The send socket buffer size (conntrackd SndSocketBuffer). Unset is the system default."),
		f("receive-buffer", schema.Size(1024, 1<<30), nil, restart, "conntrackd", "The receive socket buffer size (conntrackd RcvSocketBuffer). Unset is the system default."),
		f("hash-size", schema.Int(1, 16777216).In("count"), nil, restart, "conntrackd", "The size of conntrackd's hash table (HashSize). Unset is the package default."),
		f("hash-limit", schema.Int(1, 67108864), nil, restart, "conntrackd", "The most entries conntrackd holds (HashLimit). Unset is twice /firewall/conntrack max."),
		f("netlink-buffer", schema.Size(1024, 1<<30), nil, restart, "conntrackd", "The netlink socket buffer conntrackd uses to read kernel conntrack events (NetlinkBufferSize). Unset is conntrackd's default."),
		f("netlink-buffer-max", schema.Size(1024, 1<<30), nil, restart, "conntrackd", "The most the netlink buffer may grow to when events arrive faster than they are read (NetlinkBufferSizeMaxGrowth)."),
		f("netlink-reliable", schema.Bool, false, restart, "conntrackd", "Ask the kernel to report conntrack events reliably, at some cost to forwarding when conntrackd falls behind (NetlinkEventsReliable)."),
		f("netlink-overrun-resync", schema.Or(schema.Int(1, 3600), "none"), 30, restart, "conntrackd", "Seconds between full resyncs after conntrackd loses events, or none (NetlinkOverrunResync)."),
		f("event-iteration-limit", schema.Int(1, 100000), 100, restart, "conntrackd", "How many kernel events conntrackd handles before checking its other work (EventIterationLimit)."),
		f("scheduler", schema.Enum("rr", "fifo"), "rr", restart, "conntrackd", "The scheduling policy of conntrackd: rr (round robin) or fifo."),
		f("scheduler-priority", schema.Int(0, 99), 99, restart, "conntrackd", "The realtime priority of conntrackd, 0 to 99."),
		f("commit-queue-depth", schema.Int(1, 100000), 1000, live, "Replicator", "How many commits are queued for an unreachable secondary before a full snapshot is sent to it instead."),
		f("runtime-state-sync", schema.Bool, true, live, "Replicator", "Replicate runtime state to the standby: DHCP leases, a DHCP client WAN's lease, alias entries added by rules, and addon state."),
		f("runtime-delete-ack-timeout", schema.Int(1, 60).In("s"), 5, live, "Replicator", "Seconds a revocation (such as a deleted lease) waits for the standby's acknowledgement."),
		f("runtime-rate", schema.Int(10, 100000).In("count/s"), 1000, live, "Replicator", "The most runtime-state messages sent a second."),
	},
	Actions: []schema.Action{
		{Name: "resync-state", Scope: schema.ScopeObject, Help: "Ask the peer to send its connection state again (conntrackd -n)."},
		{Name: "commit-state", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Commit the synced entries held in conntrackd's external cache into the kernel (conntrackd -c)."},
		{Name: "dump-caches", Scope: schema.ScopeObject, Help: "Show conntrackd's internal cache (this box's state) and external cache (the peer's), with conntrackd -i and -e."},
		{Name: "flush-caches", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Empty both conntrackd caches (conntrackd -f). Synced state is lost until it is synced again.", Args: []schema.Field{{Name: "confirm", Type: schema.Bool, Help: "Must be set to confirm, as emptying the caches is destructive."}}},
	},
	Validate: validateSync,
}

// One virtual router per row.
var VRRP = schema.Object{
	Path: VRRPPath, Title: "VRRP instances", Kind: schema.Collection, Key: "name",
	Help: "One VRRPv3 virtual router per interface and family. Every instance is in one sync group, so the box fails over as a whole.",
	Fields: []schema.Field{
		{Name: "name", Type: groupName, Required: true, Impact: live, Group: general, Help: "The instance's name, for display. keepalived sees it as fw_<row id>."},
		{Name: "interface", Type: schema.IfName, Required: true, Impact: restart, Group: general, Help: "The interface the instance sends VRRP adverts on and holds its virtual addresses on. Its loss faults the group, so it is tracked implicitly."},
		{Name: "virtual-router-id", Type: schema.Int(1, 255), Required: true, Impact: flap, Group: general, Help: "The virtual router id, 1 to 255. It must be the same on both boxes and unique on the segment."},
		node(f("priority", schema.Int(1, 254), 100, flap, general, "This box's VRRP priority, 1 to 254. The box with the higher priority is preferred as active. Different on each box.")),
		f("preempt", schema.Bool, false, flap, general, "Take the active role back from a lower-priority active box. Off by default: failing back is then a deliberate failover."),
		f("preempt-delay", schema.Int(0, 1000).In("s"), 300, flap, general, "Seconds to wait before preempting, with preempt on. Preemption also waits for takeover-ready."),
		f("advert-interval", schema.Duration(10*time.Millisecond, 40950*time.Millisecond), "1s", flap, general, "How often the active box sends adverts, a multiple of 10 ms. It is sent in centiseconds on the wire."),
		{Name: "virtual-address", Type: schema.Set(schema.InterfaceAddress, 20), Required: true, Impact: flap, Group: general, Help: "The VIPs, one family. On IPv6 the first is link-local, the address hosts use as their router."},
		f("virtual-address-extra", schema.Set(schema.InterfaceAddress, 1024), nil, flap, general, "More virtual addresses, not listed in the advert, which keeps the advert small. They move with the instance."),
		f("sync-group", groupName, "flintwall", flap, general, "The name of the sync group, which makes the instances change state together. Every instance must have the same one."),
		f("track-interface", schema.Set(schema.IfName, 32), nil, flap, "Tracking", "Interfaces whose failure puts the whole group into FAULT."),
		f("track-check", schema.Set(schema.Ref("/routing/check"), 32), nil, live, "Tracking", "/routing/check rows whose failure makes this box give up the active role, judged by track-check-mode."),
		f("track-check-mode", schema.Enum("relative", "absolute"), "relative", live, "Tracking", "relative: fail over only when the peer's check is up or not-applicable. absolute: on any local failure."),
		f("notify-event", schema.Set(schema.Enum("master", "backup", "fault", "stop", "priority-change"), 5), []any{"master", "backup", "fault", "stop"}, live, "Events", "Which state changes are reported to addons and written to the log."),
		f("notify-log-level", schema.Enum("debug", "info", "warning", "error"), "warning", live, "Events", "The level those changes are logged at."),
		node(f("unicast-source", schema.IP, nil, flap, "Unicast", "This box's own address on interface, which unicast adverts are sent from. Different on each box.")),
		node(f("unicast-peer", schema.Set(schema.IP, 8), nil, flap, "Unicast", "Send adverts to these addresses, the peer's on interface, instead of multicasting them.")),
		f("unicast-min-ttl", schema.Int(0, 255), nil, flap, "Unicast", "Drop adverts from a unicast peer that arrive with a TTL lower than this."),
		f("unicast-max-ttl", schema.Int(0, 255), nil, flap, "Unicast", "Drop adverts from a unicast peer that arrive with a TTL higher than this."),
		f("unicast-ttl", schema.Int(1, 255), nil, flap, "Unicast", "The TTL (hop limit) of unicast adverts this box sends."),
		f("unicast-fault-no-peer", schema.Bool, false, flap, "Unicast", "Put the instance into FAULT while there is no unicast peer configured."),
		f("check-unicast-src", schema.Bool, true, flap, "Unicast", "Drop unicast adverts from any address that is not in unicast-peer."),
		f("use-vmac", schema.Bool, false, restart, "Virtual MAC", "The virtual MAC VRRP defines (00-00-5E-00-01-VRID for IPv4, 00-00-5E-00-02-VRID for IPv6), on a macvlan named fwv<vrid>-4 or -6 that carries the virtual addresses. Hosts then keep their neighbour entry for the gateway across a failover. The macvlan is in the zones its interface is in. Needs a restart of the instance."),
		f("vmac-xmit-base", schema.Bool, false, restart, "Virtual MAC", "With use-vmac: send and receive adverts on the parent interface, not the macvlan."),
		f("garp-delay", schema.Int(0, 1000).In("s"), 5, flap, "GARP", "Seconds after MASTER before the second batch of gratuitous ARPs and NAs. 0 is off."),
		f("garp-repeat", schema.Int(1, 100), 5, flap, "GARP", "How many gratuitous ARPs and unsolicited NAs are in each batch."),
		f("garp-refresh", schema.Int(0, 86400).In("s"), 0, flap, "GARP", "Seconds between further batches while this box is active. 0 is off."),
		f("garp-refresh-repeat", schema.Int(1, 100), 1, flap, "GARP", "How many are in each further batch."),
		f("garp-interval", schema.Duration(0, time.Second), "0ms", flap, "GARP", "The gap between gratuitous ARPs in a batch. 0 sends them back to back."),
		f("na-interval", schema.Duration(0, time.Second), "0ms", flap, "GARP", "The gap between unsolicited IPv6 neighbour advertisements in a batch. 0 sends them back to back."),
		f("garp-lower-prio-delay", schema.Int(0, 1000).In("s"), 5, flap, "GARP", "Seconds after hearing an advert of lower priority before the second batch of gratuitous ARPs and NAs. 0 is off."),
		f("garp-lower-prio-repeat", schema.Int(0, 100), 5, flap, "GARP", "How many gratuitous ARPs and NAs the active sends when it hears an advert of lower priority, which is how the hosts learn it is the router again after a split heals. 0 is off."),
		f("lower-prio-no-advert", schema.Bool, false, flap, general, "Do not answer an advert from a lower-priority box with one of ours."),
		f("higher-prio-send-advert", schema.Bool, true, flap, general, "Send an advert on hearing a higher priority, before going to backup. On, so the active hears the box giving up the VIPs and announces itself to the hosts that last heard that box answer (with garp-lower-prio-repeat)."),
	},
	Status: []schema.StatusField{
		stT("state", schema.StateWords("init=off,backup=off,master=ok,fault=error,stop=off,deleted=error,not-running=off"), "init, backup, master, fault, stop or deleted, from keepalived's FIFO, or not-running when keepalived has no such instance."),
		{Name: "effective-priority", Type: schema.Gauge("count"), Help: "The priority keepalived is using now, which a failed check or interface can lower.", Watchable: true},
		stList("vip", "Each virtual address, with whether it is on the interface now, its flags (such as tentative or dadfailed) and when it last moved, read from the kernel."),
		st("last-transition", "When and why the instance last changed state."),
		st("fault-reason", "Which interface or check put it into FAULT."),
		{Name: "transitions", Type: schema.Counter("count"), Help: "How many times the instance changed state since boot.", Watchable: true},
		st("vmac-interface", "The macvlan keepalived made and its virtual MAC, when use-vmac is on."),
		st("vmac-group", "Whether this box holds the VRRP group on the parent of the virtual-MAC interface: joined, or why it can't be. Shown when use-vmac is on."),
	},
	Validate: validateVRRP,
}

// Status is the read-only view of the pair.
var Status = schema.Object{
	Path: StatusPath, Title: "HA status", Kind: schema.Singleton,
	Help: "The pair as this box sees it. Every field is watchable.",
	Status: []schema.StatusField{
		st("role", "active, standby, fault, mixed or disabled. mixed means instances disagree."),
		st("config-role", "primary or secondary."),
		stT("peer-state", schema.StateWords("up=ok,down=error,unreachable-on-sync=error"), "up, down or unreachable-on-sync."),
		st("peer-role", "The peer's role, as it says over sync."),
		st("takeover-ready", "Whether this box is ready to take over: config is in sync and conntrackd's bulk resync has finished, with how many entries arrived."),
		stList("track-check-state", "Each tracked check: up, down or not-applicable."),
		stList("peer-track-check-state", "The same for the peer, as it reports over sync."),
		{Name: "hold-down-remaining", Type: schema.Timespan("s"), Help: "Seconds of failover-hold-down left.", Watchable: true},
		st("failover-held", "Whether this box is held out of the active role by a failover, until clear-failover."),
		st("maintenance", "Which box is held, by whom and since when."),
		stList("active-only-state", "Each active-only object and its state: running, held (this box is standby) or failed."),
		st("last-failover", "When, why, which instance, and how long it took."),
		st("takeover-last-duration", "How long the last takeover took, from keepalived reporting it to the takeover gate opening."),
		st("takeover-last-commit", "The result of the last conntrackd commit at takeover, how many entries it committed and how many the external cache held."),
		stList("takeover-steps", "Each step of the last takeover and give-up, with its time."),
		st("sync-link-state", "The state of the sync interface: whether it is up."),
		st("sync-mode", "The sync mode conntrackd is running in."),
		{Name: "sync-internal-entries", Type: schema.Gauge("count"), Help: "conntrackd's internal cache. Left out when it could not be read.", Watchable: true},
		{Name: "sync-external-entries", Type: schema.Gauge("count"), Help: "conntrackd's external cache. Left out when it could not be read.", Watchable: true},
		st("sync-network", "Messages and bytes sent and received, and errors, from conntrackd -s network."),
		st("sync-overruns", "How often conntrackd lost kernel events (overruns), from conntrackd -s runtime."),
		stT("conntrackd-state", schema.StateWords("running=ok,starting=info,stopped=off").Detailed(), "running, starting or stopped, with restarts since the core started, its failures and the last of them, with how it ended and what it last printed, and the scheduling policy the core set on it as read back, or what the kernel refused."),
		stT("keepalived-state", schema.StateWords("running=ok,stopped=off,failed=error").Detailed(), "running, stopped or failed, with restarts since boot."),
		st("conntrackd-version", "The conntrackd version on this box."),
		st("keepalived-version", "The keepalived version on this box."),
		st("peer-conntrackd-version", "The conntrackd version on the peer."),
		st("peer-keepalived-version", "The keepalived version on the peer."),
		st("config-sequence", "The number of the last shared config commit applied on this box."),
		st("peer-config-sequence", "The number of the last shared config commit applied on the peer."),
		st("replication-lag", "How far the secondary is behind the primary: commits and seconds."),
		st("config-in-sync", "Whether the shared trees' hashes agree."),
		st("config-epoch", "The config epoch. promote-config sets it one above the highest either box has had, and the secondary takes the primary's with each config it applies. A box refuses config from a lower epoch, and a primary whose peer has a higher one stops sending, so a box replaced as primary can't push its config. resync-config sets it back to 0."),
		st("sync-blocked", "Why the secondary stopped applying, in plain words."),
		st("totp-sync", "ok, or why the peer's TOTP enrolments could not be merged or this box's could not be read."),
		st("instance-mismatch", "Mismatches found when the boxes connected: an instance on one box only, a different VRID, or equal priorities; differing firewall configs without config sync; or an active-only BGP peer whose router id differs between the boxes."),
		st("diverged", "Commits this box holds that the primary lacks, so the two configs have diverged."),
		st("schema-version", "The config schema version of this box."),
		st("peer-schema-version", "The config schema version of the peer."),
		st("clock-skew", "The difference between the two boxes' clocks, in milliseconds."),
		st("split-brain-suspected", "Whether split-brain is suspected: both boxes active, or a higher-priority peer heard on some segments only."),
		stT("witness-state", schema.StateWords("up=ok,down=error,not-applicable=off"), "The state of the witness check: up, down, or not-applicable when the check is bound to an interface held on the standby."),
		stList("foreign-nft-table", "Any nftables table on the box other than Flintwall's own (inet flintwall). Should always be empty."),
		st("pair-certificate-expiry", "When this box's pair certificate expires."),
		st("peer-certificate-expiry", "When the peer's pair certificate expires."),
		st("update-state", "update-pair's step, the commit freeze and who started it."),
		stList("runtime-state-lag", "For each class of runtime state: entries waiting to be sent, and entries not kept because a table was full."),
	},
}

// Objects returns HA's objects.
func Objects() []*schema.Object { return []*schema.Object{&HA, &VRRP, &Sync, &Status} }

// IsLinkLocal reports an IPv6 link-local address.
func IsLinkLocal(a netip.Addr) bool { return a.Is6() && a.IsLinkLocalUnicast() }
