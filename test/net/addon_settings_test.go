package nettest

import "strings"

// /system/addon's settings are read back where they act: the cgroup files fw-addon-run's spec
// writes, the supervisor's decisions on a fake clock, and the managed layer's limits. Each is unit
// tested in internal/addon, and the M9 request's sandbox and install sections (T-SANDBOX-n, T-ADDON-n in the M9 request's own numbering, not 12-testing's) read the real cgroup and process on a box,
// as the M9 test request asks.
func init() {
	const cg = "a cgroup or rlimit value: sandbox.CgroupFiles and sandbox.Build are unit tested, and T-SANDBOX reads it from /sys/fs/cgroup and /proc on a box"
	for _, f := range strings.Fields("memory-max memory-high pids-max cpu-weight cpu-max io-weight nofile tmp-size") {
		systemNotRead["/system/addon "+f] = cg
	}
	const sup = "a supervisor timer: the decisions are unit tested in internal/addon/supervisor on a fake clock, and M9 request section 4 times a real crash loop"
	for _, f := range strings.Fields("start-timeout settle-time stop-timeout backoff-max crash-loop-exits crash-loop-window") {
		systemNotRead["/system/addon "+f] = sup
	}
	const api = "a limit of the addon API and managed layer, with no kernel value: M9 request section 6 drives a test addon past it"
	for _, f := range strings.Fields("write-rate write-burst max-published validate-timeout") {
		systemNotRead["/system/addon "+f] = api
	}
	systemNotRead["/system/addon name"] = "names the installed addon, and every addon case finds its row by it"
	systemNotRead["/system/addon disabled"] = "whether the supervisor runs it: M9 request section 2 reads the process and its cgroup"
	systemNotRead["/system/addon on-release"] = "what the managed layer keeps on disable: M9 request section 4 reads the tunnel's peer from the kernel"
	systemNotRead["/system/addon outbound-zones"] = "compiles visible self -> zone rows for the addon's uid: T-SANDBOX-5 connects from the addon's uid to a granted and an ungranted zone, on both families"
	systemNotRead["/system/addon outbound-interfaces"] = "compiles a counted oifname drop in the addon's own chain: T-ADDONIF (TestAddonOutboundInterfaces) sends from the addon's uid in the sandbox by a route, a bound socket, IP_PKTINFO, IPV6_PKTINFO and an IPv6 scope id, with each list, on both families"
	systemNotRead["/system/addon listen-zones"] = "compiles visible zone -> self rows: T-PMAP-1 reaches the addon's port from a served zone, and not from the WAN"
	systemNotRead["/system/addon data-quota"] = "the data dataset's ZFS quota: the host is unit tested against a fake ZFS, and M9 request section 2 reads zfs get quota on a box"
	systemNotRead["/system/addon comment"] = "a note in config, which nothing outside it holds"
	systemNotRead["/system/addon/settings allow-unsigned"] = "decides whether a package reads: unit tested in internal/addon/pkg, and M9 request section 2 installs an unsigned package with it off and on"
	systemNotRead["/system/addon/settings trusted-keys"] = "the trust store: unit tested in internal/addon/pkg, and M9 request section 2 installs with a key added and removed"
}
