package fetch

import "flintwall.org/flintwall/internal/addon/sandbox"

// The fetch child parses the network's bytes and holds the registry's password, so it is held down
// beyond running as flintwall-ctr with no new privileges (A-2665): it is non-dumpable, so no other
// process of the same uid can ptrace it or read its memory through /proc, it runs under the addon's
// seccomp allowlist (one table, A-780) narrowed to what a registry client needs, and the manager
// puts it in a cgroup with a memory limit (fetch-memory-max).

// x86_64 numbers of the calls the child never makes. It starts as its own process, so once it is
// running it has no use for execve; it makes no process of its own, and signals none; it has no Unix
// socket to make or pair.
var droppedCalls = []uint32{
	57, // fork
	58, // vfork
	59, // execve
	62, // kill
	53, // socketpair
	// The calls that signal a process other than the child's own threads: the Go runtime signals its own
	// threads with tgkill (held to its own thread group below), and uses none of these.
	200, // tkill
	129, // rt_sigqueueinfo
	434, // pidfd_open
	424, // pidfd_send_signal
}

// Profile is the child's seccomp profile: the addon's, with the netlink route socket the redirect
// check's interface listing needs, no Unix sockets, and no exec, fork or kill. clone makes threads only, as
// a process made by clone with no thread flag is what fork is, and tgkill signals no thread group but the
// process's own (tgid, which the child knows when it builds the filter; 0 leaves it open).
func Profile(tgid uint32) sandbox.Profile {
	return sandbox.Profile{Netlink: true, NoUnix: true, Drop: append([]uint32(nil), droppedCalls...), ThreadsOnly: true, OwnTgid: tgid}
}
