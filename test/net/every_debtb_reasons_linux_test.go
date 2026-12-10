//go:build linux

package nettest

// What TestEverySetting counts for the routing share of the read-back debt, part B (A-2470): the fields the tests of
// every_bfd2_linux_test.go, every_debtb_linux_test.go and every_firewall_routing_linux_test.go read from the daemons and
// the kernel, and the daemon-wide settings that nothing BIRD prints can show. TestLinuxReasonsAreHonest holds the
// test names to tests that exist.
func init() {
	coveredBy(map[string]string{
		"/routing/bfd passive":                    "TestEveryBFD2Passive: with passive off the box sends its BFD control packets to a silent neighbour (a capture on the neighbour's side, IPv4 and IPv6) and with it on sends none, and a passive box comes up with a neighbour that asks while two passive ends do not",
		"/routing/bgp/peer bfd-passive":           "TestEveryBFD2PeerPassive: a peer that asks for BFD sends its control packets first to a silent neighbour, and with bfd-passive sends none and still comes up with a neighbour that asks, IPv4 and IPv6",
		"/routing/bgp/template bfd-passive":       "TestEveryBFD2PeerPassive: set on the template alone, the peers that inherit it send nothing first (capture on the neighbour's side, IPv4 and IPv6) against the same peers without it",
		"/routing/bfd password":                   "TestEveryBFD2Auth: the box's BFD packets carry a simple password in the clear (the neighbour-side capture decodes it, IPv4 and IPv6), the neighbour with the same key brings the session up and one with another password does not",
		"/routing/bfd password-id":                "TestEveryBFD2Auth: the key id in the box's packets follows the setting, and a neighbour that checks the id does not bring the session up with another one",
		"/routing/bfd neighbor-multihop":          "TestEveryBFD2Multihop: a session to the neighbour's loopback with neighbor-multihop goes to UDP port 4784 from the row's local address and comes up with a multihop neighbour, and without it nothing goes to that port, IPv4 and IPv6",
		"/routing/bfd neighbor-local-address":     "TestEveryBFD2Multihop: the source address of the multihop session's packets is the row's local address, and follows it when it changes to the box's other address (BIRD keeps the old session, so the core restarts the protocol), IPv4 and IPv6",
		"/routing/filter set-prepend":             "TestEveryFilterPrepend: the AS path the neighbour receives has the box's own AS that many more times through a peer's out-filter chain, against the same chain without it, IPv4 and IPv6",
		"/routing/filter match-kernel-origin":     "TestEveryFilterKernelOrigin: a static route row, redistributed to the peers, reaches the neighbour with no chain, is taken out by an out-filter row that rejects the static origin and stays with rows that reject other origins (dhcp and ppp, then slaac), read from the neighbour's account of what it received, IPv4 and IPv6",
		"/routing/prefix-list alias":              "TestEveryPrefixListAlias: on a box with the firewall on, BIRD's own evaluation of a prefix against the list's define is true for the firewall alias's prefixes and not before the alias is named, IPv4 and IPv6",
		"/routing/prefix-list alias-lengths":      "TestEveryPrefixListAlias: the alias's IPv4 prefixes are in BIRD's define at the lengths given and not at their own length ({25,28}), and an IPv6 entry beside them stays at its own",
		"/routing/prefix-list alias-lengths-ipv6": "TestEveryPrefixListAlias: the alias's IPv6 prefixes are in BIRD's define at the lengths given and not at their own length ({49,64}), and an IPv4 entry beside them stays at its own",
		"/routing/table netlink-rx-buffer":        "TestEveryTableNetlinkBuffer: SO_RCVBUF of BIRD's route netlink socket, read on a duplicate of its descriptor, is twice the setting (the kernel reports it doubled), against twice the default",
		"/routing/bird bfd-zero-udp6-checksum-rx": "TestEveryBirdZeroUDP6Checksum: a BFD control packet over IPv6 whose UDP checksum is zero is taken by the box's session (its remote discriminator is the packet's) only with the setting on, and the same packet with a right checksum is taken either way; IPv6 only, as the setting is",
		"/routing/bird graceful-restart-wait":     "TestEveryBirdGracefulRestartWait: after BIRD is killed and started again with graceful restart, its show status counts a wait timer against the setting (240 at the default, the new value after a change)",
		"/routing/bird watchdog-warning":          "TestEveryBirdWatchdogWarning: BIRD held stopped for 3 seconds logs I/O loop cycle took only when the warning is below the stall (1 s, 2 s) and not at the default of 5 s or at 10 s",
		"/routing/bird watchdog-timeout":          "BIRD 3.4.0 aborts a stuck loop after the timeout, and nothing here can stick its loop safely: a BIRD held stopped for 4 seconds with a timeout of 2 seconds is still alive afterwards (tried on 9102), so there is no way to make the abort happen and read it, and a real stall needs a route table far larger than the lab's",
		"/routing/bird thread-max-latency":        "BIRD 3.4.0 prints nothing of a thread group's limits (show status, show threads, show memory and show symbols name the group and print no value), and the limits shape only how long a loop may run before it yields under load, which the lab has none of; the generated text is checked by bird -p (it refuses a max time above the max latency), TestProbePack and TestEverything",
		"/routing/bird thread-min-time":           "BIRD 3.4.0 prints nothing of a thread group's limits (show status, show threads, show memory and show symbols name the group and print no value), and the limits shape only how long a loop may run before it yields under load, which the lab has none of; the generated text is checked by bird -p, TestProbePack and TestEverything",
		"/routing/bird thread-max-time":           "BIRD 3.4.0 prints nothing of a thread group's limits (show status, show threads, show memory and show symbols name the group and print no value), and the limits shape only how long a loop may run before it yields under load, which the lab has none of; the generated text is checked by bird -p (it refuses a max time above the max latency), TestProbePack and TestEverything",
		"/routing/bird thread-wakeup-time":        "BIRD 3.4.0 prints nothing of a thread group's limits (show status, show threads, show memory and show symbols name the group and print no value), and the wakeup time only bounds how long an idle loop sleeps, which no counter shows; the generated text is checked by bird -p, TestProbePack and TestEverything",
	})
	for _, p := range []string{"/routing/bgp/template"} {
		coveredBy(map[string]string{
			p + " remote-as": "TestEveryBGPTemplateInherits: peers with no remote-as of their own take the template's, which BIRD shows as the session's neighbour AS (64500 comes up, 64999 does not), IPv4 and IPv6",
			p + " disabled":  "TestEveryBGPTemplateInherits: a template set disabled shuts the sessions of the peers that name it, on BIRD's account and the neighbour's, and enabled again they return, IPv4 and IPv6",
		})
	}
}
