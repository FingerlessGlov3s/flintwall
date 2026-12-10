//go:build linux

package nettest

import (
	"strings"

	"flintwall.org/flintwall/internal/schema/all"
)

// What TestEverySetting counts for M11 and M13's objects besides the cases of TestEveryBGPSetting,
// TestEveryFilterSetting, TestEveryOSPFSetting and TestEveryContainerSetting (each of which adds its own
// fields from its own table). Each reason names the test that reads the field and what it reads it from,
// and TestLinuxReasonsAreHonest holds the names to tests that exist. What is not here and not in a case is
// debt, and a table of known debt is kept.
func init() {
	coveredBy(map[string]string{
		"/ip/route flush-on-withdraw":              "TestMultiWANFlushOnWithdraw: the conntrack table loses the connections masqueraded to the withdrawn WAN's address with it on and keeps them with it off, on IPv4 and IPv6",
		"/ipv6/route flush-on-withdraw":            "TestMultiWANFlushOnWithdraw: the conntrack table loses the connections masqueraded to the withdrawn WAN's address with it on and keeps them with it off, on IPv4 and IPv6",
		"/interface/l2tp-client underlay-fallback": "TestMultiWANL2TPUnderlay: yes puts the server's route in main by the second WAN and, with that carrier gone, the tunnel's packets leave by the first; no puts it in table underlay-l2tp0 behind a blackhole and none leave by the first, read from ip route and a capture; IPv4 underlay only, as the test server takes no IPv6 one",
		// The container tests read each of these from the kernel or from inside the container.
		"/container capabilities":               "TestContainerPermissions: CapEff, CapPrm and CapBnd of each container's init in /proc, for none, CAP_NET_ADMIN and a forced CAP_SYS_ADMIN, against the set worked out in the test",
		"/container force-capability":           "TestContainerPermissions: a refused capability is refused by the box without it (the control) and a forced CAP_SYS_ADMIN is in the init's CapEff and mounts inside the container's own namespace",
		"/container/mount container":            "TestContainerPermissions: the container's rows are the mounts p1 has: /data and /ro are in p1's own /proc/mounts and its writes land in them",
		"/container/mount destination":          "TestContainerPermissions: /data and /ro are in the container's /proc/mounts at the destinations given",
		"/container/mount quota":                "TestContainerPermissions: a 1 MiB quota is the refquota of the one mount dataset in zfs, and a write past it fails while a smaller one succeeds",
		"/container/mount read-only":            "TestContainerPermissions: a write to the read-only mount fails, a write to the other succeeds, and /ro is ro in the container's /proc/mounts",
		"/container/network isolate":            "TestContainerIsolation: two containers on an isolating network can't reach each other and two on isolate=no can, on IPv4 and IPv6",
		"/container/network interface":          "TestContainerIsolation: containers on the bridges named by the networks reach each other or not as isolate and the zones say, across three networks, on IPv4 and IPv6",
		"/container/env container":              "TestContainerSecretsStayOut: the variables are in the one container's /proc/<pid>/environ",
		"/container/env name":                   "TestContainerSecretsStayOut: API_TOKEN_FILE and OTHER_KEY are the names in the init's environment",
		"/container/env secret":                 "TestContainerSecretsStayOut: the value is read from the file the container is told, and from the environment for delivery=env",
		"/container/env delivery":               "TestContainerSecretsStayOut: file leaves it out of /proc/<pid>/environ and env puts it in, the control",
		"/container/registry host":              "TestContainerImageSignatures: pulls by each registry row's host, over IPv4 and IPv6, reach the registry the lab runs on that family",
		"/container/registry trusted-key":       "TestContainerImageSignatures: an unsigned image and one signed by another key are refused and the one signed by the row's key loads, on both families",
		"/container/registry max-unpacked-size": "TestContainerHostileLayers: a 20 MiB layer is refused against 4 MiB and clean layers load",
		"/container/registry pull-timeout":      "TestContainerPullGate: a request queued behind two held pulls is refused as queued within 30 s with the row's 10 s, while the holders' rows wait 40 s",
	})
	coveredBy(map[string]string{
		"/ipv6/settings/interface ra-default-check":    "TestRADefaultCheck: with it the kernel's accept_ra_defrtr is 0 and the default is by the advertising router with no proto ra, withdrawn when the check fails or the lifetime ends; without it (the control) the kernel's own proto ra default stays; IPv6 only, as IPv4 has no router advertisements",
		"/ipv6/settings/interface ra-default-distance": "TestRADefaultCheck: the checked default's kernel metric is 1000 to 1999 at the default distance of 1, 77000 to 77999 with 77 and back; IPv6 only",
	})
	// Settings no daemon or kernel counterpart can show, with the reason, and names a filter test reads.
	coveredBy(map[string]string{
		"/routing/rpki vrf":            "refused at commit unless main (E-NOT-YET, internal/schema/routing/validate_bird.go): the generated config always says vrf default, so there is no other value to set and read back",
		"/routing/bfd vrf":             "refused at commit unless main (E-NOT-YET, internal/schema/routing/validate_bird.go): the generated config always says vrf default, so there is no other value to set and read back",
		"/routing/bgp/instance vrf":    "refused at commit unless main (E-NOT-YET, internal/schema/routing/validate_bird.go): the generated config always says vrf default, so there is no other value to set and read back",
		"/routing/ospf/instance vrf":   "refused at commit unless main (E-NOT-YET, internal/schema/routing/validate_bird.go): the generated config always says vrf default, so there is no other value to set and read back",
		"/routing/bgp/template name":   "the template's name is the control plane's reference from the peers that take it; BIRD is given the peers' effective values and never the template (internal/bird/conf/bgp.go), and TestEveryBGPSetting reads those from BIRD for the peers that name it",
		"/routing/bgp/instance name":   "the instance's name is the label the status and the peers' rows show it by; BIRD is given the instance's AS, router id and options inside each peer's effective values (internal/bird/conf/bgp.go) and no line of the generated file carries the instance row's name, so no daemon holds a value to read; the peers take the instance by its row id, which TestEveryBGPSetting's lab shows by its sessions coming up under the instance named edge",
		"/routing/bfd name":            "the block's name is the label the status shows it by; internal/bird/conf/ospf.go writes a block's parameters under the interface, multihop or neighbour it applies to and never its name, so BIRD holds no value to read; TestEveryBGPSetting's bfd pass sets the block's other fields through its row id",
		"/routing/ospf/area name":      "the area's name is the label the status shows it by; BIRD is given the area's id (internal/bird/conf/ospf.go writes area <id>) and never its name, so BIRD holds no value to read; TestEveryOSPFSetting sets the area's fields through its row id and reads its id in show ospf interface",
		"/routing/prefix-list name":    "TestEveryFilterSetting: the filter row names the list by it (L1) and the route's local preference changes only when the list so named holds the route's prefix, with a list that does not as the control",
		"/routing/as-path-list name":   "TestEveryFilterSetting: the filter row names the list by it (L1) and the route's local preference changes only when the list so named holds the route's AS path, with a list that does not as the control",
		"/routing/community-list name": "TestEveryFilterSetting: the filter rows name the list by it (L1) to match and to remove, and BIRD's route changes only when the list so named holds the route's community, with a list that does not as the control",
	})
	// Accepted as not readable (the owner, A-1883): BIRD does not print whether a channel keeps an export table.
	for _, p := range []string{"/routing/bgp/peer", "/routing/bgp/template"} {
		coveredBy(map[string]string{p + " export-table": "accepted as not readable from BIRD (A-1883): the generated channel says export table yes or no, but BIRD's show protocols all, show route export and show route table name print nothing that tells a channel that keeps its export table from one that does not (BGP-EXPORTTABLE-1, tried on BIRD 3.2.4 and 3.4.0), and no kernel or wire effect differs"})
	}
	// TCP-AO keys: the image's kernel cannot do TCP-AO, so the daemon is never given a key.
	for _, f := range []string{"peer", "key-id", "send-id", "recv-id", "secret", "algorithm", "preferred", "deprecated", "disabled"} {
		coveredBy(map[string]string{"/routing/bgp/ao-key " + f: "TestEveryAOKeyRefused: the kernel is built without CONFIG_TCP_AO (read from its own configuration; the test fails if that changes), so a TCP-AO peer with a key is refused at commit by E-NOT-YET (A-628) and no key reaches BIRD to be read back; the control, the same peer with TCP-MD5, commits and is in BIRD"})
	}
	// What only the control plane keeps: a note to the operator.
	reg, err := all.Registry()
	if err != nil {
		panic(err)
	}
	for _, p := range reg.Paths() {
		if !strings.HasPrefix(p, "/routing/") && !strings.HasPrefix(p, "/container") {
			continue
		}
		if reg.Object(p).Field("comment") != nil {
			coveredBy(map[string]string{p + " comment": "kept by the control plane, which no daemon or kernel table holds"})
		}
	}
}
