package run

import (
	"strings"

	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/addon/sandbox"
)

// NetInput is what a manifest's network capabilities give the sandbox: the TCP ports Landlock
// lets it bind and connect to, the ping group if it may ping, and the socket options that pick an
// interface it may set (A-780). bind-to-device grants them all. A listen with a multicast group
// grants only the multicast output interface, which Go's ListenMulticastUDP sets when it joins on
// an interface, as port-mapping's SSDP does. Everything else about the sandbox is the same for
// every addon.
func NetInput(m *manifest.Manifest, pingGID int) sandbox.Input {
	var in sandbox.Input
	n := m.Capabilities.Network
	for _, l := range n.Listen {
		if l.Proto == "tcp" {
			in.Listen = append(in.Listen, sandbox.PortRule{Port: uint16(l.Port), Bind: true})
		}
		if l.Multicast != "" {
			in.Sockopts.MulticastIf = true
		}
	}
	for _, o := range n.Outbound {
		in.Outbound = append(in.Outbound, o.Ports...)
	}
	// What the addon's nft chain lets it reach on the box itself: the resolver, whose answer too
	// long for UDP is asked again over TCP, and its local ports. Landlock limits connect by port
	// alone; the chain holds them to the box's own addresses (A-798).
	in.Outbound = append(in.Outbound, "tcp/53")
	for _, l := range n.Local {
		if strings.HasPrefix(l, "tcp/") {
			in.Outbound = append(in.Outbound, l)
		}
	}
	if n.Ping {
		in.PingGID = pingGID
	}
	in.Sockopts.BindToDevice = n.BindToDevice
	// Not the network's, but the one other grant the sandbox reads: the box's counters under /proc
	// (A-815).
	in.HostMetrics = m.Capabilities.HostMetrics
	return in
}
