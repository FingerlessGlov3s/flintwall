package dhcpsrv

import (
	"flintwall.org/flintwall/internal/schema"
)

func relayStatus(v6 bool) []schema.StatusField {
	fs := []schema.StatusField{
		st("state", schema.StateWords("running=ok,waiting-for-interface=warning,waiting-for-address=warning,disabled=off,failed=error,invalid-agent-id=error").Detailed(), "running, waiting-for-interface, waiting-for-address, disabled, failed with the reason, or invalid-agent-id with the value."),
		st("listening-on", list, "The sockets it has open."),
		st("requests", schema.Counter("count"), "Client messages relayed to the servers."),
		st("replies", schema.Counter("count"), "Server replies relayed to clients."),
		st("dropped-hops", schema.Counter("count"), "Dropped for having passed too many relays."),
		st("dropped-malformed", schema.Counter("count"), "Dropped as unreadable."),
		st("dropped-unknown-server", schema.Counter("count"), "Replies dropped for coming from an address not in servers."),
		st("dropped-send", schema.Counter("count"), "Messages the kernel wouldn't send, such as with no route to a server."),
		st("dropped-wrong-interface", schema.Counter("count"), "Replies from a server's address, or on IPv6 for a multicast server from anyone, that came in on an interface where no server of it is: not the one the route to the server leaves by, or on IPv6 upstream-interface. Each raises the alarm dhcp-relay-refused-reply."),
		st("dropped-fault", schema.Counter("count"), "Messages dropped because handling them failed inside the relay, a bug. Each is logged with its stack and raises the alarm dhcp-relay-fault."),
		st("last-request", schema.Time, "When a request was last relayed."),
		st("last-reply", schema.FromNetwork(anyStr), "When a reply was last relayed, and from which server."),
	}
	fs = append(fs, st("dropped-downstream-relay", schema.Counter("count"), "Messages dropped for being a relay's own (a request with a giaddr, or a Relay-Forward) when allow-downstream-relays is off."))
	if v6 {
		return append(fs, st("link-address", schema.LinkIP, "The link address it puts in each Relay-Forward."),
			st("delegations", list, "Prefixes delegated through it, each with the router it went to and its route's state."),
			st("dropped-delegations", schema.Counter("count"), "Delegated prefixes given no route: not a global unicast prefix, a length outside delegation-min-length to delegation-max-length, overlapping the box's own, another route's, or past max-delegations. Each raises the alarm dhcp-relay-refused-delegation."))
	}
	return append(fs, st("giaddr", anyStr, "The address the relay puts in giaddr."),
		st("dropped-agent-info", schema.Counter("count"), "Requests dropped by agent-info-policy=drop, or replies whose option 82 wasn't ours."),
		st("dropped-no-address", schema.Counter("count"), "Replies that had to go to a client's MAC but couldn't, as the interface has no IPv4 address to send from. Each raises the alarm dhcp-relay-no-address."))
}

// Relay is a DHCPv4 relay agent on one interface.
var Relay = schema.Object{
	Path: RelayPath, Title: "DHCP relays", Kind: schema.Collection, Key: "name",
	Help: "Relays DHCPv4 between clients on one interface and servers elsewhere (RFC 1542, RFC 3046), in the core.",
	Fields: []schema.Field{
		req("name", Name, general, "The relay's name."),
		req("interface", schema.IfName, general, "The interface the clients are on: where requests are received."),
		req("servers", schema.Set(ipv4, 8), general, "The DHCP servers each request goes to, all of them."),
		f("giaddr", schema.Or(ipv4, "auto"), "auto", general, "The address put in giaddr, which servers pick a network by and reply to. auto is the interface's first address."),
		f("max-hops", schema.Int(1, 16), 4, general, "Requests that have already passed this many relays are dropped."),
		f("allow-downstream-relays", schema.Bool, false, general, "Relay a request that already has a giaddr, as a relay below this one sends. Off, such a request is dropped: a client on the segment could name any address in giaddr and have the server's reply sent there."),
		f("add-agent-info", schema.Bool, true, "Option 82", "Add relay agent information (option 82) to each request, and take it off each reply."),
		f("circuit-id", schema.Or(AgentID, "interface", "none"), "interface", "Option 82", "Option 82 sub-option 1, the circuit id: interface sends the interface's name, or give a text of your own."),
		f("remote-id", schema.Or(AgentID, "none"), "none", "Option 82", "Option 82 sub-option 2, the remote id: none sends none, or give a text of your own."),
		f("agent-info-policy", schema.Enum("replace", "keep", "drop"), "replace", "Option 82", "A request that already has option 82 from a client or a relay below: replace it with ours, keep it and add nothing, or drop the request."),
		f("link-selection", schema.Bool, false, "Option 82", "Add the link selection sub-option (RFC 3527) naming the interface's network, for servers that reach the relay by another address."),
		f("server-id-override", schema.Bool, false, "Option 82", "Add the server identifier override sub-option (RFC 5107), so renewals come to the relay too."),
	},
	Status: relayStatus(false),
}

// Relay6 is a DHCPv6 relay agent on one interface.
var Relay6 = schema.Object{
	Path: Relay6Path, Title: "DHCPv6 relays", Kind: schema.Collection, Key: "name",
	Help: "Relays DHCPv6 between clients on one interface and servers elsewhere, with RFC 8415 Relay-Forward and Relay-Reply messages, in the core.",
	Fields: []schema.Field{
		req("name", Name, general, "The relay's name."),
		req("interface", schema.IfName, general, "The interface the clients are on: where messages are received."),
		req("servers", schema.Set(ipv6, 8), general, "The servers each message goes to: addresses, or ff05::1:3 for all servers on the site, sent out of upstream-interface."),
		f("upstream-interface", schema.IfName, nil, general, "Where multicast to servers leaves. Needed for a multicast or link-local server."),
		f("link-address", schema.Or(ipv6, "auto"), "auto", general, "The link address in each Relay-Forward, which servers pick a network by. auto is the interface's first global address, or :: with interface-id."),
		f("max-hops", schema.Int(1, 32), 8, general, "Messages that have already passed this many relays are dropped. RFC 8415 sets 8."),
		f("allow-downstream-relays", schema.Bool, false, general, "Relay a Relay-Forward that arrives on the clients' interface, as a relay below this one sends. Off, such a message is dropped: a client on the segment could write one with any link address in it, and the server would give it an address or a prefix from that link's pool."),
		f("interface-id", schema.Or(AgentID, "interface", "none"), "interface", "Relay options", "Option 18, which the server echoes so the reply finds its interface: interface sends the interface's name, or give a text of your own."),
		f("remote-id", schema.Or(AgentID, "none"), "none", "Relay options", "Option 37, the remote id: none sends none, or give a text of your own."),
		f("remote-id-enterprise", schema.Int(0, 4294967295), 0, "Relay options", "The enterprise number option 37 carries."),
		f("subscriber-id", schema.Or(AgentID, "none"), "none", "Relay options", "Option 38, the subscriber id: none sends none, or give a text of your own."),
		f("client-link-layer", schema.Bool, true, "Relay options", "Add the client's MAC (option 79, RFC 6939), so servers can match it."),
		f("route-delegations", schema.Bool, true, "Delegation", "Install a route to each prefix a server delegates through it, by the router it went to, for the delegation's valid lifetime (RFC 8987)."),
		f("delegation-min-length", schema.Int(16, 128), 48, "Delegation", "The shortest delegated prefix that gets a route. A shorter one is refused and counted."),
		f("delegation-max-length", schema.Int(16, 128), 64, "Delegation", "The longest delegated prefix that gets a route. A longer one is refused and counted."),
		f("max-delegations", schema.Int(1, 65535), 1024, "Delegation", "How many delegated prefixes it holds routes to at once. Past it, a new one is refused and counted."),
	},
	Status: relayStatus(true),
}
