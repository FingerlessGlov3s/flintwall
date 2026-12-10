package firewall

// What each value of the firewall's own enums does, served with the type so a form can show it beside the
// value (M8-2-ENUMHELP). A registry check refuses a word that is not one of the enum's values.

var roleHelp = map[string]string{
	RoleInternal:   "The inside. The default, and no other effect than the defaults a zone of this role gets.",
	RoleWAN:        "Internet-facing. No addon may listen on it, its pairs get a per-source connection limit and rate by default, and it should reach nothing on the box's management services.",
	RoleVPN:        "A zone for tunnels: the traffic that arrives over a VPN interface.",
	RoleManagement: "An out-of-band management port, which ssh, web and api reach unless the zone's management setting says otherwise.",
}

var defaultActionHelp = map[string]string{
	"accept": "Let through a packet that no rule in the pair decided. Everything not named is allowed.",
	"drop":   "Discard it with no answer. The default, and what a pair with no policy row does.",
	"reject": "Discard it and answer with the error reject-with names, so the sender stops waiting.",
}

var trackingHelp = map[string]string{
	"stateful":  "Follow connections, so replies are let back in without a rule.",
	"stateless": "Look at each packet alone: every direction needs its own rules, and the reply pair should be set the same.",
}

var ruleActionHelp = map[string]string{
	"accept": "Let the packet through and end evaluation: no later rule sees it.",
	"drop":   "Discard the packet with no answer and end evaluation.",
	"reject": "Discard the packet, answer with the error reject-with names, and end evaluation.",
}

var natActionHelp = map[string]string{
	"source-nat": "Change the source address (and port) of matching packets to the address the row names.",
	"masquerade": "Change the source to the outgoing interface's own address, whatever it is now: for an address that changes.",
	"dest-nat":   "Change the destination address (and port) of matching packets, to forward them to another host.",
	"redirect":   "Change the destination to the box itself, such as a port answered locally.",
	"netmap":     "Map a whole prefix to another prefix of the same size, host part kept.",
	"nptv6":      "Map an IPv6 prefix to another on out-interface, both ways, keeping each host's part.",
	"no-nat":     "Exempt matching packets from a broader row below this one.",
}

var mangleActionHelp = map[string]string{
	"mark-packet":      "Give the packet a named mark, or clear it with no-mark.",
	"mark-connection":  "Give the connection a named mark, which later packets of it can match.",
	"mark-routing":     "Give the packet a routing mark, which a routing rule matches to choose a table.",
	"mark-tin":         "Set the mark's tin field, which a shaper with fwmark=tin-mark reads.",
	"restore-mark":     "Copy the connection's mark onto the packet.",
	"save-mark":        "Copy the packet's mark onto its connection.",
	"change-dscp":      "Set the DSCP of the packet.",
	"change-ttl":       "Set, decrement or increment the IPv4 TTL.",
	"change-hop-limit": "Set, decrement or increment the IPv6 hop limit.",
	"change-mss":       "Set the MSS on TCP SYNs, or clamp it to the path's MTU. It only ever lowers an MSS.",
	"set-priority":     "Set the packet's priority number.",
	"clear-df":         "Clear the IPv4 do-not-fragment bit, so a router on the way can fragment the packet.",
}
