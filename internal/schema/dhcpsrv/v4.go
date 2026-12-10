package dhcpsrv

import (
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// aliasName is a firewall alias's name, as /firewall/alias-list keys them.
var aliasName = schema.Matching(32, `^[A-Za-z0-9_-]{1,32}$`, "must be an alias's name").Suggesting("/firewall/alias-list", "name")

// Shared groups.
const (
	timers   = "Lifetimes"
	clients  = "Clients"
	conflict = "Conflict detection"
	boot     = "Boot"
	optionsG = "Options"
	namesG   = "DNS names"
	limits   = "Limits"
	match    = "Match"
	results  = "Gives"
)

func lifetimeFields(def string, family string) []schema.Field {
	fs := []schema.Field{
		f("lease-time", Lifetime, def, timers, "How long a lease lasts, unless a class or static lease says otherwise. Kea's valid-lifetime."),
		f("min-lease-time", schema.Or(Lifetime, "none"), "none", timers, "The shortest a client may ask for. none is lease-time."),
		f("max-lease-time", schema.Or(Lifetime, "none"), "none", timers, "The longest a client may ask for. none is lease-time."),
		f("renew-time", Timer, "auto", timers, "When the client renews (T1). auto is t1-percent of the lifetime."),
		f("rebind-time", Timer, "auto", timers, "When the client rebinds with any server (T2). auto is t2-percent of the lifetime."),
		f("t1-percent", Percent, 5000, timers, "T1 as a share of the lifetime when renew-time is auto, in hundredths of a percent: 5000 is 50%."),
		f("t2-percent", Percent, 8750, timers, "T2 as a share of the lifetime when rebind-time is auto, in hundredths of a percent: 8750 is 87.5%."),
	}
	_ = family
	return fs
}

// Server is a DHCPv4 service on one interface.
var Server = schema.Object{
	Path: ServerPath, Title: "DHCP servers", Kind: schema.Collection, Key: "name",
	Help: "A DHCPv4 service on one interface, served by kea-dhcp4. Its networks are the /ip/dhcp-server/network rows its pool or the interface's addresses fall in.",
	Fields: append(append([]schema.Field{
		req("name", Name, general, "The server's name, which other rows use to refer to it."),
		req("interface", schema.IfName, general, "Where its clients are, or where their relays' packets arrive."),
		f("address-pool", schema.Or(Name.Suggesting(PoolPath, "name"), "static-only"), "static-only", general, "The /ip/pool addresses are handed out from. static-only serves static leases alone."),
		f("relay", schema.Set(ipv4, 16), nil, general, "The relays' addresses (giaddr), for clients behind a relay. Empty is clients on the interface itself."),
		f("authoritative", schema.Bool, true, general, "NAK a request for an address that isn't the client's, so a client from another network moves at once."),
		f("aliases", schema.Set(aliasName, 32), nil, general, "Firewall aliases each bound lease's address joins, for the lease's life."),
	}, lifetimeFields("30m", "ipv4")...),
		f("offer-lifetime", schema.Or(schema.Duration(time.Second, time.Hour), "none"), "none", timers, "Hold an offered address this long, so two clients can't be offered one. none holds nothing until the request."),
		f("unknown-client-policy", schema.Enum("allow", "parking", "deny"), "allow", clients, "What a client with no static lease gets: an address, a short parking lease, or nothing."),
		f("parking-lease-time", schema.Duration(10*time.Second, 24*time.Hour), "5m", clients, "The lease an unknown client gets with unknown-client-policy=parking."),
		f("allowed-classes", schema.Set(Name, 32), nil, clients, "Only clients in one of these /ip/dhcp-server/class rows are served. Empty is everyone."),
		f("match-client-id", schema.Bool, true, clients, "Tell clients apart by their client identifier when they send one, rather than by MAC alone."),
		f("bootp-support", schema.Enum("none", "static", "dynamic"), "static", clients, "BOOTP clients: none, static leases only, or pool addresses too, which last for ever."),
		f("allocator", schema.Enum("iterative", "random", "flq"), "iterative", clients, "How a free address is picked: in order, at random, or from a free lease queue, which is quickest on a nearly full pool."),
		f("cache-threshold", schema.Int(0, 99).In("percent"), 0, clients, "Hand back the same lease, unchanged, to a client renewing within this share of its lifetime, saving a write. 0 is off."),
		f("cache-max-age", schema.Or(schema.Duration(time.Second, 24*time.Hour), "unlimited"), "unlimited", clients, "The most a reused lease can be aged, with cache-threshold."),
		f("lease-max", schema.Or(schema.Int(1, 1<<24), "unlimited"), "unlimited", limits, "The most leases each of its networks holds at once. A client past it gets nothing. A network's own lease-max is ahead of it."),
		f("rogue-detection", schema.Bool, true, general, "Look for other DHCP servers on its interface, by the probe and by their offers, and raise an alarm for one. no keeps a lab network that runs its own server quiet: no probe, no alarm, while status still lists what was seen."),
		f("conflict-detection", schema.Bool, true, conflict, "Ping an address before offering it, and skip it if something answers."),
		f("ping-count", schema.Int(1, 10), 1, conflict, "Pings sent to an address before it is taken as free."),
		f("ping-timeout", schema.Int(1, 10000).In("ms"), 100, conflict, "Milliseconds to wait for each reply to a conflict-detection ping."),
		f("ping-skip-recent", schema.Duration(0, 24*time.Hour), "60s", conflict, "Don't ping an address its client renewed this recently."),
	),
	Status: []schema.StatusField{
		st("state", schema.StateWords("running=ok,waiting-for-interface=warning,waiting-for-network=warning,failed=error,disabled=off").Detailed(), "running, waiting-for-interface, waiting-for-network, failed or disabled."),
		st("networks", list, "The networks the server serves, each with its Kea subnet id."),
		st("active-leases", schema.Gauge("count"), "Leases now held, counted from the lease table."),
		st("pool-total", schema.Gauge("count"), "Addresses its pools hold."),
		st("pool-used", schema.Gauge("count"), "Of those addresses, how many are assigned."),
		st("pool-free", schema.Gauge("count"), "Of those addresses, how many are free."),
		st("declined-addresses", schema.Gauge("count"), "Addresses a client said were in use, held for decline-probation."),
		st("reclaimed-leases", schema.Counter("count"), "Expired leases reclaimed."),
		st("allocation-failures", schema.Counter("count"), "Requests no address could be found for: a full pool. Raises an alarm when it rises."),
		st("lease-max-reached", schema.Bool, "True when a network of this server holds as many leases as lease-max allows."),
		st("packets-received", schema.Counter("count"), "Packets Kea received (its pkt4-received), counted across every DHCP server on the box."),
		st("packets-sent", schema.Counter("count"), "Packets Kea sent (its pkt4-sent), counted across every DHCP server on the box."),
		st("discovers", schema.Counter("count"), "DHCPDISCOVER messages Kea received, counted across every DHCP server on the box. Left out when it could not be read."), st("offers", schema.Counter("count"), "DHCPOFFER messages Kea sent, counted across every DHCP server on the box. Left out when it could not be read."), st("requests", schema.Counter("count"), "DHCPREQUEST messages Kea received, counted across every DHCP server on the box."),
		st("acks", schema.Counter("count"), "DHCPACK messages Kea sent, counted across every DHCP server on the box. Left out when it could not be read."), st("naks", schema.Counter("count"), "DHCPNAK messages Kea sent, counted across every DHCP server on the box. Left out when it could not be read."), st("releases", schema.Counter("count"), "DHCPRELEASE messages Kea received, counted across every DHCP server on the box."),
		st("declines", schema.Counter("count"), "DHCPDECLINE messages Kea received, counted across every DHCP server on the box."), st("informs", schema.Counter("count"), "DHCPINFORM messages Kea received, counted across every DHCP server on the box. Left out when it could not be read."),
		st("dropped", schema.Counter("packets"), "Packets Kea dropped, counted across every DHCP server on the box."),
		st("last-event", anyStr, "The last lease event for it, and when."),
		st("other-servers", list, "Other DHCP servers seen answering on the interface: their addresses, MACs, and when, from the probe."),
	},
	Actions: []schema.Action{
		{Name: "probe", Shows: schema.ShowsLines, ShowsKey: "other-servers", Scope: schema.ScopeRow, Help: "Look for other DHCP servers on the interface now: sends a DISCOVER with the broadcast flag, and lists whoever answers."},
		{Name: "reclaim", Scope: schema.ScopeEither, Help: "Reclaim expired leases now. Kea does this for every DHCP server on the box, not just this one."},
	},
}

// Network is the options for one IPv4 prefix: one Kea subnet.
var Network = schema.Object{
	Path: NetworkPath, Title: "DHCP networks", Kind: schema.Collection, Key: "address",
	Help: "Options handed out for one IPv4 prefix: a Kea subnet, with a permanent subnet id.",
	Fields: []schema.Field{
		req("address", prefix4, general, "The prefix. The server whose pool, interface address or relay falls in it serves it."),
		f("gateway", schema.Set(schema.Or(ipv4, "self"), 8), []any{"self"}, optionsG, "Routers, option 3. self is the server's address on the network. Empty sends none."),
		f("netmask", schema.Or(schema.Int(0, 32), "auto"), "auto", optionsG, "Option 1, the subnet mask. auto is the prefix's own length."),
		f("dns-server", schema.Set(schema.Or(ipv4, "self"), 8), []any{"self"}, optionsG, "Option 6. self is the server's address on the network."),
		f("dns-none", schema.Bool, false, optionsG, "Send no DNS servers at all."),
		f("ntp-server", schema.Set(schema.Or(ipv4, "self"), 8), nil, optionsG, "Option 42: the NTP servers clients should use."),
		f("domain", DomainName, nil, optionsG, "Option 15, and the zone this network's lease names go in. Unset is the interface's domain, from /ip/settings/interface."),
		f("domain-search", schema.List(DomainName, 32), nil, optionsG, "Option 119. Unset is the interface's domain, from /ip/settings/interface."),
		f("routes", schema.List(Route, 64), nil, optionsG, "Classless routes, option 121 (RFC 3442), as prefix,router."),
		f("routes-legacy", schema.Bool, false, optionsG, "Send the same routes as option 249 too, for clients that only know that."),
		f("mtu", schema.Or(schema.Int(68, 65535).In("bytes"), "none"), "none", optionsG, "Option 26: the interface MTU clients should use. none sends none."),
		f("wins-server", schema.Set(ipv4, 8), nil, optionsG, "NetBIOS name servers, option 44."),
		f("server-identifier", schema.Or(ipv4, "auto"), "auto", optionsG, "Option 54, the server identifier. auto is the address the reply leaves from, or, on a network with a high-availability virtual address, that address, so renewals reach whichever box is active."),
		f("ipv6-only-preferred", schema.Or(schema.Duration(300*time.Second, 4294967294*time.Second), "none"), "none", optionsG, "Option 108 (RFC 8925): a host that can live on IPv6 alone leaves IPv4 for this long."),
		f("captive-portal-url", schema.String(255), nil, optionsG, "Option 114 (RFC 8910), for an outside portal. At most 255 bytes, the most an option holds."),
		f("next-server", schema.Or(ipv4, "none"), "none", boot, "The boot server's address, siaddr."),
		f("boot-file-name", schema.String(128), nil, boot, "The boot file, in the file field."),
		f("boot-file-option", schema.Bool, false, boot, "Send boot-file-name as option 67 as well, for clients that read only that."),
		f("boot-server-name", schema.String(64), nil, boot, "The boot server's name, sname."),
		f("tftp-server-name", schema.String(255), nil, boot, "Option 66: the TFTP server's name."),
		f("dhcp-options", schema.Set(Name, 64), nil, optionsG, "/ip/dhcp-server/option rows sent on this network."),
		f("lease-max", schema.Or(schema.Int(1, 1<<24), "unlimited"), nil, limits, "The most leases this network holds at once, so a guest or DMZ network can't run its pool dry. Unset is the server's lease-max; unlimited is no limit here whatever the server says. A client past it gets nothing."),
		f("dns-register", schema.Enum("none", "static-only", "all"), "all", namesG, "Whose names go in /ip/dns: no lease's, static leases' only, or every lease's. static-only suits a guest network."),
		f("dns-zone-type", schema.Enum("static", "transparent"), "static", namesG, "The type of the domain's local zone. static answers every name under it from leases and records alone, so unknown internal names never leave the box; transparent asks upstream for what isn't held."),
		f("dns-ptr", schema.Bool, true, namesG, "Register a PTR record for each lease's address, in the address's reverse zone."),
		f("dns-ttl-max", schema.Or(schema.Duration(time.Second, 7*24*time.Hour), "unlimited"), "unlimited", namesG, "The longest TTL a lease's records get. Without it the TTL is the lease time."),
		f("ignore-client-names", schema.Bool, false, namesG, "Never take a name from what the client sent: only a static lease's host-name, or a generated one."),
		f("generate-names", schema.Bool, false, namesG, "Give a lease with no name one made from its MAC, host-<mac>."),
		f("register-self", schema.Bool, true, namesG, "Register the box's own name, its identity name in the domain, at its address on this network."),
	},
	Status: []schema.StatusField{
		st("registered-names", schema.Gauge("count"), "Names in /ip/dns from this network's leases now, and the box's own."),
		st("name-conflicts", schema.Gauge("count"), "Leases whose name was refused or lost to another: a static record, a static lease, or an earlier lease."),
		st("server", anyStr, "Which server serves it, or none."),
		st("subnet-id", schema.ID, "Its Kea subnet id, kept for the row's life."),
		st("pool-total", schema.Gauge("count"), "Addresses in this network's share of the pool."),
		st("pool-used", schema.Gauge("count"), "Of those addresses, how many are assigned."),
		st("pool-free", schema.Gauge("count"), "Of those addresses, how many are free."),
		st("active-leases", schema.Gauge("count"), "Leases now held in it."),
		st("declined-addresses", schema.Gauge("count"), "Addresses a client said were in use, held for decline-probation."),
	},
	Actions:  []schema.Action{{Name: "reregister", Scope: schema.ScopeRow, Help: "Rebuild this network's lease records in the resolver from the lease table now."}},
	Allocate: []schema.PoolName{schema.PoolDHCPSubnet},
}

// leaseStatus are a lease's live fields, on a static lease and on an active one alike.
func leaseStatus() []schema.StatusField {
	return []schema.StatusField{
		st("status", schema.StateWords("bound=ok,offered=warning,waiting=warning,blocked=error,declined=error,expired=error,registered=ok,released=off,unknown=unknown"), "The lease's state: bound, offered, waiting (a static lease not in use), blocked, declined, expired, registered (an address a host registered), released, or unknown (a state number this build does not know)."),
		st("dynamic", schema.Bool, "True when the lease isn't from a static lease."),
		st("active-address", schema.LinkIP, "The address it holds."),
		st("active-mac-address", schema.MAC, "The client's MAC address, as Kea has it."),
		st("active-client-id", schema.FromNetwork(anyStr), "The client identifier (option 61), as Kea has it."),
		st("active-server", anyStr, "Which DHCP server gave the lease."),
		st("host-name", schema.FromNetwork(anyStr), "The host name the client sent, as received. It is escaped when shown."),
		st("class-id", anyStr, "The client's vendor class (option 60), from its last request."),
		st("user-class", schema.FromNetwork(anyStr), "The client's user class (option 77), from its last request."),
		st("requested-options", list, "The options the client asked for (option 55), from its last request."),
		st("classes", list, "The classes Kea put the client in."),
		st("expires-after", schema.Timespan("s").OrUnlimited(), "Time left on the lease."),
		st("lease-time", schema.Timespan("s"), "The lease's length in seconds, as given."),
		st("last-seen", schema.Time, "When the client's last transaction was (Kea's cltt)."),
		st("age", schema.Timespan("s"), "How long since the lease was first bound. Left out for a lease that has not been bound."),
		st("active-aliases", list, "The aliases the lease's address is in now."),
		st("interface", anyStr, "The interface the client's last request came in on."),
		st("relay-address", schema.LinkIP, "The relay it came through (giaddr), if any."),
		st("active-agent-circuit-id", anyStr, "The relay's circuit id (option 82 sub-option 1), from Kea's extended info."),
		st("active-agent-remote-id", anyStr, "The relay's remote id (option 82 sub-option 2)."),
		st("dns-name", schema.FromNetwork(anyStr), "The name its records have in /ip/dns, or empty."),
		st("dns-state", schema.StateWords("registered=ok,registered-no-ptr=warning,shadowed=error,conflict-static=error,conflict-lease=error,invalid-name=error,no-name=warning,no-domain=warning,off=off,mac-mismatch=error,mac-unknown=info"), "registered, registered-no-ptr, shadowed, conflict-static, conflict-lease, invalid-name, no-name, no-domain, off, or for DHCPv6 mac-mismatch or mac-unknown."),
	}
}

// Lease is a static lease: a Kea reservation.
var Lease = schema.Object{
	Path: LeasePath, Title: "DHCP static leases", Kind: schema.Collection,
	Help: "A static lease: a reservation by MAC, client id or relay circuit id, with an address, a host name, options and classes. Leases handed out from pools are under /ip/dhcp-server/active.",
	Fields: []schema.Field{
		req("server", Name, general, "Which /ip/dhcp-server's networks the lease belongs to."),
		f("mac-address", schema.MAC, nil, general, "Who it's for, by MAC. One of mac-address, client-id and agent-circuit-id."),
		f("client-id", ClientID, nil, general, "Who it's for, by option 61."),
		f("agent-circuit-id", AgentID, nil, general, "Who it's for, by the relay's circuit id: the port behind the relay."),
		f("address", ipv4, nil, general, "The address it gets. Unset gives one from the pool, with this lease's other settings."),
		f("host-name", Hostname, nil, general, "A name for it, which wins over what the client sends."),
		f("aliases", schema.Set(aliasName, 32), nil, general, "Firewall aliases its address joins."),
		f("alias-mode", schema.Enum("bound", "always"), "bound", general, "bound adds its address to its aliases only while the lease is bound. always keeps it there even while the lease is off, so rules keep matching."),
		f("block-access", schema.Bool, false, general, "Answer it nothing at all, on this lease's server only. Denies DHCP only, not traffic."),
		f("dns-register", schema.Bool, true, namesG, "Register its name in /ip/dns while it holds an address."),
		f("lease-time", schema.Or(Lifetime, "server"), "server", general, "Its own lease time."),
		f("classes", schema.Set(Name, 16), nil, general, "Classes it's put in, with what they give."),
		f("dhcp-options", schema.Set(Name, 64), nil, optionsG, "/ip/dhcp-server/option rows for it alone."),
		f("routes", schema.List(Route, 64), nil, optionsG, "Classless routes for it alone, option 121."),
		f("next-server", schema.Or(ipv4, "none"), "none", boot, "Its boot server, siaddr."),
		f("boot-file-name", schema.String(128), nil, boot, "Its boot file."),
		f("boot-server-name", schema.String(64), nil, boot, "Its boot server's name, sname."),
	},
	Status: leaseStatus(),
	Actions: []schema.Action{
		{Name: "import", Scope: schema.ScopeObject, Help: "Load static leases from a file into a candidate.", Args: importArgs(false)},
		{Name: "export", Result: schema.ResultFile, Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Write the static leases in an import format.", Args: []schema.Field{
			{Name: "format", Type: schema.Enum("csv", "cli", "kea"), Default: "csv", Help: "csv, cli statements, or Kea reservations as JSON."},
			{Name: "server", Type: Name, Help: "One server's only."},
		}},
	},
}

func importArgs(v6 bool) []schema.Field {
	formats := []string{"csv", "cli", "dhcp-host", "ethers", "kea"}
	if v6 {
		formats = []string{"csv", "cli", "kea"}
	}
	return []schema.Field{
		{Name: "data", Type: schema.Text(4 << 20), Required: true, Help: "The file's contents."},
		{Name: "format", Type: schema.Enum(formats...), Default: "csv", Help: "csv with a header row, cli statements, dhcp-host lines, /etc/ethers lines, or Kea reservations as JSON."},
		{Name: "server", Type: Name, Required: true, Help: "The server the leases are for, unless a line names one."},
		{Name: "candidate", Type: schema.String(64), Required: true, Help: "The candidate to fill."},
		{Name: "on-duplicate", Type: schema.Enum("error", "skip"), Default: "error", Help: "A lease for a client that already has one in the candidate: refuse the file, or leave the one there."},
		{Name: "on-error", Type: schema.Enum("stop", "skip"), Default: "stop", Help: "A line that doesn't parse: stop and import nothing, or skip it."},
	}
}

// Active is the leases Kea holds now.
var Active = schema.Object{
	Path: ActivePath, Title: "DHCP leases", Kind: schema.Collection, View: true,
	Help:   "Every lease kea-dhcp4 holds now, static and dynamic, read from its control socket. Filter with ?server=, ?address=, ?mac-address=.",
	Status: append([]schema.StatusField{st("address", schema.LinkIP, "The leased address.")}, leaseStatus()...),
	Actions: []schema.Action{
		{Name: "make-static", Scope: schema.ScopeRow, Help: "Copies a lease into a static lease in a candidate, so the client keeps this address.", Args: []schema.Field{
			{Name: "candidate", Type: schema.String(64), Required: true, Help: "Where the static lease goes."},
			{Name: "by", Type: schema.Enum("mac-address", "client-id"), Default: "mac-address", Help: "What it's matched by."},
		}},
		{Name: "remove", Impact: schema.ImpactDestroys, Scope: schema.ScopeRow, Help: "Delete a dynamic lease from Kea now, so its address is free. The client keeps using it until it renews and is told no."},
	},
}

// History is the leases that were.
var History = schema.Object{
	Path: HistoryPath, Title: "DHCP server lease history", Kind: schema.Collection, View: true,
	Help: "One row per binding: who had which address, from when to when. Kept on the state dataset, under the session-history limit. Filter with ?address=, ?mac-address=, ?at= for who had it then.",
	Status: []schema.StatusField{
		st("address", schema.LinkIP, "The address."), st("mac-address", schema.MAC, "The client's MAC."),
		st("client-id", schema.FromNetwork(anyStr), "Option 61."), st("host-name", schema.FromNetwork(anyStr), "What the client sent."),
		st("server", anyStr, "Which server."), st("start", anyStr, "When it was first bound."),
		st("end", anyStr, "When it ended, or empty while it lasts."),
		st("end-reason", anyStr, "released, expired, declined, removed, or reassigned."),
		st("renewals", schema.Counter("count"), "How many times it was renewed."),
	},
}

// Option is a custom DHCPv4 option, by code.
var Option = schema.Object{
	Path: OptionPath, Title: "DHCP options", Kind: schema.Collection, Key: "name",
	Help:   "One DHCPv4 option with its value, sent wherever a network, static lease or class names it. A code Kea doesn't know gets a definition from type.",
	Fields: optionFields(254, "dhcp4", "vendor-encapsulated", "vivso"),
	Status: []schema.StatusField{
		st("raw-value", anyStr, "The option's bytes, in hex, as sent, from Kea's own encoding."),
		st("kea-name", anyStr, "Kea's name for a code it knows."),
		st("used-by", list, "Networks, static leases and classes that send it."),
	},
}

func optionFields(maxCode int64, spaces ...string) []schema.Field {
	return []schema.Field{
		req("name", Name, general, "What networks, static leases, classes and servers call it."),
		req("code", schema.Int(1, maxCode), general, "The option's code number."),
		f("type", schema.Enum(OptionTypes...), "auto", general, "Its data type. auto is Kea's own definition, for a code it knows."),
		f("array", schema.Bool, false, general, "A list of values of type, comma-separated."),
		f("value", schema.String(4096), nil, general, "The value, as type has it: hex for binary."),
		f("space", schema.Enum(spaces...), spaces[0], general, "Which option space: the top level, or vendor sub-options, which need vendor-id."),
		f("vendor-id", schema.Or(schema.Int(1, 4294967295), "none"), "none", general, "The vendor's enterprise number, for vendor sub-options. none for the top level."),
		f("vendor-class", schema.String(255), nil, general, "Send only to clients whose vendor class starts with this."),
		f("force", schema.Bool, false, general, "Send it even when the client didn't ask for it."),
		f("never-send", schema.Bool, false, general, "Never send it, even where something else would."),
	}
}

func classFields(v6 bool) []schema.Field {
	fs := []schema.Field{
		req("name", Name, general, "What servers, pools and leases call it."),
		f("match", schema.Enum("all", "any"), "all", match, "Whether a client must match every match setting given, or any one."),
		f("vendor-class", schema.String(255), nil, match, "The vendor class starts with this: option 60, or DHCPv6's 16."),
		f("user-class", schema.String(255), nil, match, "The user class is this: option 77, or DHCPv6's 15."),
		f("mac-prefix", schema.Set(MACPrefix, 32), nil, match, "The client's MAC starts with one of these."),
		f("client-arch", schema.Set(schema.Int(0, 65535), 16), nil, match, "The client's architecture, option 93 or DHCPv6's 61, is one of these: 0 BIOS, 7 and 9 x86-64 UEFI, 11 ARM64 UEFI, 16 HTTP UEFI."),
		f("interface", schema.IfName, nil, match, "The request came in on this interface."),
		f("expression", Expression, nil, match, "A Kea classification expression, for anything else."),
		f("dhcp-options", schema.Set(Name, 64), nil, results, "Options its members get."),
		f("lease-time", schema.Or(Lifetime, "server"), "server", results, "Its members' lease time."),
		f("min-lease-time", schema.Or(Lifetime, "server"), "server", results, "The shortest its members may ask for."),
		f("max-lease-time", schema.Or(Lifetime, "server"), "server", results, "The longest its members may ask for."),
		f("drop", schema.Bool, false, results, "Answer its members nothing at all."),
		f("packet-rate-limit", schema.Or(schema.Int(1, 1000000).In("packet/s"), "unlimited"), "unlimited", limits, "Packets a second its members are answered, all together; the rest are dropped."),
		f("lease-limit", schema.Or(schema.Int(1, 1<<24), "unlimited"), "unlimited", limits, "The most leases its members hold at once."),
	}
	if v6 {
		return append(fs,
			f("remote-id", AgentID, nil, match, "The relay's remote id, option 37, is this."),
			f("interface-id", AgentID, nil, match, "The relay's interface id, option 18, is this."),
			f("relay-address", schema.Set(ipv6, 16), nil, match, "The relay's link address is one of these."),
			f("preferred-lifetime", schema.Or(Lifetime, "server"), "server", results, "Its members' preferred lifetime."),
		)
	}
	return append(fs,
		f("circuit-id", AgentID, nil, match, "The relay's circuit id, option 82's first sub-option, is this."),
		f("remote-id", AgentID, nil, match, "The relay's remote id, option 82's second sub-option, is this."),
		f("relay-address", schema.Set(ipv4, 16), nil, match, "The relay's address, giaddr, is one of these."),
		f("next-server", schema.Or(ipv4, "none"), "none", results, "Its members' boot server, siaddr."),
		f("boot-file-name", schema.String(128), nil, results, "Its members' boot file."),
		f("boot-server-name", schema.String(64), nil, results, "Its members' boot server's name."),
		f("offer-lifetime", schema.Or(schema.Duration(time.Second, time.Hour), "server"), "server", results, "How long an address offered to a member is held."),
	)
}

// Class is a DHCPv4 client class.
var Class = schema.Object{
	Path: ClassPath, Title: "DHCP classes", Kind: schema.Collection, Key: "name",
	Help:   "A set of clients, by what they send or where they are, which can get their own options, boot settings, lease times and limits, or be the only ones a server or pool serves.",
	Fields: classFields(false),
	Status: []schema.StatusField{
		st("used-by", list, "Servers, pools and static leases naming it."),
		st("active-leases", schema.Gauge("count"), "Leases now held by its members."),
		st("kea-test", anyStr, "The classification expression Kea is actually given, built from the match settings."),
	},
}

// Pool is a named set of IPv4 ranges.
var Pool = schema.Object{
	Path: PoolPath, Title: "Address pools", Kind: schema.Collection, Key: "name",
	Help: "A named set of IPv4 ranges a DHCP server hands out.",
	Fields: []schema.Field{
		req("name", Name, general, "What a DHCP server's address-pool calls it."),
		req("ranges", schema.List(PoolRange, 64), general, "Ranges or prefixes, such as 192.0.2.100-192.0.2.199."),
		f("classes", schema.Set(Name, 16), nil, general, "Only clients in one of these classes get its addresses. Empty is everyone the server serves."),
	},
	Status: []schema.StatusField{
		st("total", schema.Gauge("count"), "Addresses in the pool."),
		st("used", schema.Gauge("count"), "Of those, how many are assigned, from Kea's pool statistics."),
		st("available", schema.Gauge("count"), "Of those, how many are free."),
		st("declined", schema.Gauge("count"), "Addresses held for decline-probation after a client said they were in use."),
	},
}

func settingsFields(v6 bool) []schema.Field {
	fs := []schema.Field{
		f("decline-probation", schema.Duration(0, 365*24*time.Hour), "24h", "Leases", "How long an address a client declined is held before it's used again."),
		f("reclaim-interval", schema.Or(schema.Duration(time.Second, 24*time.Hour), "none"), "10s", "Leases", "How often expired leases are reclaimed. none leaves them until a client wants the address."),
		f("max-reclaim-leases", schema.Int(0, 1000000), 100, "Leases", "Leases reclaimed at most in one go. 0 is no limit."),
		f("max-reclaim-time", schema.Int(0, 100000).In("ms"), 250, "Leases", "The longest one reclaiming pass may take, in milliseconds. 0 is no limit."),
		f("unwarned-reclaim-cycles", schema.Int(0, 1000), 5, "Leases", "Reclaiming cycles that leave leases behind before Kea warns."),
		f("hold-reclaimed-time", schema.Or(schema.Duration(time.Second, 365*24*time.Hour), "none"), "1h", "Leases", "How long a reclaimed lease is kept, so a returning client gets its address back. none removes it at once."),
		f("flush-reclaimed-interval", schema.Or(schema.Duration(time.Second, 24*time.Hour), "none"), "25s", "Leases", "How often reclaimed leases past hold-reclaimed-time are removed."),
		f("lfc-interval", schema.Or(schema.Duration(time.Second, 7*24*time.Hour), "none"), "1h", "Leases", "How often kea-lfc compacts the lease file, which stops it growing without limit."),
		f("lease-checks", schema.Enum("none", "warn", "fix", "fix-del", "del"), "warn", "Leases", "What Kea does with a stored lease that no longer fits its subnet when it loads the leases: none ignores it, warn logs it, fix moves it to a fitting subnet, fix-del does that or deletes it, and del deletes it."),
		f("multi-threading", schema.Bool, true, "Performance", "Process packets on several threads."),
		f("thread-pool-size", schema.Or(schema.Int(1, 256).In("count"), "auto"), "auto", "Performance", "Threads, with multi-threading. auto is one per CPU."),
		f("packet-queue-size", schema.Int(1, 65535).In("count"), 64, "Performance", "Packets queued per thread before more are dropped, with multi-threading."),
		f("parked-packet-limit", schema.Int(0, 65535), 256, "Performance", "Packets held while a hook, such as conflict detection's ping, works. 0 is no limit."),
		f("statistic-sample-count", schema.Int(0, 1000), 20, "Statistics", "Samples Kea keeps of each statistic. 0 keeps by age only."),
		f("statistic-sample-age", schema.Duration(0, 24*time.Hour), "0s", "Statistics", "The age of the oldest sample kept. 0 keeps by count only."),
		f("log-level", schema.Enum("error", "warn", "info", "debug"), "warn", "Logging", "How much Kea logs: error, warn, info or debug. debug is very verbose."),
		f("log-dhcp", schema.Bool, false, "Logging", "Log every packet and lease decision, at info."),
		f("forensic-log", schema.Bool, false, "Forensic log", "Write a line for every lease handed out, renewed or released, to the log dataset, as some jurisdictions require."),
		f("forensic-log-days", schema.Int(1, 3650), 90, "Forensic log", "Days of forensic log kept. A file is written each day."),
		f("forensic-request-format", Expression, nil, "Forensic log", "A Kea expression whose value each line logs from the request, in place of the default text."),
		f("forensic-response-format", Expression, nil, "Forensic log", "The same for the response."),
		f("lenient-option-parsing", schema.Bool, false, "Compatibility", "Take a packet with a badly formed option rather than dropping it."),
	}
	if v6 {
		return append(fs,
			f("server-duid-type", schema.Enum("LLT", "EN", "LL"), "LLT", "Server identity", "The server DUID's type, made once and kept on the state dataset, so it survives updates. On a high-availability pair with a virtual address on a served interface, it is one EN DUID shared by both boxes, from the enterprise number and identifier below if you set them, and the type is ignored."),
			f("server-duid-enterprise-id", schema.Int(0, 4294967295), 0, "Server identity", "With server-duid-type=EN: the enterprise number."),
			f("server-duid-identifier", schema.String(256), nil, "Server identity", "With server-duid-type=EN: the identifier, in hex. Empty makes one."),
		)
	}
	return append(fs,
		f("socket-type", schema.Enum("raw", "udp"), "raw", "Sockets", "raw answers clients that have no address yet directly. udp only works for relayed clients."),
		f("outbound-interface", schema.Enum("same-as-inbound", "use-routing"), "same-as-inbound", "Sockets", "Where replies leave: back where the request came in, or wherever the routing table says."),
		f("other-server-probe", schema.Or(schema.Duration(time.Minute, 7*24*time.Hour), "none"), "1h", "Other servers", "How often each served interface is probed for other DHCP servers, besides at start."),
		f("echo-client-id", schema.Bool, true, clients, "Send the client's identifier back in replies, as RFC 6842 asks."),
		f("ignore-server-identifier", schema.Bool, false, "Compatibility", "Answer a request naming another server's identifier, for a network that moved."),
		f("ignore-link-selection", schema.Bool, false, "Compatibility", "Ignore a relay's link selection sub-option, using giaddr instead."),
		f("exclude-first-last-24", schema.Bool, false, "Compatibility", "Never hand out .0 or .255 in a prefix wider than a /24."),
	)
}

// Settings is what all of kea-dhcp4 shares.
var Settings = schema.Object{
	Path: SettingsPath, Title: "DHCP server settings", Kind: schema.Singleton,
	Help:   "What every DHCPv4 server shares: kea-dhcp4's lease handling, threads, sockets, logging and the forensic log.",
	Fields: settingsFields(false),
	Status: daemonStatus(),
	Actions: []schema.Action{
		{Name: "restart", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Restart kea-dhcp4. Leases are kept; clients mid-transaction retry."},
		{Name: "reclaim", Scope: schema.ScopeObject, Help: "Reclaim expired leases now."},
		{Name: "reset-statistics", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Set Kea's counters back to zero."},
	},
}

func daemonStatus() []schema.StatusField {
	return []schema.StatusField{
		st("state", schema.StateWords("running=ok,stopped=off,starting=info,failed=error"), "running, stopped (no server is configured), starting or failed."),
		st("pid", schema.ID, "Kea's process id."),
		st("uptime", schema.Timespan("s"), "How long Kea has run, from status-get. Left out while it is not running."),
		st("reloads", schema.Timespan("s"), "Seconds since Kea's configuration was last reloaded, from status-get. Left out when it could not be read."),
		st("sockets", anyStr, "ready, retrying or failed, from status-get, with what failed. Left out when it could not be read."),
		st("multi-threading", schema.Bool, "Whether Kea runs multi-threaded, from status-get. Left out when it could not be read."),
		st("thread-pool-size", schema.Gauge("count"), "Threads Kea runs, from status-get. Left out when it could not be read."),
		st("packet-queue-size", schema.Gauge("count"), "Packets Kea queues per thread, from status-get. Left out when it could not be read."),
		st("config-hash", anyStr, "Kea's hash of the config it runs, which the core checks against what it wrote."),
		st("version", anyStr, "Kea's version."),
		st("last-error", anyStr, "The last thing that went wrong starting or reloading it."),
		st("lease-file", anyStr, "Where its leases are."),
		st("config-file", anyStr, "The generated config, as written."),
	}
}
