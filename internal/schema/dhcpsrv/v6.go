package dhcpsrv

import (
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// DelegatePool is where delegated prefixes come from: a literal prefix, or a /ipv6/pool's name,
// which follows the upstream delegation.
var DelegatePool = schema.Or(sample(schema.Canonical(64, func(s string) (string, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		if !p.Addr().Is6() || p.Masked() != p || p.Addr().Zone() != "" {
			return "", errors.New("must be an IPv6 prefix with no host bits, or a pool's name")
		}
		return p.String(), nil
	}
	if !nameRE.MatchString(s) {
		return "", errors.New("must be an IPv6 prefix, or a /ipv6/pool's name")
	}
	return s, nil
}), "2001:db8:0:100::/56").Suggesting("/ipv6/pool", "name"), "none")

var hexID = regexp.MustCompile(`^[0-9a-fA-F]{1,16}$`)

// SubnetID is a piece's number within a prefix, in hex as in an address.
var SubnetID = sample(schema.Canonical(16, func(s string) (string, error) {
	if !hexID.MatchString(s) {
		return "", errors.New("must be a number in hex, such as 10")
	}
	n, _ := strconv.ParseUint(s, 16, 64)
	return strconv.FormatUint(n, 16), nil
}), "10")

// Server6 is a DHCPv6 service on one interface.
var Server6 = schema.Object{
	Path: Server6Path, Title: "DHCPv6 servers", Kind: schema.Collection, Key: "name",
	Help: "Stateful DHCPv6 on one interface, served by kea-dhcp6: addresses from the interface's own /64s, prefixes delegated to routers behind it, and options for hosts on SLAAC. Off unless configured.",
	Fields: append(append([]schema.Field{
		req("name", Name, general, "The server's name, which other rows use to refer to it."),
		req("interface", schema.IfName, general, "Where its clients are, or where their relays' messages arrive."),
		f("addresses", schema.Bool, false, general, "Hand out addresses (IA_NA) from each /64 the interface has, so they follow a delegated prefix as the interface does."),
		f("address-range", HostRange, "::1000-::ffff", general, "The host part of the addresses handed out, within each /64."),
		f("address-prefixes", schema.Enum("all", "global", "ula"), "all", general, "Which of the interface's /64s addresses come from."),
		f("delegate-pool", DelegatePool, "none", "Delegation", "Where delegated prefixes come from: a prefix, or a /ipv6/pool. The interface's own /64s, and every other /64 the box uses in it, are never delegated."),
		f("delegate-length", schema.Int(48, 64), 60, "Delegation", "The size of each delegation."),
		f("delegate-exclude", schema.Set(SubnetID, 64), nil, "Delegation", "More /64s of the pool, by subnet-id, never delegated."),
		f("relay", schema.Set(ipv6, 16), nil, general, "The relays' link addresses, for clients behind a relay. Empty is clients on the interface itself."),
		f("rapid-commit", schema.Bool, false, general, "Answer a Solicit with a Reply at once when the client asks (RFC 8415). Only safe when this is the one server."),
		f("preference", schema.Int(0, 255), 0, general, "Option 7, for clients choosing between servers. 255 makes clients take this one at once."),
		f("aliases", schema.Set(aliasName, 32), nil, general, "Firewall aliases each leased address joins."),
		f("address-registration", schema.Bool, true, general, "Take RFC 9686 registrations of addresses hosts made themselves, for their DNS names."),
		f("dns-register", schema.Enum("none", "static-only", "all"), "all", namesG, "Whose names go in /ip/dns from this server: no lease's or registration's, only hosts with a static lease's, or every one's. A static lease's own dns-register can only narrow it."),
		f("dns-server", schema.Set(schema.Or(ipv6, "self"), 8), []any{"self"}, optionsG, "Option 23. self is the box's addresses on the interface. Empty sends none. Named as on the DHCPv4 network."),
		f("domain-search", schema.List(DomainName, 32), nil, optionsG, "Option 24. Unset is the interface's domain, from /ip/settings/interface."),
		f("ntp-server", schema.Set(schema.Or(ipv6, "self"), 8), nil, optionsG, "Option 56, and SNTP's option 31. Named as on the DHCPv4 network."),
		f("information-refresh-time", schema.Or(schema.Duration(600*time.Second, 4294967294*time.Second), "auto", "none"), "auto", optionsG, "Option 32: how often hosts with no lease ask again. auto is 4h on an interface whose prefixes come from a delegation, and none elsewhere."),
		f("captive-portal-url", schema.String(512), nil, optionsG, "Option 103 (RFC 8910), for an outside portal."),
		f("dhcp-options", schema.Set(Name, 64), nil, optionsG, "/ipv6/dhcp-server/option rows sent on this interface."),
	}, lifetimes6()...),
		f("unknown-client-policy", schema.Enum("allow", "parking", "deny"), "allow", clients, "What a client with no static lease gets: addresses and prefixes, short parking ones, or nothing."),
		f("parking-lease-time", schema.Duration(10*time.Second, 24*time.Hour), "5m", clients, "The valid lifetime an unknown client gets with unknown-client-policy=parking."),
		f("allowed-classes", schema.Set(Name, 32), nil, clients, "Only clients in one of these /ipv6/dhcp-server/class rows are served. Empty is everyone."),
		f("allocator", schema.Enum("iterative", "random", "flq"), "iterative", clients, "How a free address is picked: in order (iterative), at random, or from a free lease queue, which is quickest on a nearly full pool."),
		f("pd-allocator", schema.Enum("iterative", "random", "flq"), "iterative", clients, "How a free delegated prefix is picked: in order (iterative), at random, or from a free lease queue."),
		f("cache-threshold", schema.Int(0, 99).In("percent"), 0, clients, "Hand back the same lease, unchanged, to a client renewing within this share of its lifetime, saving a write. 0 is off."),
		f("cache-max-age", schema.Or(schema.Duration(time.Second, 24*time.Hour), "unlimited"), "unlimited", clients, "The most a reused lease can be aged, with cache-threshold."),
		f("lease-max", schema.Or(schema.Int(1, 1<<24), "unlimited"), "unlimited", limits, "The most addresses the server holds at once. A client past it gets none."),
		f("delegation-max", schema.Or(schema.Int(1, 1<<24), "unlimited"), "unlimited", limits, "The most delegated prefixes the server holds at once. A client past it gets none."),
	),
	Status: []schema.StatusField{
		st("state", schema.StateWords("running=ok,waiting-for-interface=warning,waiting-for-prefix=warning,failed=error,disabled=off").Detailed(), "running, waiting-for-interface, waiting-for-prefix, failed or disabled."),
		st("prefixes", list, "The /64s addresses come from, each with its Kea subnet id."),
		st("delegate-prefix", anyStr, "The prefix delegations come from now, and what's kept out of it."),
		st("active-leases", schema.Gauge("count"), "Addresses held, counted from the lease table."),
		st("pool-total", schema.Gauge("count"), "Addresses its ranges hold."),
		st("pool-free", schema.Gauge("count"), "Of those addresses, how many are free."),
		st("delegations", list, "Prefixes delegated: each with its router's address and its route's state."),
		st("delegations-total", schema.Gauge("count"), "Prefixes its pool holds, from total-pds. Left out when it could not be read."),
		st("delegations-free", schema.Gauge("count"), "Of those prefixes, how many are free. Left out when it could not be read."),
		st("declined-addresses", schema.Gauge("count"), "Held for decline-probation."),
		st("reclaimed-leases", schema.Counter("count"), "Expired leases reclaimed."),
		st("allocation-failures", schema.Counter("count"), "Requests nothing could be found for. Raises an alarm when it rises."),
		st("registered-addresses", schema.Gauge("count"), "Addresses hosts registered (RFC 9686)."),
		st("packets-received", schema.Counter("count"), "Packets Kea received (its pkt6-received), counted across every DHCPv6 server on the box."), st("packets-sent", schema.Counter("count"), "Packets Kea sent (its pkt6-sent), counted across every DHCPv6 server on the box."),
		st("solicits", schema.Counter("count"), "SOLICIT messages Kea received, counted across every DHCPv6 server on the box."), st("advertises", schema.Counter("count"), "ADVERTISE messages Kea sent, counted across every DHCPv6 server on the box."), st("requests", schema.Counter("count"), "REQUEST messages Kea received, counted across every DHCPv6 server on the box."),
		st("replies", schema.Counter("count"), "REPLY messages Kea sent, counted across every DHCPv6 server on the box."), st("renews", schema.Counter("count"), "RENEW messages Kea received, counted across every DHCPv6 server on the box."), st("rebinds", schema.Counter("count"), "REBIND messages Kea received, counted across every DHCPv6 server on the box."),
		st("releases", schema.Counter("count"), "RELEASE messages Kea received, counted across every DHCPv6 server on the box."), st("declines", schema.Counter("count"), "DECLINE messages Kea received, counted across every DHCPv6 server on the box."), st("info-requests", schema.Counter("count"), "INFORMATION-REQUEST messages Kea received, counted across every DHCPv6 server on the box."),
		st("dropped", schema.Counter("packets"), "Packets Kea dropped, counted across every DHCPv6 server on the box."),
		st("last-event", anyStr, "The last lease event for it, and when."),
	},
	Actions: []schema.Action{
		{Name: "reclaim", Scope: schema.ScopeRow, Help: "Reclaim expired leases now. Kea does this for every DHCPv6 server on the box, not just this one."},
	},
	Allocate: []schema.PoolName{schema.PoolDHCPSubnet},
}

func lifetimes6() []schema.Field {
	return []schema.Field{
		f("preferred-lifetime", Lifetime, "45m", timers, "Capped by what's left of the prefix upstream, and by RFC 9096's 2700 s for a delegated one."),
		f("valid-lifetime", Lifetime, "90m", timers, "Capped the same way, and by RFC 9096's 5400 s."),
		f("min-preferred-lifetime", schema.Or(Lifetime, "none"), "none", timers, "The shortest preferred lifetime a client may ask for. none is preferred-lifetime."),
		f("max-preferred-lifetime", schema.Or(Lifetime, "none"), "none", timers, "The longest preferred lifetime a client may ask for. none is preferred-lifetime."),
		f("min-valid-lifetime", schema.Or(Lifetime, "none"), "none", timers, "The shortest valid lifetime a client may ask for. none is valid-lifetime."),
		f("max-valid-lifetime", schema.Or(Lifetime, "none"), "none", timers, "The longest valid lifetime a client may ask for. none is valid-lifetime."),
		f("renew-time", Timer, "auto", timers, "When the client renews (T1). auto is t1-percent of the preferred lifetime."),
		f("rebind-time", Timer, "auto", timers, "When the client rebinds with any server (T2). auto is t2-percent of the preferred lifetime."),
		f("t1-percent", Percent, 5000, timers, "T1 as a share of the preferred lifetime when renew-time is auto, in hundredths of a percent: 5000 is 50%."),
		f("t2-percent", Percent, 8000, timers, "T2 as a share of the preferred lifetime when rebind-time is auto, in hundredths of a percent: 8000 is 80%."),
	}
}

// Lease6 is a static DHCPv6 lease: a Kea reservation.
var Lease6 = schema.Object{
	Path: Lease6Path, Title: "DHCPv6 static leases", Kind: schema.Collection,
	Help: "A static DHCPv6 lease, by DUID or MAC: the host part of an address in each of the server's /64s, and the subnet-id of a delegated prefix, so both follow a prefix change.",
	Fields: []schema.Field{
		req("server", Name, general, "Which /ipv6/dhcp-server it belongs to."),
		f("duid", DUID, nil, general, "Who it's for, by DUID. One of duid and mac-address."),
		f("mac-address", schema.MAC, nil, general, "Who it's for, by MAC, as found in a link-layer DUID, the relay's option 79 or the link-local address a client makes from its MAC. A client with another kind of DUID and a random address has no MAC to find: use its DUID."),
		f("address", HostPart, nil, general, "The host part it gets in each /64 the server hands addresses out from."),
		f("prefix-id", SubnetID, nil, general, "The subnet-id, at delegate-length, of the prefix it's delegated."),
		f("host-name", Hostname, nil, general, "A name for it."),
		f("aliases", schema.Set(aliasName, 32), nil, general, "Firewall aliases its addresses join."),
		f("alias-mode", schema.Enum("bound", "always"), "bound", general, "bound adds its addresses to its aliases only while the lease is bound. always keeps them there even while the lease is off, so rules keep matching."),
		f("block-access", schema.Bool, false, general, "Answer it nothing at all, on this lease's server only."),
		f("dns-register", schema.Bool, true, namesG, "Register its name in /ip/dns while it holds an address."),
		f("classes", schema.Set(Name, 16), nil, general, "Classes it's put in."),
		f("dhcp-options", schema.Set(Name, 64), nil, optionsG, "/ipv6/dhcp-server/option rows for it alone."),
	},
	Status: lease6Status(),
	Actions: []schema.Action{
		{Name: "import", Scope: schema.ScopeObject, Help: "Load static leases from a file into a candidate.", Args: importArgs(true)},
		{Name: "export", Result: schema.ResultFile, Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Write the static leases in an import format.", Args: []schema.Field{
			{Name: "format", Type: schema.Enum("csv", "cli", "kea"), Default: "csv", Help: "csv, cli statements, or Kea reservations as JSON."},
			{Name: "server", Type: Name, Help: "One server's only."},
		}},
	},
}

func lease6Status() []schema.StatusField {
	return []schema.StatusField{
		st("status", schema.StateWords("bound=ok,offered=warning,waiting=warning,blocked=error,declined=error,expired=error,registered=ok,released=off,unknown=unknown"), "The lease's state: bound, waiting (a static lease not in use), blocked, declined, expired, registered (an address a host registered), released, or unknown (a state number this build does not know)."),
		st("dynamic", schema.Bool, "True when the lease isn't from a static lease."),
		st("type", anyStr, "Whether it is an address or a delegated prefix."),
		st("active-address", anyStr, "The address or prefix it holds."),
		st("active-duid", anyStr, "The client's DUID, as Kea has it."),
		st("active-mac-address", schema.MAC, "The client's MAC address, as Kea found it, if it could."),
		st("iaid", schema.Gauge("count"), "The identity association (IA) the lease is in."),
		st("active-server", anyStr, "Which DHCPv6 server gave the lease."),
		st("host-name", schema.FromNetwork(anyStr), "The host name from the client's FQDN option, as received."),
		st("classes", list, "The classes Kea put the client in."),
		st("preferred-lifetime", schema.Timespan("s"), "The preferred lifetime in seconds, as given."),
		st("valid-lifetime", schema.Timespan("s"), "The valid lifetime in seconds, as given."),
		st("expires-after", schema.Timespan("s").OrUnlimited(), "Time left on the lease."),
		st("last-seen", schema.Time, "When the client's last transaction was."),
		st("router", anyStr, "For a delegated prefix: the router's address its route goes by."),
		st("route-state", anyStr, "For a delegated prefix: installed, or why not."),
		st("router-alarm", anyStr, "For a delegated prefix: set when a message for it came from a source other than its router, or another interface. Empty otherwise."),
		st("active-aliases", list, "The aliases the lease's address is in now."),
		st("interface", anyStr, "The interface the client's last message came in on."),
		st("relay-address", schema.LinkIP, "The relay it came through, if any."),
		st("dns-name", schema.FromNetwork(anyStr), "The name its records have in /ip/dns, or empty."),
		st("dns-state", schema.StateWords("registered=ok,registered-no-ptr=warning,shadowed=error,conflict-static=error,conflict-lease=error,invalid-name=error,no-name=warning,no-domain=warning,off=off,mac-mismatch=error,mac-unknown=info"), "registered, registered-no-ptr, shadowed, conflict-static, conflict-lease, invalid-name, no-name, no-domain, off, or for DHCPv6 mac-mismatch or mac-unknown."),
	}
}

// Active6 is the leases kea-dhcp6 holds now.
var Active6 = schema.Object{
	Path: Active6Path, Title: "DHCPv6 leases", Kind: schema.Collection, View: true,
	Help:   "Every lease kea-dhcp6 holds now: addresses and delegated prefixes, static and dynamic, and addresses hosts registered. Filter with ?server=, ?address=, ?duid=.",
	Status: append([]schema.StatusField{st("address", anyStr, "The leased address or prefix.")}, lease6Status()...),
	Actions: []schema.Action{
		{Name: "make-static", Scope: schema.ScopeRow, Help: "Copy a lease into a static lease in a candidate.", Args: []schema.Field{
			{Name: "candidate", Type: schema.String(64), Required: true, Help: "Where the static lease goes."},
		}},
		{Name: "remove", Impact: schema.ImpactDestroys, Scope: schema.ScopeRow, Help: "Delete a dynamic lease from Kea now. A delegated prefix's route goes with it."},
	},
}

// History6 is the DHCPv6 leases that were.
var History6 = schema.Object{
	Path: History6Path, Title: "DHCPv6 lease history", Kind: schema.Collection, View: true,
	Help: "One row per binding of an address or prefix: who had it, from when to when.",
	Status: []schema.StatusField{
		st("address", anyStr, "The address or prefix."), st("type", anyStr, "address, prefix or registered."),
		st("duid", anyStr, "The client's DUID."), st("iaid", schema.Gauge("count"), "The identity association (IA) the lease was in."), st("host-name", schema.FromNetwork(anyStr), "The host name the client sent."),
		st("server", anyStr, "Which DHCPv6 server gave it."), st("router", anyStr, "For a delegated prefix: the router it was delegated to."),
		st("start", anyStr, "When it was first bound."), st("end", anyStr, "When it ended, or empty while it lasts."),
		st("end-reason", anyStr, "released, expired, declined, removed or reassigned."),
		st("renewals", schema.Counter("count"), "How many times it was renewed."),
	},
}

// Option6 is a custom DHCPv6 option.
var Option6 = schema.Object{
	Path: Option6Path, Title: "DHCPv6 options", Kind: schema.Collection, Key: "name",
	Help:   "One DHCPv6 option with its value, sent wherever a server, static lease or class names it.",
	Fields: optionFields(65535, "dhcp6", "vendor"),
	Status: []schema.StatusField{
		st("raw-value", anyStr, "The option's bytes, in hex."),
		st("kea-name", anyStr, "Kea's name for a code it knows."),
		st("used-by", list, "Servers, static leases and classes that send it."),
	},
}

// Class6 is a DHCPv6 client class.
var Class6 = schema.Object{
	Path: Class6Path, Title: "DHCPv6 classes", Kind: schema.Collection, Key: "name",
	Help:   "A set of DHCPv6 clients, by what they send or where they are, with their own options, lifetimes and limits.",
	Fields: classFields(true),
	Status: []schema.StatusField{
		st("used-by", list, "Servers and static leases naming it."),
		st("active-leases", schema.Gauge("count"), "Leases now held by its members."),
		st("kea-test", anyStr, "The classification expression Kea is actually given, built from the match settings."),
	},
}

// Settings6 is what all of kea-dhcp6 shares.
var Settings6 = schema.Object{
	Path: Settings6Path, Title: "DHCPv6 server settings", Kind: schema.Singleton,
	Help:   "What every DHCPv6 server shares: kea-dhcp6's lease handling, its DUID, threads, logging and the forensic log.",
	Fields: settingsFields(true),
	Status: append(daemonStatus(), st("server-duid", anyStr, "The DUID the server answers with, kept on the state dataset so it survives updates.")),
	Actions: []schema.Action{
		{Name: "restart", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Restart kea-dhcp6. Leases and the DUID are kept."},
		{Name: "reclaim", Scope: schema.ScopeObject, Help: "Reclaim expired leases now."},
		{Name: "reset-statistics", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Set Kea's counters back to zero."},
	},
}
