package routing

import (
	"time"

	"flintwall.org/flintwall/internal/schema"
)

var bfdInterval = schema.Duration(time.Millisecond, time.Minute)

// BFD is a block of BFD session parameters.
var BFD = schema.Object{
	Path: BFDPath, Title: "BFD", Kind: schema.Collection, Key: "name",
	Help: "BFD session parameters for interfaces, for multihop sessions, or for a session to a neighbour with no client protocol. A session uses the one block that applies to it, never a mix: the first block in the list whose interfaces match. Live sessions are in /routing/bfd/session.",
	Fields: []schema.Field{
		req("name", nameT, live, general, "A name for the block."),
		f("scope", schema.Enum("interface", "multihop", "neighbor"), "interface", flap, general, "What the block applies to: interface (the interfaces listed), multihop (all multihop sessions), or neighbor (one named neighbour). There is one multihop block per VRF."),
		vrfField(schema.Restart),
		f("interfaces", schema.List(ifPattern, 64), nil, flap, general, "For scope=interface: the interfaces, by name or pattern, the block applies to, with a leading - to leave one out (written before the others, as BIRD takes the first pattern that matches). Every interface when unset. When two blocks can match one interface, the first block in the list that does is the one used."),
		f("neighbor-address", schema.LinkIP, nil, flap, "Neighbor", "For scope=neighbor: the neighbour's address. Gives a BFD session that no routing protocol asked for."),
		f("neighbor-interface", schema.IfName, nil, flap, "Neighbor", "The interface the neighbour is reached through."),
		node(f("neighbor-local-address", LocalAddress, nil, flap, "Neighbor", "The local address of a multihop neighbour session. Required for multihop. Each box of an HA pair keeps its own.")),
		f("neighbor-multihop", schema.Bool, false, flap, "Neighbor", "The neighbour is more than one hop away."),
		f("min-tx", bfdInterval, "300ms", flap, "Timers", "The interval between BFD packets sent once the session is up. The slower of this and the peer's receive interval is used."),
		f("min-rx", bfdInterval, "300ms", flap, "Timers", "The shortest interval between received packets this side will accept. Very short values, such as the routing daemon's own 10 ms, are too fast for PPP links."),
		f("idle-tx", bfdInterval, "1s", flap, "Timers", "The interval between BFD packets sent while the session is not up."),
		f("multiplier", schema.Int(1, 255), 3, flap, "Timers", "How many packets in a row may be missed before the session is declared down. Detection time is this times the receive interval."),
		f("passive", schema.Bool, false, flap, general, "Send no BFD packets until the peer does. At least one side must be active."),
		f("authentication", schema.Enum("none", "simple", "keyed-md5", "keyed-sha1", "meticulous-keyed-md5", "meticulous-keyed-sha1"), "none", flap, "Authentication", "How BFD packets are authenticated. none sends them unprotected; the keyed and meticulous types use the password. Multihop sessions should authenticate (RFC 5883)."),
		f("password", schema.Secret, nil, flap, "Authentication", "The authentication key. Stored as a secret."),
		f("password-id", schema.Int(0, 255), nil, flap, "Authentication", "The id of the key, sent with each packet. 1 when unset."),
	},
	Status: []schema.StatusField{
		st("sessions", schema.Gauge("count"), "How many live sessions use this block."),
		st("implicit", schema.Bool, "Whether the core made this block itself because use-bfd was set with no block configured. Implicit blocks are shown read-only and never written to the config."),
	},
}

// BFDSession is each live BFD session.
var BFDSession = schema.Object{
	Path: BFDSessionPath, Title: "BFD sessions", Kind: schema.Collection, View: true,
	Help: "Each live BFD session, read from the routing daemon.",
	Status: []schema.StatusField{
		st("address", schema.LinkIP, "The neighbour's address."), st("interface", anyStr, "The interface the session runs over."),
		st("session-type", anyStr, "Direct, or Multihop."),
		{Name: "state", Type: schema.StateWords("AdminDown=off,Down=error,Init=off,Up=ok"), Help: "The session state: AdminDown, Down, Init or Up.", Watchable: true},
		st("multihop", schema.Bool, "Whether the session is multihop."),
		st("state-changes", schema.Counter("count"), "How many times the session changed state, from the routing daemon's log."),
		st("remote-state", schema.StateWords("AdminDown=off,Down=error,Init=off,Up=ok"), "The state the neighbour reports for the session."), st("last-change", schema.Time, "When the session last changed state."),
		st("local-diagnostic", anyStr, "Why this side took the session down."), st("remote-diagnostic", anyStr, "The reason the neighbour reports for taking it down."),
		st("local-discriminator", schema.Gauge("count"), "This side's session identifier."), st("remote-discriminator", schema.Gauge("count"), "The neighbour's session identifier."),
		st("transmit-timer", anyStr, "Time left until the next BFD packet is sent."), st("detect-timer", anyStr, "Time left until the session is declared down if no packet arrives."),
		st("local-min-tx", anyStr, "The transmit interval this side asked for."), st("local-min-rx", anyStr, "The receive interval this side asked for."), st("local-multiplier", schema.Gauge("count"), "This side's detection multiplier."),
		st("remote-min-tx", anyStr, "The transmit interval the neighbour asked for."), st("remote-min-rx", anyStr, "The receive interval the neighbour asked for."), st("remote-multiplier", schema.Gauge("count"), "The neighbour's detection multiplier."),
		st("local-demand", schema.Bool, "Whether this side uses demand mode."), st("remote-demand", schema.Bool, "Whether the neighbour uses demand mode."),
		st("auth-type", anyStr, "The authentication type in use."),
		st("client", list, "The peers, neighbours and routes that asked for this session."),
		st("history", list, "Each state change, with its diagnostic, from the routing daemon's log."),
	},
	Actions: []schema.Action{{Name: "show-sessions", Needs: "read", Shows: schema.ShowsTable, ShowsKey: "sessions", ReadOnly: true, Scope: schema.ScopeObject, Help: "Lists BFD sessions, filtered by address, interface, family, or direct or multihop.", Args: []schema.Field{
		{Name: "address", Type: schema.IP, Help: "Only the session to this address."}, {Name: "interface", Type: schema.IfName, Help: "Only sessions on this interface."},
		{Name: "family", Type: schema.Enum("ipv4", "ipv6"), Help: "Only this family."}, {Name: "type", Type: schema.Enum("direct", "multihop"), Help: "Only direct or only multihop sessions."},
	}}},
}
