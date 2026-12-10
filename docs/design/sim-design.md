# The simulator walks the compiled table (design)

Decision [A-2263](../spec/14-decisions.md): the simulator evaluates the compiled ruleset itself. This note is the design.

## What was wrong

`internal/recon/fw/simulate.go` was a second model of the ruleset: it read the operator's rows from config and guessed where the compiler put them. It knew two implicit rows of about twenty, tried `stage=raw` rows after management and against the translated packet, kept the old pair after a `redirect`, read two matches differently from the compiler, and did not mention the drops outside a pair's rows. Each gap gave a confident wrong answer.

## The design

**A walker of the compiled table, `internal/compile/nft/nftwalk`.** It takes the compiler's `*nft.Output` (the same lines the box loads, with their tags), a packet, and an environment, and walks the packet through the base chains in the order the kernel's hooks run:

| Packet | Hooks, in order |
|---|---|
| Arriving on an interface | ingress (that device's chains) → prerouting (by priority: raw, conntrack, mangle, dstnat) → route decision → input or forward → postrouting (mangle, srcnat, the WAN guard at 101) for forward |
| Sent by the box (`in-interface` empty) | route → output (raw, conntrack, the route chain, filter) → postrouting |

Within a hook, base chains run by their declared priority, read from the chain's own `type ... hook ... priority ...` text; a chain's `policy` is honoured. Inside a chain, each line is parsed into matches, statements and a verdict; `jump`, `goto`, `return`, `vmap` (with concatenated keys, ranges and prefixes), named and anonymous sets are followed as nft does. Nothing in the walker knows what a pair, a management row or a raw stage is: those are just lines it reaches.

**Conntrack, as far as one packet needs it.** The packet is the first packet of a new connection, a TCP SYN for TCP. `notrack` in raw makes it untracked; ICMP errors and replies with no connection are invalid, and IPv6 neighbour discovery and multicast listener messages are untracked, as the kernel's conntrack treats them. NAT hooks run only for a new, tracked packet. `ct status dnat`, `ct label`, `ct mark`, `ct original ...` follow what the walk itself set.

**Redirect and NAT.** A `dnat`, `redirect`, `snat`, `masquerade` or prefix map (`nptv6`, `netmap`) rewrites the walked packet where the line is, so the route decision after `nat_pre` is made on the translated destination. A redirect makes the destination the box itself, so the packet goes to input and meets `<zone> -> self`, the pair is re-derived.

**What it cannot evaluate, it names.** A match is true, false, or unknown. Unknown is: a set the packet path fills (a rule's `add-src-to-alias`, the per-source rate and limit tables, the takeover gate's set, the offload records), a stateful match (`limit`, `quota`, `numgen`, a count), and a field the described packet does not carry (DSCP, a TTL or hop limit not given, length, MAC, the owner of a socket, the time of day, IPv6 extension headers). A line that is false on a known match is not taken, whatever else is unknown. A line that is unknown and has an effect (a verdict, a jump or goto into a chain with one, a mark or NAT) is listed in `may-match` by what it is, in words, and the walk goes on as if it did not match, as before. A line with no effect (a counter or a log) is passed silently. A line the walker cannot parse is listed the same way, not skipped silently.

**What it asks the box.** The route (with the packet's mark and in-interface), whether an address is local, an interface's address for masquerade and redirect, and the contents of the sets the control plane fills (aliases, `dst-interface`). The reverse-path check is the route back to the source, strict or loose as the line says.

**The firewall's side.** `fw.Evaluate` compiles the config with the firewall's own `Compile` (the same `nft.Input` the box applies with), walks it, and maps the result onto the existing answer: route, zones, pair (the pair chain the dispatch entered), rows checked, the rule (an operator row's name, `management`, `dnat-companion:<name>`, `default`, `default (no row)`, `unzoned-deny`, `no-route`, or the box's own row in words), the verdict, the NAT rows, `may-match`, `unresolved-hostnames`, and a new `path`: each hook's base chain and how it ended. Rows that have no zone number yet (a candidate before allocation, the lockout check's configs) get numbers for the simulation only; numbers that are real ports (a WireGuard listen port) are never invented. The listener view and the lockout check use the same function, so all three read the compiled table.

**ICMP types.** Falls out: the walker reads `icmp type != echo-request` as nft does (only ICMP), and `meta nfproto ipv6 meta l4proto ipv6-icmp` for a service's `icmp` on IPv6. The service packets the action builds from a service stay as they are.

## What stays out

- Packets after the first: the walker is asked about a new connection. A reply or an established packet would need the connection's record, which a described packet does not have; rows that need one are false (state is known to be new) or unknown (a helper, bytes).
- Tables other than Flintwall's (an addon's own table, the trace table): the compiled output is Flintwall's table alone, and the result says the walk is of that table.
- The flowtable: a new connection is not offloaded.

## How it is tested

1. **Agreement test** (`internal/recon/fw/simagree_test.go`): one config with zones, policies, rules of every common shape, `stage=raw`, `track=no`, a port forward with a companion, a redirect, an nptv6 row, management, a tunnel's `allow-from`, routing peers, rpf, per-source rate and limit, and a stateless pair. A list of packets, IPv4 and IPv6, each with an expected verdict and rule written by hand from the policy as an operator reads it (the independent policy), not from either implementation. Each deny has a positive control: the same packet changed in one field is accepted. Both the walker over the compiled table and the expected list must agree.
2. **The review's cases**, each a test that failed on the earlier simulator.
3. **The walker's own tests**: nft semantics on hand-written lines (sets, vmaps, concatenations, ranges, negation, `&` masks, jump and goto and return, policies, priorities), each with a near miss.
4. **Every line parses**: every line the compiler's own tests produce is parsed; a line the walker cannot read fails the test, so a new construct in the compiler is noticed at once, not as a silent wrong answer.
5. Break checks with `test/lab/mutate.pl` on the walker.
