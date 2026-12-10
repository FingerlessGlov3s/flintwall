// port-mapping lets devices on the networks it serves open a port to themselves, by NAT-PMP (RFC
// 6886) and PCP (RFC 6887) MAP, within limits the operator sets (A-113, A-334). It's an addon: it
// runs sandboxed as its own uid, listens only on the served interfaces' addresses, and opens
// nothing itself: each mapping is an entry it publishes in the port map its instance row grants,
// which the operator's own dest-nat and filter rows use (A-333).
package main

func main() { run() }
