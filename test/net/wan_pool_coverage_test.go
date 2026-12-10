//go:build linux

package nettest

// /ipv6/pool's fields are read back by the delegation tests, from the kernel's addresses on the LAN.
func init() {
	coveredBy(map[string]string{
		"/ipv6/pool name":          "TestDHCPv6Delegation and TestDHCPv6PoolsFollow: addresses with from-pool naming it, read from the kernel, and its status by name",
		"/ipv6/pool prefix":        "TestDHCPv6Delegation: the static ULA pool's piece, fd00:db8:9:1::1/64, in the kernel beside the delegated one",
		"/ipv6/pool prefix-length": "TestDHCPv6ClientOptions: prefix-length=62 moves the LAN's piece to a /62, read from the kernel",
		"/ipv6/pool disabled":      "TestDHCPv6ClientOptions: the ULA's address leaves the kernel, and the delegated pool's piece stays, the control",
		"/ipv6/pool comment":       "a note for operators, with no effect to read back",
	})
}
