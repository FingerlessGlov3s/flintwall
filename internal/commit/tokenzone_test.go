package commit_test

import "testing"

// A-5650: the real-box case, through the core's token path. The web process hands the core the source as
// the kernel read it, zoned by interface index (fe80::1234%2), and the token's allowed-from names the
// interface, as the catalogue asks (fe80::1234/128%eth0). The token must work from that address, and
// from no other address and no other interface. eth0 is index 2 and eth1 index 3 on the test box's fake host.
func TestTokenAllowedFromLinkLocalByNameMeetsIndexZonedSource(t *testing.T) {
	x := newTokenBox(t)

	tok, _ := x.token("ll", F{"allowed-from": strs("fe80::1234/128%eth0", "192.0.2.0/24")})
	// The real-box case, and the same address zoned by name.
	x.mustWork(tok, "fe80::1234%2")
	x.mustWork(tok, "fe80::1234%eth0")
	// Controls: each of these is refused, for the same reason the real box refused the good one.
	x.mustRefuse(tok, "fe80::1234%3", "source outside allowed-from")
	x.mustRefuse(tok, "fe80::1234%eth1", "source outside allowed-from")
	x.mustRefuse(tok, "fe80::5678%2", "source outside allowed-from")
	x.mustRefuse(tok, "fe80::1234%9", "source outside allowed-from")
	x.mustRefuse(tok, "fe80::1234", "source outside allowed-from")
	x.mustRefuse(tok, "2001:db8::1234%2", "source outside allowed-from")
	// IPv4 is unchanged.
	x.mustWork(tok, "192.0.2.10")
	x.mustRefuse(tok, "198.51.100.10", "source outside allowed-from")

	// An entry written with the index, and one naming an interface this host lacks.
	byIndex, _ := x.token("byindex", F{"allowed-from": strs("fe80::1234/128%2")})
	x.mustWork(byIndex, "fe80::1234%eth0")
	x.mustWork(byIndex, "fe80::1234%2")
	gone, _ := x.token("gone", F{"allowed-from": strs("fe80::1234/128%nope0")})
	x.mustRefuse(gone, "fe80::1234%2", "source outside allowed-from")
	x.mustRefuse(gone, "fe80::1234%nope0", "source outside allowed-from")
}
