package relay

import (
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/dhcpwire"
)

// On the clients' interface, only a Relay-Reply is judged as a reply; a client's own message
// that the upstream socket was handed is ignored. Elsewhere nothing changes.
func TestClientMessageOnTheUpstreamSocket(t *testing.T) {
	const clients, upstream = 3, 4
	solicit := []byte{dhcpwire.Solicit6, 0, 0, 1}
	relayRepl := []byte{dhcpwire.RelayRepl6, 0, 0, 0}
	from := netip.MustParseAddr("fe80::1")
	cases := []struct {
		name string
		b    []byte
		ifx  int
		want bool
	}{
		{"a client's Solicit on the clients' interface", solicit, clients, true},
		{"a Request on the clients' interface", []byte{dhcpwire.Request6}, clients, true},
		{"an empty datagram on the clients' interface", nil, clients, true},
		{"a Relay-Reply on the clients' interface is judged and refused", relayRepl, clients, false}, // control
		{"a Relay-Reply on the upstream interface", relayRepl, upstream, false},                      // control
		{"a non-reply on the upstream interface is judged as before", solicit, upstream, false},      // control
		{"unknown arrival interface", solicit, 0, false},
	}
	for _, c := range cases {
		if got := clientMessage6(c.b, arrival{From: from, Ifindex: c.ifx}, clients); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if clientMessage6(solicit, arrival{From: from, Ifindex: 0}, 0) {
		t.Error("with no known clients' interface nothing is a client message")
	}
}

// A request on the upstream socket that came in on the clients' interface is a renewal sent to
// the relay's own address, and is relayed; a reply, or a datagram from another interface, is not.
func TestClientRequestOnTheUpstreamSocket(t *testing.T) {
	const clients = 5
	for _, c := range []struct {
		name string
		b    []byte
		in   int
		want bool
	}{
		{"a renewal on the clients' interface", []byte{1, 1, 6, 0}, clients, true},
		{"a reply on the clients' interface", []byte{2, 1, 6, 0}, clients, false},
		{"a request that came in elsewhere", []byte{1, 1, 6, 0}, 9, false},
		{"no interface known", []byte{1, 1, 6, 0}, 0, false},
		{"empty", nil, clients, false},
	} {
		if got := clientRequest4(c.b, c.in, clients); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
