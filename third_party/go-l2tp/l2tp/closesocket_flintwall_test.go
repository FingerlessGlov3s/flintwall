package l2tp

// Flintwall patch 14's test: a tunnel whose goroutine is stuck still gives its port back. Linux only,
// run as for patch 11.

import (
	"testing"

	"golang.org/x/sys/unix"
)

func bindOn(t *testing.T, sa unix.Sockaddr, peer unix.Sockaddr) (*controlPlane, error) {
	t.Helper()
	cp, err := newL2tpControlPlane(sa, peer)
	if err != nil {
		t.Fatal(err)
	}
	if err := cp.bind(); err != nil {
		cp.sock.Close()
		return nil, err
	}
	return cp, nil
}

func TestCloseSocketFreesThePort(t *testing.T) {
	v4 := func(port int) unix.Sockaddr {
		return &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}
	}
	v6 := func(port int) unix.Sockaddr {
		return &unix.SockaddrInet6{Port: port, Addr: [16]byte{15: 1}}
	}
	for name, mk := range map[string]func(int) unix.Sockaddr{"ipv4": v4, "ipv6": v6} {
		t.Run(name, func(t *testing.T) {
			first, err := bindOn(t, mk(0), mk(9))
			if err != nil {
				t.Fatalf("first bind: %v", err)
			}
			sn, _ := unix.Getsockname(first.fd)
			var port int
			switch a := sn.(type) {
			case *unix.SockaddrInet4:
				port = a.Port
			case *unix.SockaddrInet6:
				port = a.Port
			}
			dt := &dynamicTunnel{cp: first}
			// The control: while the first socket is open, a second dial of that port is refused.
			if cp, err := bindOn(t, mk(port), mk(9)); err == nil {
				cp.sock.Close()
				t.Fatal("two sockets bound one port: the test cannot show the leak")
			}
			if err := dt.CloseSocket(); err != nil {
				t.Fatal(err)
			}
			cp, err := bindOn(t, mk(port), mk(9))
			if err != nil {
				t.Fatalf("the port is still held after CloseSocket: %v", err)
			}
			cp.sock.Close()
			// Closing again is harmless, and a tunnel with no socket is too.
			dt.CloseSocket()
			(&dynamicTunnel{}).CloseSocket()
		})
	}
}
