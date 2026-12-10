//go:build linux

package fetch

import (
	"net"
	"syscall"
	"testing"
)

// tosOf reads the class back from the kernel for a dialled connection: IP_TOS or IPV6_TCLASS.
func tosOf(t *testing.T, c net.Conn, v6 bool) int {
	t.Helper()
	rc, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var v int
	var gerr error
	if err := rc.Control(func(fd uintptr) {
		if v6 {
			v, gerr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS)
		} else {
			v, gerr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS)
		}
	}); err != nil || gerr != nil {
		t.Fatal(err, gerr)
	}
	return v
}

func TestMarkCS1OnBothFamilies(t *testing.T) {
	for _, fam := range []string{"tcp4", "tcp6"} {
		t.Run(fam, func(t *testing.T) {
			addr := "127.0.0.1:0"
			if fam == "tcp6" {
				addr = "[::1]:0"
			}
			l, err := net.Listen(fam, addr)
			if err != nil {
				t.Skip(err)
			}
			defer l.Close()
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					c.Close()
				}
			}()
			marked, err := (&net.Dialer{Control: MarkCS1}).Dial(fam, l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer marked.Close()
			if got := tosOf(t, marked, fam == "tcp6"); got != cs1 {
				t.Fatalf("the marked socket has class %#x, want %#x", got, cs1)
			}
			// Control: a socket nobody marked is unmarked.
			plain, err := (&net.Dialer{}).Dial(fam, l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer plain.Close()
			if got := tosOf(t, plain, fam == "tcp6"); got != 0 {
				t.Fatalf("an unmarked socket has class %#x", got)
			}
		})
	}
}
