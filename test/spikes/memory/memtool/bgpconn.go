package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// bgpconn connects to a BGP listener and behaves as asked, then closes, count times. It exists to
// see what a connection does to a dynamic BGP parent, including one that never gets as far as BGP.
//
//	open      a full OPEN exchange, up to established, hold, then close
//	tcp       connect and close at once
//	silent    connect, say nothing for the hold time, then close
//	garbage   connect, send bytes that aren't BGP, then close
//	badopen   connect, send an OPEN with a bad version, read the answer, then close
//
// Each attempt uses the next source address after -source, up to -sources of them, then starts again.
func bgpConn(args []string) {
	fs := flag.NewFlagSet("bgpconn", flag.ExitOnError)
	remote := fs.String("remote", "", "listener's address")
	source := fs.String("source", "", "first source address, which must be on an interface here")
	sources := fs.Int("sources", 1, "how many source addresses to use, counting up")
	mode := fs.String("mode", "open", "open, tcp, silent, garbage or badopen")
	count := fs.Int("count", 1, "attempts")
	hold := fs.Duration("hold", 0, "how long to stay connected")
	gap := fs.Duration("gap", 10*time.Millisecond, "time between attempts")
	as := fs.Uint("as", 65100, "local AS, private")
	fs.Parse(args)

	r, err := netip.ParseAddr(*remote)
	if err != nil {
		die("remote: %v", err)
	}
	first, err := netip.ParseAddr(*source)
	if err != nil {
		die("source: %v", err)
	}
	cfg := config{family: 4, localAS: uint32(*as), rid: netip.MustParseAddr("192.0.2.77")}
	if r.Is6() {
		cfg.family = 6
	}

	connected, established, refused, other := 0, 0, 0, 0
	src := first
	for i := 0; i < *count; i++ {
		if i%*sources == 0 {
			src = first
		} else {
			src = src.Next()
		}
		d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, 0))}
		c, err := d.Dial("tcp", net.JoinHostPort(r.String(), "179"))
		if err != nil {
			if errors.Is(err, syscall.ECONNREFUSED) {
				refused++
			} else {
				other++
			}
			time.Sleep(*gap)
			continue
		}
		connected++
		if attempt(c, cfg, *mode, *hold) {
			established++
		}
		c.Close()
		time.Sleep(*gap)
	}
	fmt.Printf("mode=%s attempts=%d connected=%d established=%d refused=%d other_errors=%d\n", *mode, *count, connected, established, refused, other)
}

// attempt reports whether a session reached established.
func attempt(c net.Conn, cfg config, mode string, hold time.Duration) bool {
	c.SetDeadline(time.Now().Add(5*time.Second + hold))
	switch mode {
	case "tcp":
		return false
	case "silent":
		time.Sleep(hold)
		return false
	case "garbage":
		b := make([]byte, 64)
		for i := range b {
			b[i] = byte(i * 37)
		}
		c.Write(b)
		time.Sleep(hold)
		return false
	case "badopen":
		o := openMsg(cfg)
		o[19] = 9 // the version, just after the 19-byte header
		c.Write(o)
		for {
			if t, _, err := readMsg(c); err != nil || t == 3 {
				return false
			}
		}
	case "open":
		if _, err := c.Write(openMsg(cfg)); err != nil {
			return false
		}
		est := false
		for !est {
			t, _, err := readMsg(c)
			if err != nil || t == 3 {
				return false
			}
			switch t {
			case 1:
				c.Write(msg(4, nil))
			case 4:
				est = true
			}
		}
		time.Sleep(hold)
		return true
	}
	die("unknown mode %s", mode)
	return false
}
