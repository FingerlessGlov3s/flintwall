package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// probeDNS sends one query for the root's NS from src to server, port 53, and waits for an answer
// with its id. What the answer says doesn't matter: that one came back through the tunnel does.
func probeDNS(ctx context.Context, src, server netip.Addr, timeout time.Duration) error {
	return probeDNSPort(ctx, src, netip.AddrPortFrom(server, 53), timeout)
}

func probeDNSPort(ctx context.Context, src netip.Addr, server netip.AddrPort, timeout time.Duration) error {
	d := net.Dialer{LocalAddr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(src, 0)), Timeout: timeout}
	conn, err := d.DialContext(ctx, "udp", server.String())
	if err != nil {
		return err
	}
	defer conn.Close()
	var id [2]byte
	rand.Read(id[:])
	// Header: id, RD, one question; the root, NS, IN.
	q := append(id[:], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1)
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(q); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return fmt.Errorf("no answer from %s within %s", server.Addr(), timeout)
			}
			return err
		}
		if n >= 12 && binary.BigEndian.Uint16(buf[:2]) == binary.BigEndian.Uint16(id[:]) && buf[2]&0x80 != 0 {
			return nil
		}
	}
}
