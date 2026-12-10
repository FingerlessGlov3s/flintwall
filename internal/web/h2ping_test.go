package web

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// h2Peer is a bare HTTP/2 client: the preface and empty settings, then frames read one by one, answering
// the server's settings and, when answer is set, its pings.
func h2Peer(t *testing.T, addr string) *tls.Conn {
	t.Helper()
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: "fw.example.net", NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	if p := c.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Fatalf("not HTTP/2: %q", p)
	}
	io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	c.Write([]byte{0, 0, 0, 4, 0, 0, 0, 0, 0}) // SETTINGS, empty
	return c
}

// h2Frame writes one frame.
func h2Frame(c net.Conn, typ, flags byte, payload []byte) {
	h := []byte{byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload)), typ, flags, 0, 0, 0, 0}
	c.Write(append(h, payload...))
}

// h2Serve reads frames until the connection closes or until stop, acking settings and, if answer, pings. It
// says when the server closed the connection, and how many pings it sent.
func h2Serve(c net.Conn, answer bool, stop time.Time) (closed bool, pings int) {
	c.SetReadDeadline(stop)
	for {
		var h [9]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			var ne net.Error
			if e, ok := err.(net.Error); ok {
				ne = e
			}
			return ne == nil || !ne.Timeout(), pings
		}
		n := int(binary.BigEndian.Uint32(append([]byte{0}, h[0:3]...)))
		payload := make([]byte, n)
		if _, err := io.ReadFull(c, payload); err != nil {
			return true, pings
		}
		switch {
		case h[3] == 4 && h[4]&1 == 0:
			h2Frame(c, 4, 1, nil)
		case h[3] == 6 && h[4]&1 == 0:
			pings++
			if answer {
				h2Frame(c, 6, 1, payload)
			}
		}
	}
}

// A browser that goes without a word is found out: the web process pings an HTTP/2 connection that has been
// quiet, and closes it when the ping goes unanswered, so the requests on it, a tool run's stream among them, end
// as the core sees its caller go (A-4914). The control: a peer that answers keeps its connection open over the
// same time. Both families.
func TestQuietHTTP2PeerThatDoesNotAnswerIsClosed(t *testing.T) {
	oldA, oldW := h2PingAfter, h2PingWait
	h2PingAfter, h2PingWait = 300*time.Millisecond, 300*time.Millisecond
	defer func() { h2PingAfter, h2PingWait = oldA, oldW }()
	dir := t.TempDir()
	socks := map[int]net.Listener{}
	var specs []ListenerSpec
	l4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socks[1] = l4
	specs = append(specs, ListenerSpec{FD: 1, Addr: "127.0.0.1", Port: 1, Kind: "https"})
	if l6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		socks[2] = l6
		specs = append(specs, ListenerSpec{FD: 2, Addr: "::1", Port: 1, Kind: "https"})
	} else {
		t.Logf("no IPv6 loopback here: IPv4 only (%v)", err)
	}
	b, _ := json.Marshal(Settings{WebEnabled: true, Hosts: []string{"fw.example.net"}, TLSVersion: "1.2"})
	os.WriteFile(filepath.Join(dir, SettingsFile), b, 0o600)
	testCert(t, dir, "fw.example.net", "127.0.0.1", "::1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := Run(ctx, RunConfig{Listeners: specs, Open: func(s ListenerSpec) (net.Listener, error) { return socks[s.FD], nil }, Dir: dir, Core: newFakeCore().core(), ReportEv: time.Hour}); err != nil {
		t.Fatal(err)
	}
	for _, sp := range specs {
		addr := socks[sp.FD].Addr().String()
		t.Run(sp.Addr, func(t *testing.T) {
			silent, answering := h2Peer(t, addr), h2Peer(t, addr)
			defer silent.Close()
			defer answering.Close()
			done := make(chan [2]int, 1)
			go func() {
				closed, pings := h2Serve(answering, true, time.Now().Add(3*time.Second))
				c := 0
				if closed {
					c = 1
				}
				done <- [2]int{c, pings}
			}()
			closed, pings := h2Serve(silent, false, time.Now().Add(3*time.Second))
			if !closed || pings == 0 {
				t.Errorf("a peer that does not answer a ping should be closed: closed %v after %d pings", closed, pings)
			}
			got := <-done
			if got[0] == 1 || got[1] < 2 {
				t.Errorf("the control, a peer that answers, should stay open and be pinged again: closed %v, %d pings", got[0] == 1, got[1])
			}
		})
	}
}
