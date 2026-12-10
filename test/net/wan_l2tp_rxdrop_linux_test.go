//go:build linux

package nettest

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// T-L2TP-RXDROP: the L2TP client counts the control frames its transport drops before using them, in
// control-rx-dropped beside control-retransmits. The control comes first: a tunnel that is up with its
// hellos answered every 2 s has dropped nothing. Then frames for another tunnel are sent from the
// server's own address and port, the only source the client's socket takes, as a spoofing or confused
// peer would send them, and the count rises by exactly the number sent while the tunnel stays up. The
// underlay is IPv4: the lab's server takes no IPv6 underlay, so the count over IPv6 is not read here, only
// by the transport's unit tests, which run both families.
func TestL2TPControlFramesDroppedAreCounted(t *testing.T) {
	b := newBox(t, "fw")
	isp, k := l2tpISP(t, b, "lns-rxdrop", "")
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "203.0.113.2/24", "interface": "lte0"})
	x.Add("/interface/l2tp-client", obj{"name": "l2tp0", "connect-to": "192.0.2.1", "user": "alice", "password": "secret1",
		"underlay-gateway": "203.0.113.1", "src-address": "203.0.113.2", "hello-interval": 2})
	x.Commit()
	defer pppDebug(t, b, "l2tp0")
	defer func() {
		if t.Failed() {
			t.Logf("server log:\n%s", k.Log())
		}
	}()
	var st obj
	eventually(t, 40*time.Second, "l2tp0 connected", func() bool {
		st = b.Status("/interface/l2tp-client", "l2tp0")
		return st["status"] == "connected" && st["ipcp-state"] == "opened"
	})
	// The control: three hello intervals of honest traffic, and the field is there and reads 0.
	time.Sleep(7 * time.Second)
	st = b.Status("/interface/l2tp-client", "l2tp0")
	if v, ok := st["control-rx-dropped"]; !ok || num(v) != 0 {
		t.Fatalf("a tunnel with its hellos answered: control-rx-dropped %v (present %v)", v, ok)
	}
	local := num(st["local-tunnel-id"])
	port := num(st["tunnel-local-port"])
	if local == 0 || port == 0 || st["tunnel-local-address"] != "203.0.113.2" {
		t.Fatalf("status: %v", st)
	}
	// A hello (Message Type 6) for a tunnel that is not ours.
	frame := func(tid uint16) []byte {
		l2tp := make([]byte, 20)
		binary.BigEndian.PutUint16(l2tp[0:], 0xC802) // T, L, S, version 2
		binary.BigEndian.PutUint16(l2tp[2:], 20)
		binary.BigEndian.PutUint16(l2tp[4:], tid)
		copy(l2tp[12:], []byte{0x80, 0x08, 0, 0, 0, 0, 0, 6})
		udp := make([]byte, 8, 8+len(l2tp))
		binary.BigEndian.PutUint16(udp[0:], 1701)
		binary.BigEndian.PutUint16(udp[2:], uint16(port))
		binary.BigEndian.PutUint16(udp[4:], uint16(8+len(l2tp)))
		return append(udp, l2tp...) // a zero UDP checksum is allowed over IPv4
	}
	const sent = 7
	var sendErr error
	inNS(t, isp, func() {
		c, err := net.ListenPacket("ip4:udp", "192.0.2.1")
		if err != nil {
			sendErr = err
			return
		}
		defer c.Close()
		for i := 0; i < sent; i++ {
			if _, err := c.WriteTo(frame(uint16(local)+1000+uint16(i)), &net.IPAddr{IP: net.ParseIP("203.0.113.2")}); err != nil {
				sendErr = err
				return
			}
		}
	})
	if sendErr != nil {
		t.Fatal(sendErr)
	}
	eventually(t, 10*time.Second, "the dropped frames counted", func() bool {
		return num(b.Status("/interface/l2tp-client", "l2tp0")["control-rx-dropped"]) >= sent
	})
	after := b.Status("/interface/l2tp-client", "l2tp0")
	if n := num(after["control-rx-dropped"]); n != sent {
		t.Errorf("%d frames for another tunnel, and control-rx-dropped is %d", sent, n)
	}
	// Dropping them was all that happened: the same tunnel is up, and no hello went unanswered.
	if after["status"] != "connected" || num(after["local-tunnel-id"]) != local || num(after["control-retransmits"]) != 0 {
		t.Errorf("after the frames: %v", after)
	}
}
