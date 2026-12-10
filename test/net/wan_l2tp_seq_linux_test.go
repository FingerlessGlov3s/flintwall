//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// dataSeq counts the L2TP data messages from an address in a capture of UDP 1701, with and
// without sequence numbers: the S bit, RFC 2661 3.1.
func dataSeq(frames []pcapPacket, from string) (with, without int) {
	for _, p := range frames {
		d := p.Data
		if len(d) < 14+20+8+6 || d[12] != 0x08 || d[13] != 0x00 {
			continue
		}
		ip := d[14:]
		if fmt.Sprintf("%d.%d.%d.%d", ip[12], ip[13], ip[14], ip[15]) != from {
			continue
		}
		l2 := ip[int(ip[0]&0xf)*4+8:]
		if l2[0]&0x80 != 0 {
			continue // a control message
		}
		if l2[0]&0x08 != 0 {
			with++
		} else {
			without++
		}
	}
	return
}

// kernelSeq is what `ip -d l2tp show session` says of the session's sequencing: "send", "recv",
// both, or none when it has no such line.
func kernelSeq(t testing.TB, b *Box) string {
	out := b.NS.Run("ip", "-d", "l2tp", "show", "session")
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "sequence numbering:") {
			return strings.TrimSpace(strings.TrimPrefix(l, "sequence numbering:"))
		}
	}
	return "none"
}

// A-303: data sequencing is the server's choice, and status shows what it chose, each way, from
// the kernel. Each case is checked three ways: status, `ip l2tp`, and the S bit on the data
// messages each side sends, on the wire. A server that refuses sequencing is the control, and
// one that prefers it the case: the kernel on the box starts sequencing its data once the
// server's comes sequenced. Traffic runs on both families inside the session each time.
func TestL2TPShowsTheServersSequencing(t *testing.T) {
	b := newBox(t, "fw")
	isp, k := l2tpISPWith(t, b, concConf{L2TP: true, L2TPHost: "lns-seq", DataSeq: "deny"})
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "203.0.113.2/24", "interface": "lte0"})
	x.Add("/interface/l2tp-client", obj{"name": "l2tp0", "connect-to": "192.0.2.1", "user": "alice", "password": "secret1",
		"underlay-gateway": "203.0.113.1", "reconnect-delay": "1s"})
	x.Commit()
	defer pppDebug(t, b, "l2tp0")
	defer func() {
		if t.Failed() {
			t.Logf("server log:\n%s", k.Log())
		}
	}()
	for _, c := range []struct {
		dataseq string
		seq     bool
	}{{"deny", false}, {"prefer", true}} {
		if c.dataseq != "deny" {
			conf := filepath.Join(k.dir, "accel.conf")
			raw, err := os.ReadFile(conf)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(conf, []byte(strings.Replace(string(raw), "dataseq=deny", "dataseq="+c.dataseq, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			k.Stop()
			k.start()
			b.Action("/rest/interface/l2tp-client/l2tp0/action/reconnect", obj{})
		}
		var st obj
		eventually(t, 60*time.Second, "l2tp0 connected with dataseq="+c.dataseq, func() bool {
			st = b.Status("/interface/l2tp-client", "l2tp0")
			return st["status"] == "connected" && st["ipcp-state"] == "opened" && st["ipv6cp-state"] == "opened"
		})
		cap := captureFrames(t, isp, "up0", "udp port 1701")
		for i := 0; i < 3; i++ {
			if !b.NS.Ping(strOf(st["remote-address"])) || !b.NS.Ping("fe80::1%l2tp0") {
				t.Fatalf("dataseq=%s: no traffic through the session on both families", c.dataseq)
			}
		}
		// The kernel turns the box's sending on when the server's data comes sequenced, so status
		// is read once traffic has been both ways.
		want := map[bool]string{true: "send", false: "none"}[c.seq]
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			if st = b.Status("/interface/l2tp-client", "l2tp0"); st["send-sequencing"] == c.seq || time.Now().After(end) {
				break
			}
		}
		if st["send-sequencing"] != c.seq {
			t.Errorf("dataseq=%s: send-sequencing %v in status, want %v: %v", c.dataseq, st["send-sequencing"], c.seq, st)
		}
		if st["recv-sequencing"] != false {
			t.Errorf("dataseq=%s: recv-sequencing %v, and Flintwall never sets it", c.dataseq, st["recv-sequencing"])
		}
		if ks := kernelSeq(t, b); ks != want {
			t.Errorf("dataseq=%s: ip l2tp says sequence numbering %q, want %q", c.dataseq, ks, want)
			t.Logf("ip l2tp:\n%s", b.NS.Run("ip", "-d", "l2tp", "show", "session"))
		}
		frames := cap()
		sw, sn := dataSeq(frames, "192.0.2.1")
		bw, bn := dataSeq(frames, "203.0.113.2")
		t.Logf("dataseq=%s: the server's data %d sequenced, %d not; the box's %d sequenced, %d not", c.dataseq, sw, sn, bw, bn)
		if c.seq && (sw == 0 || sn != 0 || bw == 0 || bn != 0) || !c.seq && (sn == 0 || sw != 0 || bn == 0 || bw != 0) {
			t.Errorf("dataseq=%s, status send-sequencing %v, and on the wire: the server's data %d sequenced, %d not; the box's %d sequenced, %d not",
				c.dataseq, st["send-sequencing"], sw, sn, bw, bn)
		}
	}
}
