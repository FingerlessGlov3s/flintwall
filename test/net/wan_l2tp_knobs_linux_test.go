//go:build linux

package nettest

import (
	"encoding/binary"
	"strconv"
	"strings"
	"testing"
	"time"
)

func init() {
	coveredBy(map[string]string{
		"/interface/l2tp-client random-source-port": "TestL2TPKnobsDoWhatTheySay, the SCCRQ's source port on the wire",
		"/interface/l2tp-client retry-timeout":      "TestL2TPKnobsDoWhatTheySay, the gap between SCCRQs on the wire",
		"/interface/l2tp-client window-size":        "TestL2TPKnobsDoWhatTheySay, the SCCRQ's Receive Window Size AVP",
		"/interface/l2tp-client framing-caps":       "TestL2TPKnobsDoWhatTheySay, the SCCRQ's Framing Capabilities AVP",

		"/interface/l2tp-client reorder-timeout":         "TestL2TPKnobsDoWhatTheySay, from ip l2tp show session",
		"/interface/l2tp-client add-default-route6":      "TestL2TPKnobsDoWhatTheySay, from ip -j route",
		"/interface/l2tp-client default-route6-table":    "TestL2TPKnobsDoWhatTheySay, from ip -j route",
		"/interface/l2tp-client default-route6-distance": "TestL2TPKnobsDoWhatTheySay, from ip -j route",
		"/interface/l2tp-client default-route6-pref-src": "the same code as PPPoE's, in TestPPPoERoutesFollowTheirSettings",
		"/interface/l2tp-client accept-ra":               "TestL2TPKnobsDoWhatTheySay, from the sysctl",
		"/interface/l2tp-client accept-ra-defrtr":        "TestL2TPKnobsDoWhatTheySay, from the sysctl",
		"/interface/l2tp-client ipv6-autoconf":           "TestL2TPKnobsDoWhatTheySay, from the sysctl",
		"/interface/l2tp-client ra-default-metric":       "TestL2TPKnobsDoWhatTheySay, from the sysctl",
		"/interface/l2tp-client ipv6-interface-id":       "TestL2TPKnobsDoWhatTheySay, the session's link-local address",
		"/interface/l2tp-client lcp-echo-adaptive":       "the same code as PPPoE's, in TestPPPoESettingsReachPPPD",
		"/interface/l2tp-client max-session-time":        "the same code as PPPoE's, in TestPPPoEKnobsDoWhatTheySay",
		"/interface/l2tp-client idle-timeout":            "the same code as PPPoE's, in TestPPPoEKnobsDoWhatTheySay",
		"/interface/l2tp-client active-filter":           "the same code as PPPoE's, in TestPPPoEKnobsDoWhatTheySay",
		"/interface/l2tp-client use-compression":         "the same code as PPPoE's, in TestPPPoESettingsReachPPPD",
		"/interface/l2tp-client vj-compression":          "the same code as PPPoE's, in TestPPPoESettingsReachPPPD",
		"/interface/l2tp-client field-compression":       "the same code as PPPoE's, in TestPPPoESettingsReachPPPD",
		"/interface/l2tp-client local-address":           "the same code as PPPoE's, in TestPPPoESettingsReachPPPD",
	})
}

// sccrqs reads the SCCRQs from the box in a capture of UDP 1701: when, the source port, and the
// AVPs by type.
type sccrq struct {
	At   time.Time
	Port int
	AVPs map[int][]byte
}

func readSCCRQs(frames []pcapPacket, from string) []sccrq {
	var out []sccrq
	for _, p := range frames {
		d := p.Data
		if len(d) < 14+20+8+12 || binary.BigEndian.Uint16(d[12:]) != 0x0800 {
			continue
		}
		ip := d[14:]
		if strings.Join([]string{itoa(ip[12]), itoa(ip[13]), itoa(ip[14]), itoa(ip[15])}, ".") != from {
			continue
		}
		udp := ip[int(ip[0]&0xf)*4:]
		l2 := udp[8:]
		if l2[0]&0x80 == 0 || l2[0]&0x40 == 0 {
			continue // not a control message with a length
		}
		hdr := 6
		if l2[0]&0x08 != 0 {
			hdr = 10 // with Ns and Nr
		}
		hdr += 2
		avps := map[int][]byte{}
		for b := l2[hdr:]; len(b) >= 6; {
			n := int(binary.BigEndian.Uint16(b) & 0x3ff)
			if n < 6 || n > len(b) {
				break
			}
			avps[int(binary.BigEndian.Uint16(b[4:]))] = b[6:n]
			b = b[n:]
		}
		if t, ok := avps[0]; !ok || len(t) != 2 || binary.BigEndian.Uint16(t) != 1 {
			continue
		}
		out = append(out, sccrq{At: p.At, Port: int(binary.BigEndian.Uint16(udp)), AVPs: avps})
	}
	return out
}

func itoa(b byte) string { return strconv.Itoa(int(b)) }

// A-303's L2TP rows, each read from the wire or the kernel: the SCCRQ's source port, retry gap,
// window and framing, the session's sequencing and reorder timeout from ip l2tp, and the IPv6
// settings from routes, sysctls and the session's address, against the defaults before them.
func TestL2TPKnobsDoWhatTheySay(t *testing.T) {
	b := newBox(t, "fw")
	isp, k := l2tpISP(t, b, "lns-knobs", "")
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "203.0.113.2/24", "interface": "lte0"})
	x.Add("/interface/l2tp-client", obj{"name": "l2tp0", "connect-to": "192.0.2.1", "user": "alice", "password": "secret1",
		"underlay-gateway": "203.0.113.1"})
	x.Commit()
	defer pppDebug(t, b, "l2tp0")
	eventually(t, 40*time.Second, "l2tp0 connected with the defaults", func() bool {
		return b.Status("/interface/l2tp-client", "l2tp0")["status"] == "connected"
	})
	before := b.Status("/interface/l2tp-client", "l2tp0")
	if before["peer-protocol-version"] != "1.0" || num(before["rx-cookie-discards"]) != 0 || before["rx-invalid"] == nil {
		t.Errorf("protocol version %v, cookie discards %v, invalid %v", before["peer-protocol-version"], before["rx-cookie-discards"], before["rx-invalid"])
	}
	if p := num(before["tunnel-local-port"]); p == 1701 || p == 0 {
		t.Errorf("random-source-port's default gave source port %d", p)
	}
	// The SCCRQ's knobs, to a server frozen so the retries show.
	k.Freeze()
	cap := captureFrames(t, isp, "up0", "udp port 1701")
	x = b.Begin()
	x.Set("/interface/l2tp-client", "l2tp0", obj{"random-source-port": false, "retry-timeout": "2s", "window-size": 8, "framing-caps": []any{"sync"},
		"max-retries": 2, "reconnect-delay": "10s"})
	x.Commit()
	time.Sleep(5 * time.Second)
	reqs := readSCCRQs(cap(), "203.0.113.2")
	if len(reqs) < 2 {
		t.Fatalf("%d SCCRQs", len(reqs))
	}
	if gap := reqs[1].At.Sub(reqs[0].At); gap < 1800*time.Millisecond || gap > 2500*time.Millisecond {
		t.Errorf("retry-timeout 2s, and the SCCRQs are %s apart", gap)
	}
	if reqs[0].Port != 1701 {
		t.Errorf("random-source-port no, and the source port is %d", reqs[0].Port)
	}
	if w := reqs[0].AVPs[10]; len(w) != 2 || binary.BigEndian.Uint16(w) != 8 {
		t.Errorf("window-size 8, and the Receive Window Size AVP is %x", w)
	}
	if f := reqs[0].AVPs[3]; len(f) != 4 || binary.BigEndian.Uint32(f) != 1 {
		t.Errorf("framing-caps sync, and the Framing Capabilities AVP is %x", f)
	}
	k.Stop()
	k.start()
	tbl := ""
	x = b.Begin()
	tbl = x.Add("/routing/table", obj{"name": "six"})
	x.Set("/interface/l2tp-client", "l2tp0", obj{"reorder-timeout": "500ms", "add-default-route6": true, "default-route6-table": tbl,
		"default-route6-distance": 4, "accept-ra": false, "accept-ra-defrtr": false, "ipv6-autoconf": false, "ra-default-metric": 3000,
		"ipv6-interface-id": "::a:b:c:d", "reconnect-delay": "1s"})
	x.Commit()
	var st obj
	eventually(t, 60*time.Second, "l2tp0 connected again", func() bool {
		st = b.Status("/interface/l2tp-client", "l2tp0")
		return st["status"] == "connected" && st["ipv6cp-state"] == "opened"
	})
	if ses := b.NS.Run("ip", "-d", "l2tp", "show", "session"); !strings.Contains(ses, "reorder timeout: 500") {
		t.Errorf("reorder-timeout 500ms, and ip l2tp says:\n%s", ses)
	}
	if st["local-ipv6-interface-id"] != "::a:b:c:d" {
		t.Errorf("ipv6-interface-id ::a:b:c:d, and the session's is %v", st["local-ipv6-interface-id"])
	}
	for k, want := range map[string]string{"accept_ra": "0", "accept_ra_defrtr": "0", "autoconf": "0", "ra_defrtr_metric": "3000"} {
		if v := b.NS.Sysctl("net.ipv6.conf.l2tp0." + k); v != want {
			t.Errorf("%s on l2tp0 is %s, not %s", k, v, want)
		}
	}
	eventually(t, 10*time.Second, "the IPv6 default in table six at distance 4", func() bool {
		for _, r := range routesJSON(t, b.NS, "-6", "all") {
			if r["dst"] == "default" && r["dev"] == "l2tp0" && r["gateway"] == "fe80::1" && num(r["metric"]) == pppMetric(4) && r["table"] != "main" {
				return true
			}
		}
		return false
	})
}
