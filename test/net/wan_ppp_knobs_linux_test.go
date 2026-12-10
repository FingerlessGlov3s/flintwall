//go:build linux

package nettest

import (
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func init() {
	coveredBy(map[string]string{
		"/interface/pppoe-client ac-mac":            "TestPPPoEKnobsDoWhatTheySay, a wrong MAC gets no session and the right one does",
		"/interface/pppoe-client host-uniq":         "TestPPPoEKnobsDoWhatTheySay, the tag read from a PADI on the wire",
		"/interface/pppoe-client max-session-time":  "TestPPPoEKnobsDoWhatTheySay, the session's end and its reason",
		"/interface/pppoe-client idle-timeout":      "TestPPPoEKnobsDoWhatTheySay, the session's end and its reason",
		"/interface/pppoe-client ra-default-metric": "TestPPPoEKnobsDoWhatTheySay, from the sysctl and the RA's default route",
		"/interface/pppoe-client lcp-echo-adaptive": "TestPPPoESettingsReachPPPD, from pppd's arguments",
		"/interface/pppoe-client active-filter":     "TestPPPoEKnobsDoWhatTheySay, the session going idle with the ISP's RAs left out by it",
		"/interface/pppoe-client use-compression":   "TestPPPoESettingsReachPPPD, noccp there and gone",
		"/interface/pppoe-client vj-compression":    "TestPPPoESettingsReachPPPD, novj there and gone",
		"/interface/pppoe-client field-compression": "TestPPPoESettingsReachPPPD, noaccomp and nopcomp",
		"/interface/pppoe-client local-address":     "TestPPPoESettingsReachPPPD, from pppd's arguments",
	})
}

// padiHostUniq reads the Host-Uniq tag of each PADI in a capture.
func padiHostUniq(frames []pcapPacket) []string {
	var out []string
	for _, p := range frames {
		_, _, et, pl, ok := vlanFrame(p.Data)
		if !ok || et != 0x8863 || len(pl) < 6 || pl[1] != 0x09 {
			continue
		}
		tags := pl[6:]
		for len(tags) >= 4 {
			t, l := binary.BigEndian.Uint16(tags), int(binary.BigEndian.Uint16(tags[2:]))
			if 4+l > len(tags) {
				break
			}
			if t == 0x0103 {
				out = append(out, hex.EncodeToString(tags[4:4+l]))
			}
			tags = tags[4+l:]
		}
	}
	return out
}

// A-303's PPPoE rows, each read by what it does: ac-mac, host-uniq, the session limits, the RA
// default route's metric and the CHAP peer name, with the default or the right value as the
// control each time.
func TestPPPoEKnobsDoWhatTheySay(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	startConcentrator(t, isp, concConf{Iface: "isp0.7"})
	b.Start()
	ispMAC := strings.ToLower(isp.LinkJSON("isp0.7")["address"].(string))
	padis := captureFrames(t, isp, "isp0", "")
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/pppoe-client", pppoeClient(obj{"ac-mac": "02:00:00:00:00:01", "host-uniq": "0a0b0c0d", "padi-attempts": 1}))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	eventually(t, 15*time.Second, "the wrong ac-mac's failed attempt", func() bool {
		return strings.HasPrefix(strOf(statusOf(b, "ppp0")["last-failure-reason"]), "discovery: no PADO")
	})
	if statusOf(b, "ppp0")["status"] == "connected" {
		t.Fatal("connected with ac-mac set to a concentrator that isn't there")
	}
	uniq := padiHostUniq(padis())
	if len(uniq) == 0 || uniq[0] != "0a0b0c0d" {
		t.Errorf("PADI Host-Uniq tags %v, not 0a0b0c0d", uniq)
	}
	// The control: the concentrator's own MAC, and no host-uniq, which is then pppd's pid.
	padis = captureFrames(t, isp, "isp0", "")
	x = b.Begin()
	x.Set("/interface/pppoe-client", "ppp0", obj{"ac-mac": ispMAC, "host-uniq": nil, "padi-attempts": nil, "allow": []any{"chap"}, "ra-default-metric": 2048})
	x.Commit()
	st := waitConnected(t, b, "ppp0", 30*time.Second)
	if u := padiHostUniq(padis()); len(u) == 0 || u[len(u)-1] == "0a0b0c0d" {
		t.Errorf("with no host-uniq, the tag is %v", u)
	}
	if st["auth-method"] != "chap" || st["ppp-peer-name"] == "" {
		t.Errorf("chap only: auth %v, peer name %q", st["auth-method"], st["ppp-peer-name"])
	}
	// ra-default-metric: the sysctl, and the metric of the default the RA gives.
	if v := b.NS.Sysctl("net.ipv6.conf.ppp0.ra_defrtr_metric"); v != "2048" {
		t.Errorf("ra_defrtr_metric %s", v)
	}
	eventually(t, 15*time.Second, "the RA's default at metric 2048", func() bool {
		for _, r := range routesJSON(t, b.NS, "-6", "main") {
			if r["dst"] == "default" && r["protocol"] == "ra" && num(r["metric"]) == 2048 {
				return true
			}
		}
		return false
	})
	// max-session-time ends a session at its time, and idle-timeout one with no traffic.
	for _, c := range []struct {
		set    obj
		reason string
		within time.Duration
	}{
		{obj{"max-session-time": "8s", "ra-default-metric": nil, "allow": nil}, "max-session-time reached", 20 * time.Second},
		// The ISP's advertisements every 3 s would count as traffic, so active-filter leaves ICMPv6 out:
		// the session going idle shows the filter at work too.
		{obj{"max-session-time": nil, "idle-timeout": "6s", "active-filter": "not icmp6"}, "idle-timeout: no traffic", 20 * time.Second},
	} {
		x = b.Begin()
		x.Set("/interface/pppoe-client", "ppp0", c.set)
		x.Commit()
		waitConnected(t, b, "ppp0", 30*time.Second)
		before := len(b.Rows("/rest/interface/pppoe-client/session"))
		start := time.Now()
		eventually(t, c.within, "the session ended by "+c.reason, func() bool {
			rows := b.Rows("/rest/interface/pppoe-client/session")
			// The session up now is the last row, so it's the one at before-1 that has to end so.
			return len(rows) >= before && before > 0 && rows[before-1]["end-reason"] == c.reason
		})
		t.Logf("%s: after %s", c.reason, time.Since(start).Round(100*time.Millisecond))
	}
}

// pppd skips a hook script that isn't there without a word, even in its log. A session up with no
// hook is then an alarm, with a session whose hooks came as the control. The links are made at
// start, so a reconnect after they're gone dials with none.
func TestPPPoEMissingHookRaisesAnAlarm(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	startConcentrator(t, isp, concConf{Iface: "isp0.7"})
	b.Start()
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/pppoe-client", pppoeClient(nil))
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	waitConnected(t, b, "ppp0", 20*time.Second)
	time.Sleep(11 * time.Second)
	for _, a := range b.alarms() {
		if strings.HasPrefix(a, "ppp-hook-missing:") {
			t.Fatalf("an alarm with the hooks working: %v", b.alarms())
		}
	}
	links, _ := filepath.Glob(b.dir + "/wan/ppp/hooks/*")
	if len(links) == 0 {
		t.Fatal("no hook links in " + b.dir + "/wan/ppp/hooks")
	}
	for _, l := range links {
		if err := os.Remove(l); err != nil {
			t.Fatal(err)
		}
	}
	b.Action("/rest/interface/pppoe-client/ppp0/action/reconnect", obj{})
	eventually(t, 40*time.Second, "the missing-hook alarm", func() bool {
		for _, a := range b.alarms() {
			if a == "ppp-hook-missing:ppp0" {
				return true
			}
		}
		return false
	})
}
