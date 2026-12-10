//go:build linux

package nettest

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A-3837: the time a status read of one addon waits while another addon, whose package is 45 MiB,
// starts (the runner's lock is held for the package's hash, the extraction and the cgroup clearing). A read
// is made every 10 ms from before the start until the second addon runs; the slowest is logged, and over a
// second fails (the stated line). The control: the same reads with nothing starting are fast, and the
// padded addon really did start (state running), so the measurement saw the start.
func TestAnAddonStartingDoesNotHoldBackAnotherAddonsStatus(t *testing.T) {
	l := newADLab(t, true)
	k := newADKey(t)
	l.trust("lab:" + k.Public().String())
	if code, out := l.install(l.packAddon("pm.fwa", "port-mapping", "lab", "0.1.0", k), nil); code != 200 || out["installed"] != true {
		t.Fatalf("install small: %d %v", code, out)
	}
	if code, out := l.install(l.packAddonPadded("dd.fwa", "ddns", "lab", "0.1.0", k, 45<<20), nil); code != 200 || out["installed"] != true {
		t.Fatalf("install padded: %d %v", code, out)
	}
	l.restart()
	x := l.b.Begin()
	x.Add("/system/addon", obj{"name": "port-mapping", "disabled": false})
	x.Commit()
	eventually(t, 60*time.Second, "the small addon runs", func() bool { return fmt.Sprint(l.b.Status("/system/addon", "port-mapping")["state"]) == "running" })
	slowest := func(d time.Duration, until func() bool) time.Duration {
		var worst time.Duration
		end := time.Now().Add(d)
		for time.Now().Before(end) && !until() {
			t0 := time.Now()
			l.b.Status("/system/addon", "port-mapping")
			worst = max(worst, time.Since(t0))
			time.Sleep(10 * time.Millisecond)
		}
		return worst
	}
	idle := slowest(2*time.Second, func() bool { return false })
	done := make(chan struct{})
	go func() {
		x := l.b.Begin()
		x.Add("/system/addon", obj{"name": "ddns", "disabled": false})
		x.Commit()
		eventually(t, 120*time.Second, "the padded addon runs", func() bool { return fmt.Sprint(l.b.Status("/system/addon", "ddns")["state"]) == "running" })
		close(done)
	}()
	during := slowest(150*time.Second, func() bool {
		select {
		case <-done:
			return true
		default:
			return false
		}
	})
	<-done
	t.Logf("the small addon's status read, slowest: %v idle, %v while a 45 MiB package starts", idle, during)
	if during > time.Second {
		t.Errorf("a status read waited %v behind an addon's start (over the 1 s line)", during)
	}
}

// A-3841: a responder on the segment that answers a PADI with thousands of PADOs, each from its
// own source address and echoing the scan's Host-Uniq, makes the scan list at most 64 offers and say that
// others were left out, and the core's memory does not grow with the flood. The honest concentrator's
// offer (one scan before the flood, from one source) is the control that the scan does list an offer.
// A PPPoE discovery frame has no IP family: the test has no IPv6 half.
func TestPPPoEScanIsBoundedUnderAFloodingResponder(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	startConcentrator(t, isp, concConf{Iface: "isp0.7", ACName: "test-ac", ServiceName: "svc-a"})
	b.Start()
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/pppoe-client", pppoeClient(nil))
	x.Commit()
	waitConnected(t, b, "ppp0", 20*time.Second)
	scan := func() obj { return b.Action("/rest/interface/pppoe-client/ppp0/action/scan", obj{"timeout": 4}) }
	res := scan()
	if offers, _ := res["offers"].([]any); len(offers) != 1 {
		t.Fatalf("control, the scan with one honest concentrator: %v", res)
	}
	rss := func() int {
		data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", b.cmd.Process.Pid))
		for _, l := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(l, "VmRSS:") {
				var kb int
				fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(l, "VmRSS:")), "%d", &kb)
				return kb
			}
		}
		return 0
	}
	before := rss()
	const flood = 20000
	done := make(chan int, 1)
	go func() {
		sent := 0
		inNetns(t, isp, func() {
			fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons16(0x8863)))
			if err != nil {
				t.Error(err)
				return
			}
			defer unix.Close(fd)
			ifi, _ := net.InterfaceByName("isp0.7")
			unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons16(0x8863), Ifindex: ifi.Index})
			tv := unix.NsecToTimeval(int64(15 * time.Second))
			unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
			buf := make([]byte, 1600)
			for {
				n, _, err := unix.Recvfrom(fd, buf, 0)
				if err != nil {
					return
				}
				// A PADI (code 0x09) from the box's scan, not the concentrator's own frames: its Host-Uniq is echoed.
				if n < 20 || buf[12] != 0x88 || buf[13] != 0x63 || buf[15] != 0x09 {
					continue
				}
				body := buf[20:n]
				var uniq []byte
				for len(body) >= 4 {
					tl := int(binary.BigEndian.Uint16(body[2:]))
					if 4+tl > len(body) {
						break
					}
					if binary.BigEndian.Uint16(body) == 0x0103 {
						uniq = append([]byte{}, body[4:4+tl]...)
					}
					body = body[4+tl:]
				}
				if uniq == nil {
					continue
				}
				dst := &unix.SockaddrLinklayer{Protocol: htons16(0x8863), Ifindex: ifi.Index, Halen: 6, Addr: [8]byte{buf[6], buf[7], buf[8], buf[9], buf[10], buf[11]}}
				for i := 0; i < flood; i++ {
					pado := []byte{buf[6], buf[7], buf[8], buf[9], buf[10], buf[11], 0x02, 0, byte(i >> 16), byte(i >> 8), byte(i), 0x7e, 0x88, 0x63, 0x11, 0x07, 0, 0, 0, 0}
					tags := []byte{0x01, 0x02, 0, 4, 'f', 'l', 'o', 'd', 0x01, 0x03, 0, byte(len(uniq))}
					tags = append(tags, uniq...)
					binary.BigEndian.PutUint16(pado[18:], uint16(len(tags)))
					if unix.Sendto(fd, append(pado, tags...), 0, dst) == nil {
						sent++
					}
				}
				return
			}
		})
		done <- sent
	}()
	res = scan()
	sent := <-done
	offers, _ := res["offers"].([]any)
	t.Logf("a flood of %d offers sent from %d source addresses: the scan lists %d, more-answered=%v; the core's memory %d kB before and %d kB after", flood, sent, len(offers), res["more-answered"], before, rss())
	if sent < 1000 {
		t.Fatalf("only %d offers were sent: the flood did not happen, so nothing was measured", sent)
	}
	if len(offers) > 64 || len(offers) < 2 {
		t.Errorf("the scan lists %d offers under a flood, want at most 64 (and more than the honest one)", len(offers))
	}
	if res["more-answered"] != true {
		t.Errorf("the scan does not say that offers were left out: more=%v", res["more-answered"])
	}
	if after := rss(); after > before+64*1024 {
		t.Errorf("the core's memory grew from %d to %d kB under the flood", before, after)
	}
}

func htons16(v uint16) uint16 { return v<<8 | v>>8 }

// A-3842: the port-mapping addon at its default pacing (changes-per-minute 60, the instance's
// own write rate) with one LAN device asking for 20 mappings a second for a minute, then ending them all:
// how many requests the pacing accepts and refuses, how long an operator's own commit waits during the
// minute, and how long an ended mapping stays in the kernel's map. Logged; the fails are over the
// operator's commit waiting more than 2 s (the line is the box staying usable) and any entry left in the
// kernel's map two minutes after the device has ended them.
func TestAddonPortMapAtTwentyWritesASecond(t *testing.T) {
	l := newADLab(t, true)
	k := newADKey(t)
	l.trust("lab:" + k.Public().String())
	wan, lan := newNS(t, "wan"), newNS(t, "lan")
	veth(t, l.b.NS, "wan0", wan, "e0")
	veth(t, l.b.NS, "lan0", lan, "e0")
	wan.IP("addr", "add", ctWAN4+"/24", "dev", "e0")
	wan.IP("route", "add", "default", "via", ctWANGW4)
	lan.IP("addr", "add", upnpLAN+"/25", "dev", "e0")
	lan.IP("route", "add", "default", "via", ctLANGW4)
	if code, out := l.install(l.packAddon("pm.fwa", "port-mapping", "lab", "0.1.0", k), nil); code != 200 || out["installed"] != true {
		t.Fatalf("install: %d %v", code, out)
	}
	l.restart()
	x := l.b.Begin()
	x.Add("/ip/address", obj{"address": ctWANGW4 + "/24", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": ctLANGW4 + "/25", "interface": "lan0"})
	x.Set("/ip/settings", "", obj{"forward": true})
	x.Set("/ipv6/settings", "", obj{"forward": true})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}, "role": "wan"})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "default-action": "accept"})
	x.Add("/firewall/policy", obj{"from": "WAN", "to": "LAN", "default-action": "drop"})
	x.Add("/firewall/policy", obj{"from": "WAN", "to": "self", "default-action": "drop"})
	x.Add("/firewall/port-map", obj{"name": "pm"})
	x.Add("/firewall/nat", obj{"name": "pm-dnat", "action": "dest-nat", "family": "ipv4", "port-map": "pm", "in-interface": "wan0"})
	x.Add("/firewall/rule", obj{"name": "pm-allow", "from": "WAN", "to": "LAN", "port-map": "pm"})
	x.Add("/system/addon", obj{"name": "port-mapping", "disabled": false, "listen-zones": []string{"LAN"}, "outbound-zones": []string{"LAN"}})
	x.Commit()
	eventually(t, 60*time.Second, "the addon runs", func() bool { return fmt.Sprint(l.b.Status("/system/addon", "port-mapping")["state"]) == "running" })
	x = l.b.Begin()
	inst := x.Add("/addon/port-mapping/instance", obj{"name": "i1", "port-map": "pm", "wan": "wan0", "interfaces": []string{"lan0"}, "upnp": "igd1"})
	x.Add("/addon/port-mapping/rule", obj{"instance": inst, "action": "allow"})
	x.Commit()
	eventually(t, 60*time.Second, "the addon answers", func() bool {
		o, _ := lan.Try("curl", "-s", "--max-time", "3", "-o", "/dev/null", "-w", "%{http_code}", "--interface", upnpLAN, "http://"+ctLANGW4+":5000/rootDesc.xml")
		return strings.TrimSpace(o) == "200"
	})
	inKernel := func() int {
		o, _ := l.b.NS.Try("nft", "list", "ruleset")
		return strings.Count(o, upnpLAN+" . ")
	}
	var accepted, refused int
	var worstCommit time.Duration
	nextCommit := time.Now()
	port := 44000
	var ports []int
	start := time.Now()
	for sec := 0; sec < 60; sec++ {
		tick := time.Now()
		for i := 0; i < 20; i++ {
			if c, _ := soap(t, lan, upnpLAN, "AddPortMapping", addMapping(port, 9000+i, upnpLAN)); c == 200 {
				accepted++
				ports = append(ports, port)
			} else {
				refused++
			}
			port++
		}
		if time.Now().After(nextCommit) {
			t0 := time.Now()
			y := l.b.Begin()
			y.Add("/firewall/port-map", obj{"name": fmt.Sprintf("op%d", sec)})
			y.Commit()
			worstCommit = max(worstCommit, time.Since(t0))
			nextCommit = time.Now().Add(5 * time.Second)
		}
		if d := time.Second - time.Since(tick); d > 0 {
			time.Sleep(d)
		}
	}
	atEnd := inKernel()
	t.Logf("a minute at 20 requests a second (%v): %d accepted, %d refused, %d entries in the kernel's map at the end, an operator's commit waited %v at the slowest", time.Since(start).Round(time.Second), accepted, refused, atEnd, worstCommit.Round(time.Millisecond))
	// The device ends what it was given; the clock runs from the last end.
	for _, p := range ports {
		soap(t, lan, upnpLAN, "DeletePortMapping", fmt.Sprintf(`<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>TCP</NewProtocol>`, p))
	}
	ended := time.Now()
	cleared := poll(120*time.Second, func() bool { return inKernel() == 0 })
	t.Logf("after the device ended %d mappings the kernel's map held them for %v (cleared %v)", len(ports), time.Since(ended).Round(time.Second), cleared)
	if refused == 0 && accepted == 0 {
		t.Fatalf("no request was answered: nothing was measured")
	}
	if worstCommit > 2*time.Second {
		t.Errorf("an operator's commit waited %v during the minute", worstCommit)
	}
	if !cleared {
		t.Errorf("%d entries stayed in the kernel's map two minutes after the device ended its mappings", inKernel())
	}
}
