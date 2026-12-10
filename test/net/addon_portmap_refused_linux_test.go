//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	pmLAN6A = "2001:db8:2::21"
	pmLAN6B = "2001:db8:2::22"
)

// pcpMap sends a PCP MAP request for a TCP pinhole to the box over IPv6 from src and returns the
// result code of the answer, or -1 for no answer. The request is RFC 6887's: version 2, MAP, a
// lifetime, the client's address, a nonce, the protocol, the internal and suggested external port.
func pcpMap(ns *NS, src string, port int, life int) int {
	// The client's address field is the sender's IPv6 address, 16 bytes.
	var a [16]byte
	n := 0
	fmt.Sscanf(strings.TrimPrefix(src, "2001:db8:2::"), "%x", &n)
	a[0], a[1], a[2], a[3], a[4], a[5], a[15] = 0x20, 0x01, 0x0d, 0xb8, 0, 2, byte(n)
	hdr := []byte{2, 1, 0, 0, byte(life >> 24), byte(life >> 16), byte(life >> 8), byte(life)}
	pkt := append(hdr, a[:]...)
	pkt = append(pkt, make([]byte, 12)...) // the nonce
	pkt = append(pkt, 6, 0, 0, 0, byte(port>>8), byte(port), byte(port>>8), byte(port))
	pkt = append(pkt, make([]byte, 16)...) // no suggested external address
	var esc strings.Builder
	for _, b := range pkt {
		fmt.Fprintf(&esc, "\\%03o", b)
	}
	out, _ := ns.Try("sh", "-c", fmt.Sprintf("printf '%s' | nc -u -w2 -s %s %s 5351 | od -An -v -tu1", esc.String(), src, ctLANGW6))
	f := strings.Fields(out)
	if len(f) < 4 {
		return -1
	}
	var code int
	fmt.Sscanf(f[3], "%d", &code)
	return code
}

// TestAddonPortMapRefusedPortIsFreed is the lab pass. The addon's write rate is drained
// by one LAN device, which then deletes its mapping of a port P while the withdraw is refused (so the
// addon's own entry stays in the port map), and a second device asks for P. Both families: UPnP
// maps over IPv4, PCP pinholes over IPv6. The second device must get P once the withdraw has gone
// through, and not only after the addon restarts. The control is a port the box itself declares
// (UPnP's tcp 5000), which stays refused through the same sequence.
func TestAddonPortMapRefusedPortIsFreed(t *testing.T) {
	l := newADLab(t, true)
	k := newADKey(t)
	l.trust("lab:" + k.Public().String())
	wan, lan := newNS(t, "wan"), newNS(t, "lan")
	veth(t, l.b.NS, "wan0", wan, "e0")
	veth(t, l.b.NS, "lan0", lan, "e0")
	wan.IP("addr", "add", ctWAN4+"/24", "dev", "e0")
	wan.IP("route", "add", "default", "via", ctWANGW4)
	lan.IP("addr", "add", upnpLAN+"/25", "dev", "e0")
	lan.IP("addr", "add", upnpLAN2+"/25", "dev", "e0")
	lan.IP("-6", "addr", "add", pmLAN6A+"/64", "dev", "e0", "nodad")
	lan.IP("-6", "addr", "add", pmLAN6B+"/64", "dev", "e0", "nodad")
	lan.IP("route", "add", "default", "via", ctLANGW4)
	lan.IP("-6", "route", "add", "default", "via", ctLANGW6)

	code, out := l.install(l.packAddon("pm.fwa", "port-mapping", "lab", "0.1.0", k), nil)
	if code != 200 || out["installed"] != true {
		t.Fatalf("install: %d %v\n%s", code, out, l.b.Log())
	}
	l.restart()
	x := l.b.Begin()
	x.Set("/ip/settings", "", obj{"forward": true})
	x.Set("/ipv6/settings", "", obj{"forward": true})
	x.Add("/ip/address", obj{"address": ctWANGW4 + "/24", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": ctLANGW4 + "/25", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": ctLANGW6 + "/64", "interface": "lan0", "no-dad": true})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}, "role": "wan"})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "default-action": "accept"})
	x.Add("/firewall/policy", obj{"from": "WAN", "to": "LAN", "default-action": "drop"})
	x.Add("/firewall/policy", obj{"from": "WAN", "to": "self", "default-action": "drop"})
	x.Add("/firewall/port-map", obj{"name": "pm"})
	x.Add("/firewall/nat", obj{"name": "pm-dnat", "action": "dest-nat", "family": "ipv4", "port-map": "pm", "in-interface": "wan0"})
	x.Add("/firewall/rule", obj{"name": "pm-allow", "from": "WAN", "to": "LAN", "port-map": "pm"})
	x.Add("/system/addon", obj{"name": "port-mapping", "disabled": false, "listen-zones": []string{"LAN"}, "outbound-zones": []string{"LAN"},
		"write-rate": 1, "write-burst": 2})
	x.Commit()
	eventually(t, 60*time.Second, "the addon runs", func() bool { return fmt.Sprint(l.b.Status("/system/addon", "port-mapping")["state"]) == "running" })
	x = l.b.Begin()
	inst := x.Add("/addon/port-mapping/instance", obj{"name": "i1", "port-map": "pm", "wan": "wan0", "interfaces": []string{"lan0"}, "upnp": "igd1",
		"ipv6-pinholes": true})
	x.Add("/addon/port-mapping/rule", obj{"instance": inst, "action": "allow"})
	x.Commit()
	eventually(t, 60*time.Second, "the addon answers a description request", func() bool {
		o, _ := lan.Try("curl", "-s", "--max-time", "3", "-o", "/dev/null", "-w", "%{http_code}", "--interface", upnpLAN, "http://"+ctLANGW4+":5000/rootDesc.xml")
		return strings.TrimSpace(o) == "200"
	})
	serveMany(t, lan, "lan-device", []string{upnpLAN, upnpLAN2}, []int{8080}, nil)
	refused := func() int { return num(l.b.Status("/system/addon", "port-mapping")["writes-refused"]) }
	rules := func() string { r, _ := l.b.NS.Try("nft", "list", "ruleset"); return r }
	owed := func() bool {
		return strings.Contains(fmt.Sprint(l.b.Status("/addon/port-mapping/instance", inst)["message"]), "could not be withdrawn")
	}

	// drain spends the addon's write bucket with one device's maps and deletes until the core has
	// refused some, and reports whether it did.
	drain := func(dev string) bool {
		before := refused()
		for i := 0; i < 60 && refused() == before; i++ {
			p := 41000 + i
			c, b := soap(t, lan, dev, "AddPortMapping", addMapping(p, 9000+i, dev))
			if i < 2 {
				t.Logf("drain %d: add %d %s; refused %d", i, c, strings.Join(strings.Fields(b), " "), refused())
			}
			soap(t, lan, dev, "DeletePortMapping", fmt.Sprintf(`<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>TCP</NewProtocol>`, p))
		}
		return refused() > before
	}

	// IPv4, UPnP. A maps 40080, the bucket is drained, A deletes it, B asks for the same port.
	if c, body := soap(t, lan, upnpLAN, "AddPortMapping", addMapping(40080, 8080, upnpLAN)); c != 200 {
		t.Fatalf("A's mapping: %d %s\n%s", c, body, l.b.Log())
	}
	if !drain(upnpLAN) {
		t.Fatal("the addon's write rate could not be drained")
	}
	was := refused()
	soap(t, lan, upnpLAN, "DeletePortMapping", `<NewRemoteHost></NewRemoteHost><NewExternalPort>40080</NewExternalPort><NewProtocol>TCP</NewProtocol>`)
	if refused() == was {
		t.Errorf("the withdraw was not refused for the write rate (%d refused before and after), so the sequence did not happen", was)
	}
	t.Logf("IPv4: owed withdraw seen in status: %v", owed())
	// B asks at once, in the drained state, then keeps asking: the port must come free. B retries for up to 40 s
	// and the refusal's hold is 30 s, so this shows the port comes free, not whether the withdraw going through
	// freed it or the hold ended; the unit test TestRefusedPortHoldsUntilTheEndOrAWithdrawGoesThrough tells the
	// two apart.
	got := false
	for i := 0; i < 40 && !got; i++ {
		c, _ := soap(t, lan, upnpLAN2, "AddPortMapping", addMapping(40080, 8080, upnpLAN2))
		got = c == 200
		if !got {
			time.Sleep(time.Second)
		}
	}
	if !got {
		t.Fatalf("a second device never got the port the first had released\n%s", l.b.Log())
	}
	eventually(t, 20*time.Second, "the WAN host reaches the second device", func() bool {
		o, _ := wan.Try("curl", "-s", "--http0.9", "--max-time", "3", "http://"+ctWANGW4+":40080/")
		return strings.TrimSpace(o) == "lan-device"
	})
	// The control: the box's own UPnP port stays refused after the same sequence.
	if c, body := soap(t, lan, upnpLAN2, "AddPortMapping", addMapping(5000, 8080, upnpLAN2)); c == 200 {
		t.Errorf("the control, the box's own port was mapped: %s", body)
	}

	// IPv6, PCP pinholes. The same sequence with 9443.
	time.Sleep(4 * time.Second) // the bucket refills
	r := -1
	for i := 0; i < 15 && r != 0; i++ {
		if r = pcpMap(lan, pmLAN6A, 9443, 600); r != 0 {
			t.Logf("A's pinhole: result %d (try %d), refused %d", r, i, refused())
			time.Sleep(time.Second)
		}
	}
	if r != 0 {
		t.Fatalf("A's pinhole: result %d\n%s", r, l.b.Log())
	}
	if !strings.Contains(rules(), pmLAN6A) {
		t.Fatalf("the pinhole is not in the kernel's ruleset")
	}
	if !drain(upnpLAN) {
		t.Fatal("the addon's write rate could not be drained for IPv6")
	}
	was = refused()
	pcpMap(lan, pmLAN6A, 9443, 0)
	if refused() == was {
		t.Errorf("the IPv6 withdraw was not refused for the write rate (%d before and after)", was)
	}
	t.Logf("IPv6: owed withdraw seen in status: %v", owed())
	got = false
	for i := 0; i < 40 && !got; i++ {
		got = pcpMap(lan, pmLAN6B, 9443, 600) == 0
		if !got {
			time.Sleep(time.Second)
		}
	}
	if !got {
		t.Fatalf("a second device never got the IPv6 port the first had released\n%s", l.b.Log())
	}
	eventually(t, 20*time.Second, "the first device's pinhole is gone and the second's is there", func() bool {
		r := rules()
		return strings.Contains(r, pmLAN6B) && !strings.Contains(r, pmLAN6A)
	})
}
