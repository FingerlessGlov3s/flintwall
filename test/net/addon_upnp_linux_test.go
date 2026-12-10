//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	upnpSvc  = "urn:schemas-upnp-org:service:WANIPConnection:1"
	upnpLAN  = "203.0.113.10"
	upnpLAN2 = "203.0.113.11"
)

// soap sends one IGD action from a LAN address with curl, and returns the HTTP status and the body.
func soap(t *testing.T, ns *NS, from, action, args string) (int, string) {
	t.Helper()
	body := `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:` + action +
		` xmlns:u="` + upnpSvc + `">` + args + `</u:` + action + `></s:Body></s:Envelope>`
	out, _ := ns.Try("curl", "-s", "--interface", from, "--max-time", "8", "-o", "-", "-w", "\nHTTP %{http_code}", "-X", "POST",
		"-H", "Content-Type: text/xml", "-H", `SOAPAction: "`+upnpSvc+`#`+action+`"`, "-d", body, "http://"+ctLANGW4+":5000/ctl/IPConn")
	i := strings.LastIndex(out, "\nHTTP ")
	var code int
	if i >= 0 {
		fmt.Sscanf(out[i+6:], "%d", &code)
		out = out[:i]
	}
	return code, out
}

func addMapping(ext, internal int, client string) string {
	return fmt.Sprintf(`<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>%d</NewInternalPort>`+
		`<NewInternalClient>%s</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>net test</NewPortMappingDescription><NewLeaseDuration>600</NewLeaseDuration>`, ext, internal, client)
}

// TestAddonUPnP runs the shipped port-mapping addon through the core with UPnP on: a LAN device that
// asks for a mapping gets one, and a host on the WAN then reaches the device through the box's WAN
// address, where it could not before; a device the addon's rules deny is refused, which is the
// control for the allowed one. A SUBSCRIBE whose callback hides another host behind a userinfo
// is refused and nothing is sent to that host, while an honest callback
// gets its event. UPnP IGD maps IPv4; the IPv6 side here is the description and a mapping request
// served over the box's IPv6 address, and IPv6 pinholes are not covered by this test.
func TestAddonUPnP(t *testing.T) {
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
	lan.IP("-6", "addr", "add", ctLAN6+"/64", "dev", "e0", "nodad")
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
	x.Add("/system/addon", obj{"name": "port-mapping", "disabled": false, "listen-zones": []string{"LAN"}, "outbound-zones": []string{"LAN"}})
	x.Commit()
	eventually(t, 60*time.Second, "the addon runs", func() bool { return fmt.Sprint(l.b.Status("/system/addon", "port-mapping")["state"]) == "running" })
	x = l.b.Begin()
	inst := x.Add("/addon/port-mapping/instance", obj{"name": "i1", "port-map": "pm", "wan": "wan0", "interfaces": []string{"lan0"}, "upnp": "igd1", "upnp-eventing": true})
	x.Add("/addon/port-mapping/rule", obj{"instance": inst, "action": "deny", "addresses": []string{upnpLAN2 + "/32"}})
	x.Add("/addon/port-mapping/rule", obj{"instance": inst, "action": "allow"})
	x.Commit()

	// The device's server, on the LAN; and the WAN host's reach of it before any mapping.
	serveMany(t, lan, "lan-device", []string{upnpLAN}, []int{8080}, nil)
	reach := func() string {
		out, _ := wan.Try("curl", "-s", "--http0.9", "--max-time", "3", "http://"+ctWANGW4+":40080/")
		return strings.TrimSpace(out)
	}
	if got := reach(); got != "" {
		t.Fatalf("the WAN host reached the device before any mapping: %q", got)
	}
	var c int
	var body string
	eventually(t, 60*time.Second, "the addon answers a description request", func() bool {
		o, _ := lan.Try("curl", "-s", "--max-time", "3", "-o", "/dev/null", "-w", "%{http_code}", "--interface", upnpLAN, "http://"+ctLANGW4+":5000/rootDesc.xml")
		return strings.TrimSpace(o) == "200"
	})
	// The IPv6 side: the same description over the box's IPv6 address.
	if o, _ := lan.Try("curl", "-s", "--max-time", "4", "-o", "/dev/null", "-w", "%{http_code}", "-g", "http://["+ctLANGW6+"]:5000/rootDesc.xml"); strings.TrimSpace(o) != "200" {
		t.Errorf("the description over IPv6: %q", o)
	}
	// Denied first: the second device gets nothing.
	if c, body = soap(t, lan, upnpLAN2, "AddPortMapping", addMapping(40081, 8080, upnpLAN2)); c == 200 {
		t.Errorf("a denied device got a mapping: %s", body)
	}
	if c, body = soap(t, lan, upnpLAN, "AddPortMapping", addMapping(40080, 8080, upnpLAN)); c != 200 {
		t.Fatalf("the allowed device's mapping: %d %s\n%s", c, body, l.b.Log())
	}
	reached := false
	for i := 0; i < 60 && !reached; i++ {
		reached = reach() == "lan-device"
		time.Sleep(250 * time.Millisecond)
	}
	if !reached {
		direct, _ := l.b.NS.Try("curl", "-s", "--max-time", "3", "http://"+upnpLAN+":8080/")
		verbose, _ := wan.Try("curl", "-sv", "--max-time", "3", "http://"+ctWANGW4+":40080/")
		ct, _ := l.b.NS.Try("conntrack", "-L")
		cnt, _ := l.b.NS.Try("nft", "list", "counters")
		t.Logf("the box's own request to the device: %q\nthe WAN host's:\n%s\nconntrack:\n%s\ncounters:\n%.2500s", direct, verbose, ct, cnt)
		t.Fatal("the WAN host doesn't reach the device through the mapping")
	}
	rules, _ := l.b.NS.Try("nft", "list", "ruleset")
	if !strings.Contains(rules, "40080") || !strings.Contains(rules, upnpLAN+" . 8080") {
		t.Errorf("the mapping isn't in the kernel's ruleset: 40080 -> %s:8080", upnpLAN)
	}
	if c, body = soap(t, lan, upnpLAN, "DeletePortMapping", `<NewRemoteHost></NewRemoteHost><NewExternalPort>40080</NewExternalPort><NewProtocol>TCP</NewProtocol>`); c != 200 {
		t.Errorf("deleting the mapping: %d %s", c, body)
	}
	eventually(t, 15*time.Second, "the WAN host no longer reaches the device", func() bool { return reach() == "" })

	// A description with a line break and a tab reaches the box cleaned, the mapping is made,
	// and the external port is not marked taken: after its deletion the same port is mapped again with a
	// plain description (a port wrongly marked taken refuses it, and so every other device's too). The
	// control is the plain mapping above.
	nl := strings.Replace(addMapping(40082, 8080, upnpLAN), "net test", "a&#10;b&#9;c", 1)
	if c, body = soap(t, lan, upnpLAN, "AddPortMapping", nl); c != 200 {
		t.Fatalf("a mapping whose description holds a line break and a tab: %d %s\n%s", c, body, l.b.Log())
	}
	eventually(t, 15*time.Second, "the cleaned mapping is in the kernel's ruleset", func() bool {
		r, _ := l.b.NS.Try("nft", "list", "ruleset")
		return strings.Contains(r, "40082")
	})
	if c, body = soap(t, lan, upnpLAN, "DeletePortMapping", `<NewRemoteHost></NewRemoteHost><NewExternalPort>40082</NewExternalPort><NewProtocol>TCP</NewProtocol>`); c != 200 {
		t.Errorf("deleting it: %d %s", c, body)
	}
	if c, body = soap(t, lan, upnpLAN, "AddPortMapping", addMapping(40082, 8080, upnpLAN)); c != 200 {
		t.Errorf("the same external port, plain, after the first was deleted: %d %s", c, body)
	}
	soap(t, lan, upnpLAN, "DeletePortMapping", `<NewRemoteHost></NewRemoteHost><NewExternalPort>40082</NewExternalPort><NewProtocol>TCP</NewProtocol>`)

	// A callback with another host behind a userinfo.
	srv := startDDNSServer(t, lan, upnpLAN+":9999", upnpLAN2+":9999")
	sub := func(cb string) string {
		o, _ := lan.Try("curl", "-s", "--max-time", "5", "--interface", upnpLAN, "-o", "/dev/null", "-w", "%{http_code}", "-X", "SUBSCRIBE",
			"-H", "NT: upnp:event", "-H", "TIMEOUT: Second-300", "-H", "CALLBACK: <"+cb+">", "http://"+ctLANGW4+":5000/evt/IPConn")
		return strings.TrimSpace(o)
	}
	if got := sub("http://" + upnpLAN + ":80@" + upnpLAN2 + ":9999/x"); got == "200" {
		t.Errorf("a callback with a userinfo was accepted")
	}
	time.Sleep(3 * time.Second)
	for _, ln := range srv.all() {
		if strings.Contains(ln, "to="+upnpLAN2+":9999") {
			t.Errorf("a request reached a host named behind a userinfo: %s", ln)
		}
	}
	// A callback that names another host plainly: refused, and nothing is sent to it.
	if got := sub("http://" + upnpLAN2 + ":9999/y"); got == "200" {
		t.Errorf("a callback for another host was accepted")
	}
	time.Sleep(3 * time.Second)
	for _, ln := range srv.all() {
		if strings.Contains(ln, "to="+upnpLAN2+":9999") {
			t.Errorf("a request reached the host a plain callback named: %s", ln)
		}
	}
	if got := sub("http://" + upnpLAN + ":9999/x"); got != "200" {
		t.Errorf("control: an honest callback was refused: %s", got)
	}
	eventually(t, 15*time.Second, "the honest callback gets its initial event", func() bool {
		for _, ln := range srv.all() {
			if strings.Contains(ln, "uri=/x") {
				return true
			}
		}
		return false
	})
}
