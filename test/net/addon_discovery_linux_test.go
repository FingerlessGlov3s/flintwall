//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Python scripts a LAN host runs: send one datagram and print the first answer, or nothing.
const ssdpV4Script = `
import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(4)
s.bind((sys.argv[1],0))
m=('M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n').encode()
s.sendto(m,('239.255.255.250',1900))
try: print(s.recvfrom(2048)[0].decode())
except Exception: pass
`

const ssdpV6Script = `
import socket,sys
idx=socket.if_nametoindex(sys.argv[1])
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); s.settimeout(4)
s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_MULTICAST_IF,idx)
m=('M-SEARCH * HTTP/1.1\r\nHOST: [ff02::c]:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n').encode()
s.sendto(m,('ff02::c',1900,0,idx))
try: print(s.recvfrom(2048)[0].decode())
except Exception: pass
`

// natpmpScript asks for a UDP mapping of argv[3] (the suggested external port is the same) and prints the
// result code and the external port it was given.
const natpmpScript = `
import socket,struct,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(4)
s.bind((sys.argv[1],0))
p=int(sys.argv[3])
s.sendto(struct.pack('>BBHHHI',0,1,0,p,p,600),(sys.argv[2],5351))
try:
    d=struct.unpack('>BBHIHHI',s.recvfrom(64)[0]); print(d[2],d[5])
except Exception: pass
`

// pcpAnnounceScript sends a PCP ANNOUNCE request (24 bytes) to argv[2] port 5351 and prints the answer's
// first four bytes in hex, or nothing.
const pcpAnnounceScript = `
import socket,sys
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); s.settimeout(4)
if sys.argv[3]!='':
    to=(sys.argv[2],5351,0,socket.if_nametoindex(sys.argv[3]))
else:
    s.bind((sys.argv[1],0)); to=(sys.argv[2],5351)
s.sendto(bytes([2,0,0,0])+bytes(20),to)
try: print(s.recvfrom(2048)[0][:4].hex())
except Exception: pass
`

// TestAddonDiscoveryInSandbox runs the shipped port-mapping addon in the real sandbox with UPnP on and
// sends what a LAN device sends to find it: an SSDP M-SEARCH over IPv4 and over IPv6 (each must be
// answered with a LOCATION on the interface's own address), and a PCP request to the box's link-local
// address (a client finds its router there). The controls are the same PCP request to the box's global
// IPv6 address, and the description fetched by URL, which worked before. The sandbox refuses
// netlink, which Go uses to find an interface by name, so these sockets could not be opened.
func TestAddonDiscoveryInSandbox(t *testing.T) {
	l := newADLab(t, true)
	k := newADKey(t)
	l.trust("lab:" + k.Public().String())
	wan, lan := newNS(t, "wan"), newNS(t, "lan")
	veth(t, l.b.NS, "wan0", wan, "e0")
	veth(t, l.b.NS, "lan0", lan, "e0")
	wan.IP("addr", "add", ctWAN4+"/24", "dev", "e0")
	wan.IP("route", "add", "default", "via", ctWANGW4)
	lan.IP("addr", "add", upnpLAN+"/25", "dev", "e0")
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
	x.Add("/system/addon", obj{"name": "port-mapping", "disabled": false, "listen-zones": []string{"LAN"}, "outbound-zones": []string{"LAN"}})
	x.Commit()
	eventually(t, 60*time.Second, "the addon runs", func() bool { return fmt.Sprint(l.b.Status("/system/addon", "port-mapping")["state"]) == "running" })
	x = l.b.Begin()
	x.Add("/addon/port-mapping/instance", obj{"name": "i1", "port-map": "pm", "wan": "wan0", "interfaces": []string{"lan0"}, "upnp": "igd2"})
	x.Commit()

	// The control that worked before the fix: the description, by URL.
	eventually(t, 60*time.Second, "the addon answers a description request", func() bool {
		o, _ := lan.Try("curl", "-s", "--max-time", "3", "-o", "/dev/null", "-w", "%{http_code}", "--interface", upnpLAN, "http://"+ctLANGW4+":5000/rootDesc.xml")
		return strings.TrimSpace(o) == "200"
	})
	boxLL := ""
	eventually(t, 30*time.Second, "the box's lan0 has a link-local address", func() bool {
		for _, a := range l.b.NS.Addrs("lan0") {
			if strings.HasPrefix(a, "fe80:") {
				boxLL = strings.SplitN(a, "/", 2)[0]
			}
		}
		return boxLL != ""
	})

	// The addon's own pass opens the sockets some seconds after the rows arrive: ask until answered.
	ask := func(what string, ns *NS, args ...string) string {
		var got string
		eventually2(40*time.Second, func() bool {
			o, _ := ns.Try("python3", append([]string{"-c"}, args...)...)
			got = strings.TrimSpace(o)
			return got != ""
		})
		return got
	}
	// Positive control first: PCP to the global address answers, so a silent link-local answer is the fault.
	if got := ask("pcp global", lan, pcpAnnounceScript, ctLAN6, ctLANGW6, ""); !strings.HasPrefix(got, "0280") {
		t.Errorf("control: PCP ANNOUNCE to the box's global IPv6 address: %q, wanted an answer starting 0280\n%s", got, ctTail(l.b.Log(), 3000))
	}
	if got := ask("pcp link-local", lan, pcpAnnounceScript, ctLAN6, boxLL, "e0"); !strings.HasPrefix(got, "0280") {
		t.Errorf("PCP ANNOUNCE to the box's link-local address %s: %q, wanted an answer starting 0280\n%s", boxLL, got, ctTail(l.b.Log(), 3000))
	}
	if got := ask("ssdp4", lan, ssdpV4Script, upnpLAN); !strings.Contains(got, "LOCATION: http://"+ctLANGW4+":5000/rootDesc.xml") {
		t.Errorf("SSDP M-SEARCH over IPv4: %q\n%s", got, ctTail(l.b.Log(), 3000))
	}
	if got := ask("ssdp6", lan, ssdpV6Script, "e0"); !strings.Contains(got, "LOCATION: http://[") || !strings.Contains(got, "]:5000/rootDesc.xml") {
		t.Errorf("SSDP M-SEARCH over IPv6: %q\n%s", got, ctTail(l.b.Log(), 3000))
	}

	// A WireGuard tunnel on the default automatic port holds the number the allocator gave it,
	// and no device is given that UDP port: asked for it, the addon answers with another. The control is
	// a port nothing holds, which is given as asked. The addon looks at the tunnel's status once in ten
	// seconds, so the question waits for a pass after the tunnel's port is known.
	x = l.b.Begin()
	x.Add("/interface/wireguard", obj{"name": "wg9"})
	x.Commit()
	var wgPort int
	eventually(t, 30*time.Second, "the tunnel has its port", func() bool {
		fmt.Sscan(fmt.Sprint(l.b.Status("/interface/wireguard", "wg9")["listen-port"]), &wgPort)
		return wgPort > 0
	})
	time.Sleep(12 * time.Second)
	natpmp := func(port int) string {
		o, _ := lan.Try("python3", "-c", natpmpScript, upnpLAN, ctLANGW4, fmt.Sprint(port))
		return strings.TrimSpace(o)
	}
	if got := natpmp(wgPort); got == "" || got == "0 "+fmt.Sprint(wgPort) {
		t.Errorf("the tunnel's own port %d, asked for by NAT-PMP: %q (the addon gave the port away, or did not answer)", wgPort, got)
	}
	if got := natpmp(wgPort + 1000); got != "0 "+fmt.Sprint(wgPort+1000) {
		t.Errorf("control: a port nothing holds (%d): %q", wgPort+1000, got)
	}
}
