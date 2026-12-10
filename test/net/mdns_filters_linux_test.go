//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestMDNSRelayFilters: instance-name, from-address, family, disabled and rate-limit, each read
// from what a fresh LAN sees or a capture, with the setting's own control. Each step sends to a
// LAN that hasn't heard anything yet, so avahi's cache from a step before can't answer for it.
func TestMDNSRelayFilters(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	x := b.Begin()
	iot1 := mdnsSide(t, b, x, "iot1", 70)
	iot2 := mdnsSide(t, b, x, "iot2", 71)
	var lans []*fwHost
	for i := 0; i < 5; i++ {
		lans = append(lans, mdnsSide(t, b, x, fmt.Sprintf("lan%c", 'a'+i), 72+i))
	}
	x.Commit()
	hall := startAvahi(t, iot1.ns, "hall")
	hall.publish("cast", "Hall TV", "_googlecast._tcp", 8009)
	kitchen := startAvahi(t, iot2.ns, "kitchen")
	kitchen.publish("cast", "Kitchen TV", "_googlecast._tcp", 8009)
	var clients []*avahiHost
	for i, l := range lans {
		clients = append(clients, startAvahi(t, l.ns, fmt.Sprintf("desk%d", i)))
	}
	from := []string{"iot1", "iot2"}
	set := func(f obj) string {
		x := b.Begin()
		for _, r := range b.Rows("/rest/ip/mdns-relay") {
			x.Del("/ip/mdns-relay", strv(r, "id"))
		}
		id := x.Add("/ip/mdns-relay", relayRule(f))
		x.Commit()
		return id
	}
	names := func(c *avahiHost) (map[string]bool, map[string]bool) {
		ns, fam := map[string]bool{}, map[string]bool{}
		for _, s := range c.browse("_googlecast._tcp", 3*time.Second) {
			ns[s.name] = true
			fam[s.family] = true
		}
		return ns, fam
	}
	// instance-name: Hall only, then Kitchen too once the pattern goes.
	set(obj{"from": from, "to": []string{"lana"}, "instance-name": []string{"hall*"}})
	eventually(t, 20*time.Second, "Hall TV with instance-name=hall*", func() bool { n, _ := names(clients[0]); return n["Hall TV"] })
	if n, _ := names(clients[0]); n["Kitchen TV"] {
		t.Errorf("Kitchen TV went through instance-name=hall*: %v", n)
	}
	set(obj{"from": from, "to": []string{"lana"}})
	eventually(t, 20*time.Second, "Kitchen TV with no pattern, the control", func() bool { n, _ := names(clients[0]); return n["Kitchen TV"] })

	// from-address: Kitchen's addresses only.
	set(obj{"from": from, "to": []string{"lanb"}, "from-address": []string{iot2.addr4, iot2.addr6}})
	eventually(t, 20*time.Second, "Kitchen TV with from-address", func() bool { n, _ := names(clients[1]); return n["Kitchen TV"] })
	if n, _ := names(clients[1]); n["Hall TV"] {
		t.Errorf("Hall TV went through a from-address of Kitchen's: %v", n)
	}
	set(obj{"from": from, "to": []string{"lanb"}})
	eventually(t, 20*time.Second, "Hall TV with no from-address, the control", func() bool { n, _ := names(clients[1]); return n["Hall TV"] })

	// family=ipv4: nothing comes over IPv6.
	set(obj{"from": from, "to": []string{"lanc"}, "family": "ipv4"})
	eventually(t, 20*time.Second, "both receivers over IPv4", func() bool {
		n, f := names(clients[2])
		return n["Hall TV"] && n["Kitchen TV"] && f["IPv4"]
	})
	if _, f := names(clients[2]); f["IPv6"] {
		t.Error("with family=ipv4, something came to the LAN over IPv6")
	}
	set(obj{"from": from, "to": []string{"lanc"}, "family": "both"})
	eventually(t, 20*time.Second, "IPv6 too with family=both, the control", func() bool { _, f := names(clients[2]); return f["IPv6"] })

	// disabled: nothing, then everything once it isn't.
	set(obj{"from": from, "to": []string{"land"}, "disabled": true})
	if n, _ := names(clients[3]); len(n) > 0 {
		t.Errorf("a disabled rule relayed %v", n)
	}
	set(obj{"from": from, "to": []string{"land"}})
	eventually(t, 20*time.Second, "both once the rule isn't disabled", func() bool { n, _ := names(clients[3]); return n["Hall TV"] && n["Kitchen TV"] })

	// rate-limit: 20 announcements in a burst, on each family.
	ann := dnsMsg(0, 0x8400, nil, []dnsRR{
		{name: "_googlecast._tcp.local", typ: 12, ttl: 4500, data: dnsName("Flood._googlecast._tcp.local")},
		{name: "Flood._googlecast._tcp.local", typ: 33, ttl: 120, flush: true, data: append([]byte{0, 0, 0, 0, 0x1f, 0x49}, dnsName("flood.local")...)},
	}, nil, []dnsRR{{name: "flood.local", typ: 1, ttl: 120, flush: true, data: []byte{10, 70, 0, 9}}})
	for _, rate := range []int{1, 1000} {
		id := set(obj{"from": from, "to": []string{"lane"}, "rate-limit": rate})
		for _, f := range fams {
			mdnsSend(t, iot1.ns, f, ann) // the first one waits for its names to be asked about
			time.Sleep(time.Second)
			c := capMDNS(t, lans[4].ns, "e0")
			before := num(b.Status("/ip/mdns-relay", id)["dropped"].(obj)["rate-limit"])
			for i := 0; i < 20; i++ {
				mdnsSend(t, iot1.ns, f, ann)
			}
			time.Sleep(500 * time.Millisecond)
			n := 0
			for _, p := range fromBox(c(), lans[4].gw4, linkLocalOf(t, b.NS, "lane")) {
				if strings.Contains(p.body, "Flood") && strings.Contains(p.body, "SRV") {
					n++
				}
			}
			dropped := num(b.Status("/ip/mdns-relay", id)["dropped"].(obj)["rate-limit"]) - before
			t.Logf("rate-limit=%d, %s: %d of 20 relayed, %d dropped as rate-limit", rate, f.name, n, dropped)
			if rate == 1 && (n > 6 || n+dropped != 20) {
				t.Errorf("rate-limit=1, %s: %d of 20 relayed, %d counted as dropped", f.name, n, dropped)
			}
			if rate == 1000 && n < 20 {
				t.Errorf("rate-limit=1000, %s: only %d of 20 relayed, so the limit above says nothing", f.name, n)
			}
		}
	}
}
