package fw

import (
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// The Why tab's bodies for real ICMP events (types 8 and 143), as the page builds them (ui/src/special/sim/why.test.ts
// builds the same from the same file), are what the simulator takes: an ICMP packet is walked on either family. The
// control is the same packet with no type, which the simulator refuses, as it did the page's IPv6 request.
func TestWhyBodiesOfICMPEventsAreWalked(t *testing.T) {
	data, err := os.ReadFile("../../../ui/src/special/sim/why-icmp.fixture.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		Events []struct {
			Name string
			Body map[string]any
		}
	}
	if err := json.Unmarshal(data, &fx); err != nil {
		t.Fatal(err)
	}
	icmp := 0
	for _, ev := range fx.Events {
		src, dst := netip.MustParseAddr(ev.Body["src"].(string)), netip.MustParseAddr(ev.Body["dst"].(string))
		proto, _ := ev.Body["proto"].(string)
		if proto == "icmp" && src.Is6() {
			proto = "ipv6-icmp" // as the action takes it
		}
		ty, _ := ev.Body["icmp-type"].(string)
		p := Packet{Src: src, Dst: dst, Proto: proto, ICMP: ty, In: "lan0"}
		if proto == "tcp" {
			p.SPort, p.DPort = 61000, 22
		}
		if _, err := Evaluate(simConfig(t, map[string][]map[string]any{}), p, reviewLookup()); err != nil {
			t.Errorf("%s: the simulator refused the page's body: %v", ev.Name, err)
		}
		if strings.HasPrefix(proto, "icmp") || proto == "ipv6-icmp" {
			icmp++
			if ty == "" {
				t.Errorf("%s: the body carries no ICMP type", ev.Name)
			}
			p.ICMP = ""
			if _, err := Evaluate(simConfig(t, map[string][]map[string]any{}), p, reviewLookup()); err == nil || !strings.Contains(err.Error(), "needs its type") {
				t.Errorf("%s: with the type left out, the control: %v", ev.Name, err)
			}
		}
	}
	if icmp != 2 {
		t.Errorf("%d ICMP events in the file, wanted the two", icmp)
	}
}
