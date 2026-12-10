package firewall_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
)

// E-FW-56 for ports no row of the firewall names (A-2491): the local ports an enabled addon's
// manifest declares, and the ports a container's dest-nat row publishes. Each case is a pair: rows
// that fire it, and the same rows with one thing changed that don't. Both families, as an IPv6 entry
// is a pinhole and takes a different path in the kernel.

func listenProblems(t *testing.T, rows []cfgRow, ls ...schema.Listener) bool {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	reg.DeclareListeners("addon:pm", ls)
	reg.DeclareListeners("addon:other", []schema.Listener{{Proto: "udp", Port: 7777}})
	cfg := build(t, rows)
	return has(schema.ValidateRows(reg, cfg), "E-FW-56")
}

func addonRow(name string, more m) cfgRow {
	f := m{"name": name}
	for k, v := range more {
		f[k] = v
	}
	return row(system.AddonPath, f)
}

func TestPortMapRefusesAnAddonsDeclaredPorts(t *testing.T) {
	declared := []schema.Listener{{Proto: "udp", Port: 5351}, {Proto: "tcp", Port: 5000}}
	on := addonRow("pm", m{"disabled": false})
	for _, a := range []struct{ fam, to string }{{"ipv4", "192.0.2.10"}, {"ipv6", "2001:db8::10"}} {
		for _, c := range []struct {
			name  string
			rows  []cfgRow
			fires bool
		}{
			{"declared udp port, addon on", wr(pmap, on, pmEntry("udp", 5351, a.to, nil)), true},
			{"declared tcp port, addon on", wr(pmap, on, pmEntry("tcp", 5000, a.to, nil)), true},
			{"the other protocol", wr(pmap, on, pmEntry("tcp", 5351, a.to, nil)), false},
			{"another port", wr(pmap, on, pmEntry("udp", 5352, a.to, nil)), false},
			{"addon off explicitly", wr(pmap, addonRow("pm", m{"disabled": true}), pmEntry("udp", 5351, a.to, nil)), false},
			{"addon row left at its default, which is off", wr(pmap, addonRow("pm", nil), pmEntry("udp", 5351, a.to, nil)), false},
			{"no addon row", wr(pmap, pmEntry("udp", 5351, a.to, nil)), false},
			{"another addon's row on", wr(pmap, addonRow("pm2", m{"disabled": false}), pmEntry("udp", 5351, a.to, nil)), false},
			{"another addon's declared port", wr(pmap, on, pmEntry("udp", 7777, a.to, nil)), false},
			{"the entry itself disabled", wr(pmap, on, pmEntry("udp", 5351, a.to, m{"disabled": true})), false},
		} {
			if got := listenProblems(t, c.rows, declared...); got != c.fires {
				t.Errorf("%s, %s: E-FW-56 = %v, want %v", a.fam, c.name, got, c.fires)
			}
		}
	}
}

func ctRow(name string, more m) cfgRow {
	f := m{"name": name, "address": "192.0.2.50", "address6": "2001:db8::50"}
	for k, v := range more {
		f[k] = v
	}
	return row("/container", f)
}

func publish(family, to, port string, more m) cfgRow {
	f := m{"family": family, "action": "dest-nat", "protocol": []string{"tcp"}, "dst-port": []string{port}, "to-addresses": to}
	for k, v := range more {
		f[k] = v
	}
	return nat(f)
}

func TestPortMapRefusesAContainersPublishedPorts(t *testing.T) {
	for _, a := range []struct{ fam, to, host string }{{"ipv4", "192.0.2.10", "192.0.2.50"}, {"ipv6", "2001:db8::10", "2001:db8::50"}} {
		for _, c := range []struct {
			name  string
			rows  []cfgRow
			port  int
			proto string
			fires bool
		}{
			{"published port", wr(pmap, ctRow("web", nil), publish(a.fam, a.host, "8080", nil)), 8080, "tcp", true},
			{"inside a published range", wr(pmap, ctRow("web", nil), publish(a.fam, a.host, "9000-9010", nil)), 9005, "tcp", true},
			{"the other protocol", wr(pmap, ctRow("web", nil), publish(a.fam, a.host, "8080", nil)), 8080, "udp", false},
			{"outside the range", wr(pmap, ctRow("web", nil), publish(a.fam, a.host, "9000-9010", nil)), 9011, "tcp", false},
			{"another port", wr(pmap, ctRow("web", nil), publish(a.fam, a.host, "8080", nil)), 8081, "tcp", false},
			{"the forward is off", wr(pmap, ctRow("web", nil), publish(a.fam, a.host, "8080", m{"disabled": true})), 8080, "tcp", false},
			{"the container is off", wr(pmap, ctRow("web", m{"disabled": true}), publish(a.fam, a.host, "8080", nil)), 8080, "tcp", false},
			{"a forward to some other host", wr(pmap, ctRow("web", nil), publish(a.fam, "192.0.2.77", "8080", m{"family": "ipv4"})), 8080, "tcp", false},
			{"no container", wr(pmap, publish(a.fam, a.host, "8080", nil)), 8080, "tcp", false},
		} {
			rows := append(append([]cfgRow(nil), c.rows...), pmEntry(c.proto, c.port, a.to, nil))
			if got := listenProblems(t, rows); got != c.fires {
				t.Errorf("%s, %s: E-FW-56 = %v, want %v", a.fam, c.name, got, c.fires)
			}
		}
	}
}

func listenMessages(t *testing.T, rows []cfgRow, ls ...schema.Listener) []string {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	reg.DeclareListeners("addon:pm", ls)
	var out []string
	for _, p := range schema.ValidateRows(reg, build(t, rows)) {
		if p.Code == "E-FW-56" {
			out = append(out, p.Message)
		}
	}
	return out
}

func mentions(msgs []string, words ...string) bool {
	for _, m := range msgs {
		ok := true
		for _, w := range words {
			ok = ok && strings.Contains(m, w)
		}
		if ok {
			return true
		}
	}
	return false
}

// The other direction: entries already in a map, then something is turned on that makes their port the
// box's own. Enabling an addon whose manifest declares the port, or adding a forward to a container for
// it, is refused as E-FW-56 on the entry, naming the port, the map and what listens; the same change
// on a port no entry holds, and the config before it, are clean. Both families.
func TestTurningOnAListenerMeetsExistingEntries(t *testing.T) {
	declared := schema.Listener{Proto: "udp", Port: 5351}
	entries := wr(pmap, pmEntry("udp", 5351, "192.0.2.10", nil), pmEntry("udp", 5351, "2001:db8::10", nil))
	before := append(append([]cfgRow(nil), entries...), addonRow("pm", m{"disabled": true}))
	after := append(append([]cfgRow(nil), entries...), addonRow("pm", m{"disabled": false}))
	if got := listenMessages(t, before, declared); len(got) != 0 {
		t.Errorf("the addon off: %v", got)
	}
	got := listenMessages(t, after, declared)
	if len(got) != 2 || !mentions(got, "udp 5351", "games", "addon pm") {
		t.Errorf("enabling the addon: %v", got)
	}
	clear := append(wr(pmap, pmEntry("udp", 5352, "192.0.2.10", nil), pmEntry("udp", 5352, "2001:db8::10", nil)), addonRow("pm", m{"disabled": false}))
	if got := listenMessages(t, clear, declared); len(got) != 0 {
		t.Errorf("the control, no entry on the declared port: %v", got)
	}

	ent := wr(pmap, pmEntry("tcp", 18080, "192.0.2.10", nil), pmEntry("tcp", 18080, "2001:db8::10", nil), ctRow("web", nil))
	if got := listenMessages(t, ent); len(got) != 0 {
		t.Errorf("a container with no forward: %v", got)
	}
	for _, fam := range []struct{ f, to string }{{"ipv4", "192.0.2.50"}, {"ipv6", "2001:db8::50"}} {
		got := listenMessages(t, append(append([]cfgRow(nil), ent...), publish(fam.f, fam.to, "18080", nil)))
		if len(got) != 2 || !mentions(got, "tcp 18080", "games", "container web") {
			t.Errorf("%s: adding the container's forward: %v", fam.f, got)
		}
		if got := listenMessages(t, append(append([]cfgRow(nil), ent...), publish(fam.f, fam.to, "18081", nil))); len(got) != 0 {
			t.Errorf("%s: the control, a forward on another port: %v", fam.f, got)
		}
	}
}
