package nft

import (
	"regexp"
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A-112, A-250: a helper row is one ct helper object per kernel helper and protocol, attached on the
// accept line of the rules that name it, and the pairs it's used in get the rows that let in what
// it expects the other way. connection-type matches the kernel's names.
func TestHelpers(t *testing.T) {
	rows := map[string][]map[string]any{
		fw.ZonePath:   zones(),
		fw.HelperPath: {{"name": "f", "type": "ftp"}, {"name": "s", "type": "sip"}, {"name": "h", "type": "h323", "protocol": "tcp"}, {"name": "i", "type": "irc", "l3proto": "ipv4"}},
		fw.RulePath: {
			{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"21"}, "helper": "f"},
			{"from": "LAN", "to": "WAN", "protocol": []string{"udp", "tcp"}, "dst-port": []string{"5060"}, "helper": "s"},
			{"from": "WAN", "to": "LAN", "connection-type": []string{"ftp", "h323"}, "action": "drop"},
		},
	}
	o := compile(t, rows)
	bodies := map[string]string{}
	for name, body := range o.Helpers {
		bodies[name[:strings.LastIndex(name, "_")]] = body
	}
	want := map[string]string{
		"cth_f_ftp_tcp": `{ type "ftp" protocol tcp; l3proto inet; }`,
		"cth_s_sip_udp": `{ type "sip" protocol udp; l3proto inet; }`,
		"cth_s_sip_tcp": `{ type "sip" protocol tcp; l3proto inet; }`,
	}
	for k, v := range want {
		if bodies[k] != v {
			t.Errorf("%s: got %q, want %q (all: %v)", k, bodies[k], v, o.Helpers)
		}
	}
	// Only what a rule attaches is an object: h and i are in no rule.
	if len(o.Helpers) != 3 {
		t.Errorf("objects: %v", o.Helpers)
	}
	text := o.Text()
	if !regexp.MustCompile(`(?m)^add ct helper inet flintwall cth_f_ftp_tcp_[0-9a-f]{8} \{ type "ftp" protocol tcp; l3proto inet; \}$`).MatchString(text) {
		t.Errorf("the table doesn't add the ftp object:\n%s", text)
	}
	lw := chain(t, o, "pair_LAN.WAN")
	if !regexp.MustCompile(`(?m)th dport 21 .*ct helper set "cth_f_ftp_tcp_[0-9a-f]{8}" accept`).MatchString(lw) {
		t.Errorf("the ftp rule doesn't attach it:\n%s", lw)
	}
	if !regexp.MustCompile(`ct helper set "cth_s_sip_udp_[0-9a-f]{8}" ct helper set "cth_s_sip_tcp_[0-9a-f]{8}" accept`).MatchString(lw) {
		t.Errorf("the sip rule should attach both its objects:\n%s", lw)
	}
	// Replies, in the attaching pair, of what goes the other way.
	if !strings.Contains(lw, `ct direction reply ct state established ct mark & 0x00fff000 == `) || !strings.Contains(lw, `ct helper { "ftp", "sip" }`) {
		t.Errorf("no reply row for what the helpers expect:\n%s", lw)
	}
	wl := chain(t, o, "pair_WAN.LAN")
	if !strings.Contains(wl, `ct direction original ct state { established, related } ct mark & 0x00fff000 == `+hex32(o.PairMarks["pair_LAN.WAN"])+` ct helper { "ftp", "sip" }`) {
		t.Errorf("the reverse pair doesn't take what the helpers expect, by the master's zones:\n%s", wl)
	}
	if !strings.Contains(wl, `ct helper { "ftp", "RAS", "Q.931", "H.245" } `) {
		t.Errorf("connection-type should match the kernel's names:\n%s", wl)
	}
	// A rule that isn't an accept attaches nothing, and a disabled helper is no object.
	rows[fw.RulePath][0]["action"] = "drop"
	rows[fw.HelperPath][1]["disabled"] = true
	o2 := compile(t, rows)
	if strings.Contains(o2.Text(), "ct helper set") || strings.Contains(o2.Text(), "add ct helper") || strings.Contains(o2.Text(), "helper-related") {
		t.Errorf("a drop rule and a disabled helper still attach one:\n%s", o2.Text())
	}
	// A change to the row is a new object.
	rows[fw.RulePath][0]["action"] = "accept"
	rows[fw.HelperPath][0]["l3proto"] = "ipv6"
	o3 := compile(t, rows)
	for name, body := range o3.Helpers {
		if strings.HasPrefix(name, "cth_f_") && (body != `{ type "ftp" protocol tcp; l3proto ip6; }` || o.Helpers[name] != "") {
			t.Errorf("after l3proto=ipv6: %s %s", name, body)
		}
	}
}
