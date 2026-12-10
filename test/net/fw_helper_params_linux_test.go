//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

func sysParam(module, param string) string {
	b, _ := os.ReadFile("/sys/module/" + module + "/parameters/" + param)
	return strings.TrimSpace(string(b))
}

// TestHelperParameters is A-251: a live parameter of a helper's module is written to /sys/module and
// read back from there, then set back to the kernel's default, and a load-time one on a module
// already loaded isn't written, raises helper-parameter:<module>, and status says it waits for the
// next boot, against the same module at its default, which raises nothing. Module parameters are the
// kernel's once, for every namespace, so this reads them from the VM itself.
func TestHelperParameters(t *testing.T) {
	l := newHelperLab(t)
	helpers := []obj{{"name": "f", "type": "ftp"}, {"name": "s", "type": "sip"}, {"name": "i", "type": "irc", "l3proto": "ipv4"}}
	rules := []obj{{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"21"}, "helper": "f"},
		{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"5060"}, "helper": "s"},
		{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"6667"}, "helper": "i"}}
	// A-251: every helper module is loaded with no helper in the config at all. Modules outlive a test,
	// so amanda's, which nothing here uses, are taken out first, and the box has to load them again.
	for _, m := range []string{"nf_nat_amanda", "nf_conntrack_amanda"} {
		if out, err := exec.Command("modprobe", "-r", m).CombinedOutput(); err != nil {
			t.Fatalf("taking %s out to start: %v %s", m, err, out)
		}
	}
	x := l.b.Begin()
	x.Add("/firewall/zone", obj{"name": "SPARE", "interfaces": []string{"spare0"}})
	x.apply()
	for _, m := range []string{"nf_conntrack_ftp", "nf_nat_ftp", "nf_conntrack_tftp", "nf_nat_tftp", "nf_conntrack_sip", "nf_nat_sip", "nf_conntrack_h323", "nf_nat_h323",
		"nf_conntrack_irc", "nf_nat_irc", "nf_conntrack_pptp", "nf_nat_pptp", "nf_conntrack_sane", "nf_conntrack_snmp", "nf_nat_snmp_basic", "nf_conntrack_amanda", "nf_nat_amanda", "nf_conntrack_netbios_ns"} {
		if _, err := os.Stat("/sys/module/" + m); err != nil {
			t.Errorf("%s isn't loaded, with no helper in the config: A-251 loads them all", m)
		}
	}
	l.set(t, helpers, rules, false)
	for _, m := range []string{"nf_conntrack_ftp", "nf_nat_ftp", "nf_conntrack_sip", "nf_nat_sip", "nf_conntrack_irc", "nf_nat_irc"} {
		if _, err := os.Stat("/sys/module/" + m); err != nil {
			t.Errorf("%s isn't loaded with its helper in the config", m)
		}
	}
	if sysParam("nf_conntrack_ftp", "loose") != "N" || sysParam("nf_conntrack_sip", "sip_timeout") != "3600" {
		t.Fatalf("not at the kernel's defaults to start: loose=%s sip_timeout=%s", sysParam("nf_conntrack_ftp", "loose"), sysParam("nf_conntrack_sip", "sip_timeout"))
	}
	dcc := sysParam("nf_conntrack_irc", "max_dcc_channels")
	x = l.b.Begin()
	x.Set("/firewall/conntrack", "", obj{"ftp-loose": true, "sip-timeout": 120, "sip-direct-media": false, "irc-max-dcc-channels": 17})
	x.apply()
	for _, c := range [][3]string{{"nf_conntrack_ftp", "loose", "Y"}, {"nf_conntrack_sip", "sip_timeout", "120"}, {"nf_conntrack_sip", "sip_direct_media", "0"}} {
		if got := sysParam(c[0], c[1]); got != c[2] {
			t.Errorf("%s %s: %s, want %s", c[0], c[1], got, c[2])
		}
	}
	if got := sysParam("nf_conntrack_irc", "max_dcc_channels"); got != dcc {
		t.Errorf("max_dcc_channels is read at load only, and changed: %s", got)
	}
	var alarms []string
	eventually(t, 40*time.Second, "the helper-parameter alarm", func() bool {
		alarms = l.b.alarms()
		return slices.Contains(alarms, "helper-parameter:nf_conntrack_irc")
	})
	st := l.b.Status("/firewall/conntrack", "")
	if !strings.Contains(strings.Join(strs(st["helper-parameters"]), "\n"), "irc-max-dcc-channels: nf_conntrack_irc max_dcc_channels="+dcc+", the config's value waits for the next boot") {
		t.Errorf("status: %v", st["helper-parameters"])
	}
	// The next boot gets it: the file fw-modules gives modprobe has it.
	if b, _ := os.ReadFile(l.b.dir + "/root/bootstrap/module-options"); !strings.Contains(string(b), "nf_conntrack_irc max_dcc_channels=17") {
		t.Errorf("the boot's options don't have the new value:\n%s", b)
	}
	// A-408: reload-helper. A DCC offer holds an expectation, which a reload drops.
	sink := speak(t, l.wan.ns, "listen", "irc", "tcp", l.wan.addr4, "6667")
	defer sink.stop()
	offer := speak(t, l.lan.ns, "irc", l.wan.addr4, l.lan.addr4, "42500")
	defer offer.stop()
	if len(ctLines(l.b.NS, ipv4, "expect", "dport=42500")) == 0 {
		t.Fatalf("no expectation from the DCC offer:\n%s", strings.Join(ctLines(l.b.NS, ipv4, "expect"), "\n"))
	}
	// Without confirm: it says what it would drop, and nothing changes. The control.
	pre := l.b.Action("/rest/firewall/conntrack/action/reload-helper", obj{"type": "irc"})
	if num(pre["expectations"]) < 1 || !strings.Contains(fmt.Sprint(pre["would"]), "drops") || pre["reloaded"] != nil {
		t.Errorf("the preview: %v", pre)
	}
	if got := sysParam("nf_conntrack_irc", "max_dcc_channels"); got != dcc || len(ctLines(l.b.NS, ipv4, "expect", "dport=42500")) == 0 {
		t.Errorf("the preview changed something: max_dcc_channels=%s, expectation there=%v", got, len(ctLines(l.b.NS, ipv4, "expect", "dport=42500")) > 0)
	}
	out := l.b.Action("/rest/firewall/conntrack/action/reload-helper", obj{"type": "irc", "confirm": true})
	if out["reloaded"] != true {
		t.Errorf("reload: %v", out)
	}
	if got := sysParam("nf_conntrack_irc", "max_dcc_channels"); got != "17" {
		t.Errorf("after reload-helper, max_dcc_channels is %s, want 17", got)
	}
	if len(ctLines(l.b.NS, ipv4, "expect", "dport=42500")) != 0 {
		t.Error("the expectation survived the reload, which the preview said it drops")
	}
	if !strings.Contains(nftList(t, l.b.NS), `type "irc" protocol tcp`) {
		t.Error("the irc object isn't back in the table")
	}
	eventually(t, 40*time.Second, "the helper-parameter alarm to clear", func() bool { return !slices.Contains(l.b.alarms(), "helper-parameter:nf_conntrack_irc") })
	offer.stop()
	if ok, why := runIRC(t, l, ipv4, false); !ok {
		t.Errorf("IRC's helper after the reload: %s", why)
	}
	// Set back: the kernel's defaults again, and nothing waiting.
	x = l.b.Begin()
	x.Set("/firewall/conntrack", "", obj{"ftp-loose": nil, "sip-timeout": nil, "sip-direct-media": nil, "irc-max-dcc-channels": nil})
	x.apply()
	if sysParam("nf_conntrack_ftp", "loose") != "N" || sysParam("nf_conntrack_sip", "sip_timeout") != "3600" || sysParam("nf_conntrack_sip", "sip_direct_media") != "1" {
		t.Errorf("set back: loose=%s sip_timeout=%s sip_direct_media=%s", sysParam("nf_conntrack_ftp", "loose"), sysParam("nf_conntrack_sip", "sip_timeout"), sysParam("nf_conntrack_sip", "sip_direct_media"))
	}
	// The module has 17 from the reload, and the config the default again: that waits, said, until a
	// reload puts the kernel's 8 back, which leaves the VM as it was for what runs next.
	eventually(t, 40*time.Second, "the alarm for the default to wait", func() bool { return slices.Contains(l.b.alarms(), "helper-parameter:nf_conntrack_irc") })
	l.b.Action("/rest/firewall/conntrack/action/reload-helper", obj{"type": "irc", "confirm": true})
	if got := sysParam("nf_conntrack_irc", "max_dcc_channels"); got != "8" {
		t.Errorf("reloaded at the default, max_dcc_channels is %s", got)
	}
	eventually(t, 40*time.Second, "the alarm to clear", func() bool { return !slices.Contains(l.b.alarms(), "helper-parameter:nf_conntrack_irc") })
}

func strs(v any) []string {
	var out []string
	if l, ok := v.([]any); ok {
		for _, x := range l {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}
